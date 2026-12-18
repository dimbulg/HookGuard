package devserver

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dimbulg/HookGuard/cli/internal/fastedge"
	"github.com/dimbulg/HookGuard/cli/internal/signing"
	"github.com/dimbulg/HookGuard/cli/internal/wal"
)

func TestProduction_11OperatorFilterAndSimulator(t *testing.T) {
	payload := []byte(`{
		"type": "payment_intent.succeeded",
		"data": {
			"object": {
				"id": "pi_live_991",
				"amount": 15000,
				"currency": "usd",
				"tags": ["vip", "enterprise"],
				"metadata": {"region": "eu-west"}
			}
		}
	}`)

	rules := &FilterRules{
		MatchMode:  "all",
		EventTypes: []string{"payment_intent.*"},
		Conditions: []FilterCondition{
			{Path: "data.object.amount", Op: "gte", Value: 10000},
			{Path: "data.object.amount", Op: "lt", Value: 50000},
			{Path: "data.object.currency", Op: "in", Value: []any{"usd", "eur"}},
			{Path: "data.object.id", Op: "prefix", Value: "pi_live_"},
			{Path: "data.object.tags", Op: "contains", Value: "enterprise"},
			{Path: "data.object.metadata.region", Op: "exists"},
			{Path: "data.object.canceled_at", Op: "not_exists"},
			{Path: "data.object.currency", Op: "neq", Value: "gbp"},
		},
	}

	ok, reason := EvaluateFilterRules(rules, nil, payload)
	if !ok {
		t.Fatalf("expected all 8 conditions to match, failed: %s", reason)
	}

	// Test /api/simulate endpoint
	srv := New(Config{Quiet: true, Output: io.Discard})
	defer srv.Close()
	ui := httptest.NewServer(srv.UIHandler())
	defer ui.Close()

	simBody, _ := json.Marshal(map[string]any{
		"rules":   rules,
		"payload": json.RawMessage(payload),
	})
	resp, err := http.Post(ui.URL+"/api/simulate", "application/json", bytes.NewReader(simBody))
	if err != nil {
		t.Fatalf("POST /api/simulate: %v", err)
	}
	var simRes map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&simRes)
	resp.Body.Close()
	if resp.StatusCode != 200 || simRes["matched"] != true || simRes["outcome"] != "DELIVER" {
		t.Fatalf("unexpected /api/simulate result: status=%d body=%+v", resp.StatusCode, simRes)
	}

	// Failing numeric condition (gt 20000) -> FILTERED
	rules.Conditions = append(rules.Conditions, FilterCondition{Path: "data.object.amount", Op: "gt", Value: 20000})
	rules.compiled.Store(nil)
	ok2, reason2 := EvaluateFilterRules(rules, nil, payload)
	if ok2 || !strings.Contains(reason2, "data.object.amount") {
		t.Fatalf("expected gt 20000 to filter, got ok=%v reason=%q", ok2, reason2)
	}
}

func TestProduction_SSRFGuardBlocksPrivateTargets(t *testing.T) {
	blocked := []string{
		"http://127.0.0.1:8080/hook",
		"http://localhost:3000/hook",
		"http://169.254.169.254/latest/meta-data/",
		"http://10.0.0.5/internal",
		"http://172.16.0.1/admin",
		"http://192.168.1.10/api",
		"http://[::1]:8080/hook",
		"http://metadata.google.internal/computeMetadata/v1/",
		"http://service.local/hook",
		"file:///etc/passwd",
	}
	for _, u := range blocked {
		if err := ValidateOutboundURL(u, false); err == nil {
			t.Fatalf("expected SSRF guard to block %q, got nil", u)
		}
	}
	if err := ValidateOutboundURL("https://hooks.example.com/webhooks", false); err != nil {
		t.Fatalf("expected public HTTPS URL to pass SSRF guard, got: %v", err)
	}
	if err := ValidateOutboundURL("http://127.0.0.1:4000/hook", true); err != nil {
		t.Fatalf("expected allowLocalhost=true to permit loopback, got: %v", err)
	}
}

func TestProduction_CircuitBreakerRateLimitDLQDiagnosisAndHotReload(t *testing.T) {
	var targetFail atomic.Bool
	targetFail.Store(true)
	var targetHits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		targetHits.Add(1)
		if targetFail.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = io.WriteString(w, `{"error":"upstream database overloaded"}`)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer target.Close()

	var alertHits atomic.Int32
	alertSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		alertHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer alertSrv.Close()

	manifestPath := filepath.Join(t.TempDir(), "hookguard.endpoints.json")
	writeManifest := func(slug string, rate float64) {
		m := `{
			"version": "1",
			"endpoints": [
				{
					"slug": "` + slug + `",
					"target_url": "` + target.URL + `",
					"ingress_provider": "generic",
					"rate_limit_per_sec": ` + formatFloatJSON(rate) + `,
					"rate_limit_burst": 2,
					"circuit_breaker_threshold": 2,
					"circuit_breaker_cooldown_sec": 30
				}
			]
		}`
		if err := os.WriteFile(manifestPath, []byte(m), 0o600); err != nil {
			t.Fatalf("write manifest: %v", err)
		}
	}
	writeManifest("billing", 0)

	policies, err := LoadManifestFile(manifestPath, 0)
	if err != nil {
		t.Fatalf("LoadManifestFile: %v", err)
	}

	srv, err := NewWithError(Config{
		ConfigPath:      manifestPath,
		RoutePolicies:   policies,
		StrictRoutes:    true,
		StrictSSRF:      false,
		AlertWebhookURL: alertSrv.URL,
		WALDir:          t.TempDir(),
		WALSyncMode:     wal.SyncGroupCommit,
		MaxRetries:      0,
		Quiet:           true,
		Output:          io.Discard,
	})
	if err != nil {
		t.Fatalf("NewWithError: %v", err)
	}
	defer srv.Close()

	ingress := httptest.NewServer(srv.IngressHandler())
	defer ingress.Close()
	ui := httptest.NewServer(srv.UIHandler())
	defer ui.Close()

	// Send 2 failing webhooks -> trips circuit breaker (threshold=2) and populates DLQ + fires ops alert.
	for i := 0; i < 2; i++ {
		r, err := http.Post(ingress.URL+"/i/billing", "application/json", bytes.NewBufferString(`{"id":"fail_evt"}`))
		if err != nil {
			t.Fatalf("post %d: %v", i, err)
		}
		r.Body.Close()
		if r.StatusCode != http.StatusAccepted {
			t.Fatalf("expected 202, got %d", r.StatusCode)
		}
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && srv.deliveriesDLQ.Load() < 2 {
		time.Sleep(20 * time.Millisecond)
	}
	if srv.deliveriesDLQ.Load() != 2 {
		t.Fatalf("expected 2 DLQ items, got %d", srv.deliveriesDLQ.Load())
	}

	// Verify /api/dlq returns diagnosed entries
	dlqResp, err := http.Get(ui.URL + "/api/dlq")
	if err != nil {
		t.Fatalf("GET /api/dlq: %v", err)
	}
	var dlqItems []map[string]any
	_ = json.NewDecoder(dlqResp.Body).Decode(&dlqItems)
	dlqResp.Body.Close()
	if len(dlqItems) != 2 {
		t.Fatalf("expected 2 items in /api/dlq, got %d", len(dlqItems))
	}
	evObj := dlqItems[0]["event"].(map[string]any)
	dlqID := evObj["id"].(string)

	// Verify /api/dlq/{id}/diagnose classifies upstream 5xx
	diagResp, err := http.Post(ui.URL+"/api/dlq/"+dlqID+"/diagnose", "application/json", nil)
	if err != nil {
		t.Fatalf("POST diagnose: %v", err)
	}
	var diag DLQDiagnosis
	_ = json.NewDecoder(diagResp.Body).Decode(&diag)
	diagResp.Body.Close()
	if diag.Category != "upstream_5xx_error" || !diag.SafeToReplayNow {
		t.Fatalf("unexpected diagnosis: %+v", diag)
	}

	// Restore target and replay DLQ item -> must succeed and remove item from DLQ
	targetFail.Store(false)
	repResp, err := http.Post(ui.URL+"/api/dlq/"+dlqID+"/replay", "application/json", nil)
	if err != nil {
		t.Fatalf("POST dlq replay: %v", err)
	}
	repResp.Body.Close()
	if repResp.StatusCode != 200 {
		t.Fatalf("expected 200 on DLQ replay, got %d", repResp.StatusCode)
	}

	// Verify alert webhook was triggered
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && alertHits.Load() == 0 {
		time.Sleep(20 * time.Millisecond)
	}
	if alertHits.Load() == 0 {
		t.Fatal("expected ops alert webhook to be called on DLQ / circuit trip")
	}

	// Hot reload manifest with a brand-new slug "orders" and tight rate limit (1/s, burst 2)
	writeManifest("orders", 1)
	reloadResp, err := http.Post(ui.URL+"/api/reload", "application/json", nil)
	if err != nil {
		t.Fatalf("POST /api/reload: %v", err)
	}
	reloadResp.Body.Close()
	if reloadResp.StatusCode != 200 {
		t.Fatalf("expected 200 on hot reload, got %d", reloadResp.StatusCode)
	}

	// First 2 requests to new slug "orders" succeed (burst=2); 3rd hits 429 rate limit!
	got429 := false
	for i := 0; i < 4; i++ {
		r, err := http.Post(ingress.URL+"/i/orders", "application/json", bytes.NewBufferString(`{"order":1}`))
		if err != nil {
			t.Fatalf("post orders %d: %v", i, err)
		}
		r.Body.Close()
		if r.StatusCode == http.StatusTooManyRequests {
			got429 = true
		}
	}
	if !got429 {
		t.Fatal("expected 429 Too Many Requests after hot-reloading tight rate limit")
	}
}

func TestProduction_FastEdgeEncryptedWALAutoRedeliveryAfterCrash(t *testing.T) {
	walDir := t.TempDir()
	encKey := make([]byte, 32)
	_, _ = rand.Read(encKey)
	secret := "crash-test-secret-" + signing.FastRandomHex(8)

	// Phase 1: Target is completely blocked/paused so accepted events stay PENDING in WAL.
	blockTarget := make(chan struct{})
	var phase1Hits atomic.Int32
	pausedTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		phase1Hits.Add(1)
		<-blockTarget
		w.WriteHeader(http.StatusServiceUnavailable)
	}))

	srv1, err := NewWithError(Config{
		ForwardURLs:      []string{pausedTarget.URL},
		Provider:         signing.ProviderStripe,
		IngressSecret:    secret,
		WALDir:           walDir,
		WALSyncMode:      wal.SyncGroupCommit,
		WALEncryptionKey: encKey,
		WorkerCount:      1,
		MaxRetries:       0,
		Quiet:            true,
		Output:           io.Discard,
	})
	if err != nil {
		t.Fatalf("srv1 NewWithError: %v", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	fastSrv := fastedge.NewServer(fastedge.ServerConfig{Handler: srv1.FastIngressHandler()})
	go func() { _ = fastSrv.Serve(ln) }()

	const total = 32
	payload := signing.SamplePayload(signing.ProviderStripe, time.Now().UTC())
	signed, err := signing.SignRequest(signing.ProviderStripe, secret, payload, time.Now().UTC())
	if err != nil {
		t.Fatalf("SignRequest: %v", err)
	}
	wire := fastedge.BuildWireRequest("POST", "/i/stripe", ln.Addr().String(), signed.Headers, payload)

	pc, err := fastedge.DialPipe(ln.Addr().String(), 3*time.Second)
	if err != nil {
		t.Fatalf("DialPipe: %v", err)
	}
	ok2xx, non2xx, err := pc.DoPipeline(wire, total)
	pc.Close()
	if err != nil || ok2xx != total || non2xx != 0 {
		t.Fatalf("expected %d/0 accepted via fastedge, got %d/%d err=%v", total, ok2xx, non2xx, err)
	}

	// Simulate abrupt stop before delivery finishes: close fastSrv, unblock target with 503?
	// Even cleaner: close WAL directly after stopping ingress BEFORE unblocking worker so
	// pending events never get RecordDelivered!
	_ = fastSrv.Close()
	// Close the WAL lanes directly while the 1 worker is stuck on blockTarget (so 31 events stay PENDING in WAL!).
	_ = srv1.walLog.Close()
	close(blockTarget)
	pausedTarget.Close()
	_ = srv1.Close()

	// Phase 2: Restart gateway pointing at a healthy receiver on the SAME encrypted WAL dir!
	var delivered atomic.Int32
	healthyTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		delivered.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer healthyTarget.Close()

	srv2, err := NewWithError(Config{
		ForwardURLs:      []string{healthyTarget.URL},
		Provider:         signing.ProviderStripe,
		IngressSecret:    secret,
		WALDir:           walDir,
		WALSyncMode:      wal.SyncGroupCommit,
		WALEncryptionKey: encKey,
		WorkerCount:      16,
		MaxRetries:       2,
		Quiet:            true,
		Output:           io.Discard,
	})
	if err != nil {
		t.Fatalf("srv2 restart NewWithError: %v", err)
	}
	defer srv2.Close()

	if srv2.RecoveredPendingCount() < total-1 {
		t.Fatalf("expected at least %d recovered pending events, got %d", total-1, srv2.RecoveredPendingCount())
	}

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && delivered.Load() < int32(srv2.RecoveredPendingCount()) {
		time.Sleep(20 * time.Millisecond)
	}
	if delivered.Load() < int32(srv2.RecoveredPendingCount()) {
		t.Fatalf("expected all %d recovered pending events delivered automatically, got %d",
			srv2.RecoveredPendingCount(), delivered.Load())
	}
}

func formatFloatJSON(f float64) string {
	b, _ := json.Marshal(f)
	return string(b)
}
