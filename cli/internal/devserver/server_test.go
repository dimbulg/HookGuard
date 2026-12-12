package devserver

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dimbulg/HookGuard/cli/internal/signing"
)

func TestDevServer_VerifyForwardAndReplay(t *testing.T) {
	var hits atomic.Int32
	var gotWebhookSig atomic.Value
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		gotWebhookSig.Store(r.Header.Get("webhook-signature"))
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"received":true}`)
	}))
	defer target.Close()

	outboundSecret := "whsec_" + base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	srv := New(Config{
		IngressPort:    18080,
		UIPort:         14040,
		ForwardURLs:    []string{target.URL},
		Provider:       signing.ProviderStripe,
		IngressSecret:  "whsec_stripe_local",
		OutboundSecret: outboundSecret,
		Output:         io.Discard,
	})

	ingressSrv := httptest.NewServer(srv.IngressHandler())
	defer ingressSrv.Close()
	uiSrv := httptest.NewServer(srv.UIHandler())
	defer uiSrv.Close()

	// 1. Unsigned request should be rejected with 401
	badResp, err := http.Post(ingressSrv.URL+"/i/payments", "application/json", bytes.NewBufferString(`{"a":1}`))
	if err != nil {
		t.Fatalf("bad request failed: %v", err)
	}
	badResp.Body.Close()
	if badResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for missing signature, got %d", badResp.StatusCode)
	}

	// 2. Signed Stripe request should return 202 and forward with Standard Webhooks signature
	payload := signing.SamplePayload(signing.ProviderStripe, time.Now().UTC())
	signed, err := signing.SignRequest(signing.ProviderStripe, "whsec_stripe_local", payload, time.Now().UTC())
	if err != nil {
		t.Fatalf("SignRequest failed: %v", err)
	}
	req, _ := http.NewRequest(http.MethodPost, ingressSrv.URL+"/i/payments", bytes.NewReader(signed.Payload))
	req.Header = signed.Headers
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("signed request failed: %v", err)
	}
	var accepted map[string]string
	_ = json.NewDecoder(resp.Body).Decode(&accepted)
	resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202, got %d", resp.StatusCode)
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && hits.Load() < 1 {
		time.Sleep(20 * time.Millisecond)
	}
	if hits.Load() != 1 {
		t.Fatalf("expected 1 forwarded delivery, got %d", hits.Load())
	}
	if sig, _ := gotWebhookSig.Load().(string); sig == "" {
		t.Fatalf("expected outbound Standard Webhooks webhook-signature header")
	}

	// 3. Replay via UI API should deliver a second time
	replayResp, err := http.Post(uiSrv.URL+"/api/events/"+accepted["delivery_id"]+"/replay", "application/json", nil)
	if err != nil {
		t.Fatalf("replay request failed: %v", err)
	}
	replayResp.Body.Close()
	if replayResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on replay, got %d", replayResp.StatusCode)
	}
	if hits.Load() != 2 {
		t.Fatalf("expected 2 total hits after replay, got %d", hits.Load())
	}

	// 4. Edit & Replay via UI API should deliver overridden payload
	editedPayload := `{"edited":true,"amount":9999}`
	editBody, _ := json.Marshal(map[string]any{"payload": editedPayload})
	editResp, err := http.Post(uiSrv.URL+"/api/events/"+accepted["delivery_id"]+"/replay", "application/json", bytes.NewReader(editBody))
	if err != nil {
		t.Fatalf("edit replay failed: %v", err)
	}
	editResp.Body.Close()
	if editResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on edit replay, got %d", editResp.StatusCode)
	}
	if hits.Load() != 3 {
		t.Fatalf("expected 3 total hits after edited replay, got %d", hits.Load())
	}
}

func TestDevServer_PerSlugRouting(t *testing.T) {
	var billingHits, ciHits atomic.Int32
	billingSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		billingHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer billingSrv.Close()
	ciSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		ciHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer ciSrv.Close()

	srv := New(Config{
		Routes: map[string][]string{
			"stripe": {billingSrv.URL},
			"github": {ciSrv.URL},
		},
		Output: io.Discard,
	})
	ingressSrv := httptest.NewServer(srv.IngressHandler())
	defer ingressSrv.Close()

	resp, err := http.Post(ingressSrv.URL+"/i/stripe", "application/json", bytes.NewBufferString(`{"type":"invoice.paid"}`))
	if err != nil {
		t.Fatalf("post stripe failed: %v", err)
	}
	resp.Body.Close()
	resp2, err := http.Post(ingressSrv.URL+"/i/github", "application/json", bytes.NewBufferString(`{"ref":"refs/heads/main"}`))
	if err != nil {
		t.Fatalf("post github failed: %v", err)
	}
	resp2.Body.Close()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && (billingHits.Load() < 1 || ciHits.Load() < 1) {
		time.Sleep(20 * time.Millisecond)
	}
	if billingHits.Load() != 1 || ciHits.Load() != 1 {
		t.Fatalf("expected 1 hit per routed service, got billing=%d ci=%d", billingHits.Load(), ciHits.Load())
	}
}
