package main

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
)

func TestSlugRegexValidation(t *testing.T) {
	tests := []struct {
		slug  string
		valid bool
	}{
		{"abc123", true},
		{"my-hook", true},
		{"my_hook", true},
		{"ABC123", true},
		{"a1B2c3D4", true},
		{"", false},
		{"has space", false},
		{"has/slash", false},
		{"has@at", false},
		{strings.Repeat("a", 32), true},
		{strings.Repeat("a", 33), false},
	}
	for _, tt := range tests {
		got := slugRegex.MatchString(tt.slug)
		if got != tt.valid {
			t.Errorf("slugRegex.MatchString(%q) = %v, want %v", tt.slug, got, tt.valid)
		}
	}
}

func TestHandleIngressInvalidSlug(t *testing.T) {
	// No Redis client needed — invalid slug is rejected before any Redis interaction
	req := httptest.NewRequest(http.MethodPost, "/i/bad.slug", strings.NewReader("body"))
	w := httptest.NewRecorder()
	handleIngress(w, req)
	if w.Code != http.StatusBadRequest {
		t.Errorf("expected 400 for invalid slug, got %d", w.Code)
	}
}

func TestHandleIngressMissingSlug(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/i/", strings.NewReader("body"))
	w := httptest.NewRecorder()
	handleIngress(w, req)
	if w.Code != http.StatusNotFound {
		t.Errorf("expected 404 for missing slug, got %d", w.Code)
	}
}

func signPayloadHex(secret string, payload []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(payload)
	return hex.EncodeToString(mac.Sum(nil))
}

func encryptEndpointSecretForTest(t *testing.T, key []byte, secret string) ([]byte, []byte) {
	t.Helper()
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatalf("new cipher: %v", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatalf("new gcm: %v", err)
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := cryptorand.Read(nonce); err != nil {
		t.Fatalf("nonce: %v", err)
	}
	ciphertext := gcm.Seal(nil, nonce, []byte(secret), nil)
	return ciphertext, nonce
}

func TestDecryptEndpointHMACSecretReturnsEmptyWhenEnvelopeMissing(t *testing.T) {
	secret, err := decryptEndpointHMACSecret(nil, nil, "")
	if err != nil {
		t.Fatalf("expected nil error for missing envelope, got %v", err)
	}
	if secret != "" {
		t.Fatalf("expected empty secret for missing envelope, got %q", secret)
	}
}

func TestDecryptEndpointHMACSecretFailsWhenKeyMissing(t *testing.T) {
	origKey := encryptionKey
	encryptionKey = nil
	defer func() { encryptionKey = origKey }()

	key := []byte("0123456789abcdef0123456789abcdef")
	ciphertext, nonce := encryptEndpointSecretForTest(t, key, "secret")
	_, err := decryptEndpointHMACSecret(ciphertext, nonce, encryptionVersion)
	if err == nil {
		t.Fatal("expected decrypt error when HOOKGUARD_ENCRYPTION_KEY is missing")
	}
}

func TestDecryptEndpointHMACSecretDecryptsEncryptedValue(t *testing.T) {
	origKey := encryptionKey
	encryptionKey = []byte("0123456789abcdef0123456789abcdef")
	defer func() { encryptionKey = origKey }()

	ciphertext, nonce := encryptEndpointSecretForTest(t, encryptionKey, "super-secret")
	secret, err := decryptEndpointHMACSecret(ciphertext, nonce, encryptionVersion)
	if err != nil {
		t.Fatalf("decrypt secret: %v", err)
	}
	if secret != "super-secret" {
		t.Fatalf("expected decrypted secret super-secret, got %q", secret)
	}
}

func TestHandleIngressRejectsUnknownEndpointWhenPolicyLookupEnabled(t *testing.T) {
	origResolve := resolveIngressPolicyFn
	origDB := dbClient
	resolveIngressPolicyFn = func(context.Context, string) (ingressEndpointPolicy, bool, error) {
		return ingressEndpointPolicy{}, false, nil
	}
	dbClient = &sql.DB{}
	defer func() {
		resolveIngressPolicyFn = origResolve
		dbClient = origDB
	}()

	req := httptest.NewRequest(http.MethodPost, "/i/knownslug", strings.NewReader(`{"ok":true}`))
	w := httptest.NewRecorder()
	handleIngress(w, req)

	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown endpoint policy, got %d", w.Code)
	}
}

func TestHandleIngressRejectsSourceIPOutsideAllowlist(t *testing.T) {
	origResolve := resolveIngressPolicyFn
	origDB := dbClient
	_, allowedNet, err := net.ParseCIDR("203.0.113.0/24")
	if err != nil {
		t.Fatalf("parse cidr: %v", err)
	}
	resolveIngressPolicyFn = func(context.Context, string) (ingressEndpointPolicy, bool, error) {
		return ingressEndpointPolicy{
			endpointActive: true,
			ipAllowlist:    []*net.IPNet{allowedNet},
		}, true, nil
	}
	dbClient = &sql.DB{}
	defer func() {
		resolveIngressPolicyFn = origResolve
		dbClient = origDB
	}()

	req := httptest.NewRequest(http.MethodPost, "/i/slug", strings.NewReader(`{"ok":true}`))
	req.RemoteAddr = "198.51.100.10:1234"
	w := httptest.NewRecorder()
	handleIngress(w, req)

	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for disallowed source IP, got %d", w.Code)
	}
}

func TestHandleIngressRejectsUnsupportedContentTypeByPolicy(t *testing.T) {
	origResolve := resolveIngressPolicyFn
	origDB := dbClient
	resolveIngressPolicyFn = func(context.Context, string) (ingressEndpointPolicy, bool, error) {
		return ingressEndpointPolicy{
			endpointActive:       true,
			contentTypeAllowlist: []string{"application/json"},
		}, true, nil
	}
	dbClient = &sql.DB{}
	defer func() {
		resolveIngressPolicyFn = origResolve
		dbClient = origDB
	}()

	req := httptest.NewRequest(http.MethodPost, "/i/slug", strings.NewReader(`event=1`))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	handleIngress(w, req)

	if w.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("expected 415 for unsupported content-type, got %d", w.Code)
	}
}

func TestHandleIngressRejectsMethodOutsideAllowlist(t *testing.T) {
	origResolve := resolveIngressPolicyFn
	origDB := dbClient
	resolveIngressPolicyFn = func(context.Context, string) (ingressEndpointPolicy, bool, error) {
		return ingressEndpointPolicy{
			endpointActive:  true,
			methodAllowlist: []string{"POST"},
		}, true, nil
	}
	dbClient = &sql.DB{}
	defer func() {
		resolveIngressPolicyFn = origResolve
		dbClient = origDB
	}()

	req := httptest.NewRequest(http.MethodPut, "/i/slug", strings.NewReader(`{"ok":true}`))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	handleIngress(w, req)

	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for disallowed method, got %d", w.Code)
	}
	if allow := w.Header().Get("Allow"); allow != "POST" {
		t.Fatalf("expected Allow header POST, got %q", allow)
	}
}

func TestHandleIngressRejectsPayloadAboveEndpointPolicyLimit(t *testing.T) {
	origResolve := resolveIngressPolicyFn
	origDB := dbClient
	resolveIngressPolicyFn = func(context.Context, string) (ingressEndpointPolicy, bool, error) {
		return ingressEndpointPolicy{
			endpointActive:  true,
			maxPayloadBytes: 8,
		}, true, nil
	}
	dbClient = &sql.DB{}
	defer func() {
		resolveIngressPolicyFn = origResolve
		dbClient = origDB
	}()

	req := httptest.NewRequest(http.MethodPost, "/i/slug", strings.NewReader(`{"payload":"too-large"}`))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	handleIngress(w, req)

	if w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for payload above endpoint max, got %d", w.Code)
	}
}

func TestHandleIngressAppliesEndpointPolicyRateLimit(t *testing.T) {
	origResolve := resolveIngressPolicyFn
	origDB := dbClient
	origEnqueue := enqueueEventFn
	origPolicyRateWin := endpointPolicyRateWin
	origPolicyRateGC := endpointPolicyRateGC
	origPolicyRateMax := endpointPolicyRateMax

	resolveIngressPolicyFn = func(context.Context, string) (ingressEndpointPolicy, bool, error) {
		return ingressEndpointPolicy{
			endpointActive: true,
			rateLimitRPS:   1,
		}, true, nil
	}
	enqueueEventFn = func(context.Context, []byte) error { return nil }
	dbClient = &sql.DB{}
	endpointPolicyRateWin = map[string]localRateWindow{}
	endpointPolicyRateGC = 0
	endpointPolicyRateMax = endpointPolicyCacheMaxEntriesDefault

	defer func() {
		resolveIngressPolicyFn = origResolve
		dbClient = origDB
		enqueueEventFn = origEnqueue
		endpointPolicyRateWin = origPolicyRateWin
		endpointPolicyRateGC = origPolicyRateGC
		endpointPolicyRateMax = origPolicyRateMax
	}()

	req1 := httptest.NewRequest(http.MethodPost, "/i/slug", strings.NewReader(`{"ok":1}`))
	req1.Header.Set("Content-Type", "application/json")
	w1 := httptest.NewRecorder()
	handleIngress(w1, req1)
	if w1.Code != http.StatusAccepted {
		t.Fatalf("expected first request accepted, got %d", w1.Code)
	}

	req2 := httptest.NewRequest(http.MethodPost, "/i/slug", strings.NewReader(`{"ok":2}`))
	req2.Header.Set("Content-Type", "application/json")
	w2 := httptest.NewRecorder()
	handleIngress(w2, req2)
	if w2.Code != http.StatusTooManyRequests {
		t.Fatalf("expected second request rate limited, got %d", w2.Code)
	}
}

func TestHandleIngressRejectsMissingHMACSignature(t *testing.T) {
	origResolve := resolveIngressPolicyFn
	origDB := dbClient
	resolveIngressPolicyFn = func(context.Context, string) (ingressEndpointPolicy, bool, error) {
		return ingressEndpointPolicy{
			endpointActive:  true,
			hmacSecret:      "secret",
			signatureHeader: "X-HookGuard-Signature-256",
		}, true, nil
	}
	dbClient = &sql.DB{}
	defer func() {
		resolveIngressPolicyFn = origResolve
		dbClient = origDB
	}()

	req := httptest.NewRequest(http.MethodPost, "/i/slug", strings.NewReader(`{"ok":true}`))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	handleIngress(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for missing signature, got %d", w.Code)
	}
}

func TestHandleIngressAcceptsValidHMACSignature(t *testing.T) {
	origResolve := resolveIngressPolicyFn
	origDB := dbClient
	origEnqueue := enqueueEventFn
	resolveIngressPolicyFn = func(context.Context, string) (ingressEndpointPolicy, bool, error) {
		return ingressEndpointPolicy{
			endpointActive:  true,
			hmacSecret:      "secret",
			signatureHeader: "X-HookGuard-Signature-256",
		}, true, nil
	}
	enqueueEventFn = func(context.Context, []byte) error { return nil }
	dbClient = &sql.DB{}
	defer func() {
		resolveIngressPolicyFn = origResolve
		dbClient = origDB
		enqueueEventFn = origEnqueue
	}()

	body := []byte(`{"ok":true}`)
	req := httptest.NewRequest(http.MethodPost, "/i/slug", strings.NewReader(string(body)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-HookGuard-Signature-256", "sha256="+signPayloadHex("secret", body))
	w := httptest.NewRecorder()
	handleIngress(w, req)

	if w.Code != http.StatusAccepted {
		t.Fatalf("expected 202 for valid signature, got %d", w.Code)
	}
}

func TestHandleIngressAcceptsValidPreviousHMACSignatureDuringRotationGrace(t *testing.T) {
	origResolve := resolveIngressPolicyFn
	origDB := dbClient
	origEnqueue := enqueueEventFn
	resolveIngressPolicyFn = func(context.Context, string) (ingressEndpointPolicy, bool, error) {
		return ingressEndpointPolicy{
			endpointActive:  true,
			hmacSecret:      "new-secret",
			hmacSecrets:     []string{"new-secret", "old-secret"},
			signatureHeader: "X-HookGuard-Signature-256",
		}, true, nil
	}
	enqueueEventFn = func(context.Context, []byte) error { return nil }
	dbClient = &sql.DB{}
	defer func() {
		resolveIngressPolicyFn = origResolve
		dbClient = origDB
		enqueueEventFn = origEnqueue
	}()

	body := []byte(`{"ok":true}`)
	req := httptest.NewRequest(http.MethodPost, "/i/slug", strings.NewReader(string(body)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-HookGuard-Signature-256", "sha256="+signPayloadHex("old-secret", body))
	w := httptest.NewRecorder()
	handleIngress(w, req)

	if w.Code != http.StatusAccepted {
		t.Fatalf("expected 202 for previous HMAC secret during grace, got %d", w.Code)
	}
}

func TestHandleIngressQueuesEventReferenceWhenDBPolicyPresent(t *testing.T) {
	origResolve := resolveIngressPolicyFn
	origDB := dbClient
	origEnqueue := enqueueEventFn
	origPersist := persistIngressEventFn
	resolveIngressPolicyFn = func(context.Context, string) (ingressEndpointPolicy, bool, error) {
		return ingressEndpointPolicy{
			endpointActive: true,
			endpointID:     "123e4567-e89b-12d3-a456-426614174000",
		}, true, nil
	}
	dbClient = &sql.DB{}

	var persisted EventPayload
	var queued EventPayload
	persistIngressEventFn = func(_ context.Context, endpointID string, event EventPayload) error {
		if endpointID != "123e4567-e89b-12d3-a456-426614174000" {
			t.Fatalf("unexpected endpoint id for persistence: %q", endpointID)
		}
		persisted = event
		return nil
	}
	enqueueEventFn = func(_ context.Context, payload []byte) error {
		if err := json.Unmarshal(payload, &queued); err != nil {
			t.Fatalf("unmarshal queued event: %v", err)
		}
		return nil
	}
	defer func() {
		resolveIngressPolicyFn = origResolve
		dbClient = origDB
		enqueueEventFn = origEnqueue
		persistIngressEventFn = origPersist
	}()

	req := httptest.NewRequest(http.MethodPost, "/i/slug", strings.NewReader(`{"ok":true}`))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	handleIngress(w, req)

	if w.Code != http.StatusAccepted {
		t.Fatalf("expected 202, got %d", w.Code)
	}
	if persisted.EventID == "" {
		t.Fatal("expected persisted event_id to be populated")
	}
	if queued.EventID == "" {
		t.Fatal("expected queued event_id to be populated")
	}
	if queued.EventID != persisted.EventID {
		t.Fatalf("expected queue event_id %q to match persisted event_id %q", queued.EventID, persisted.EventID)
	}
	if len(queued.Payload) != 0 {
		t.Fatalf("expected compact queue envelope without payload bytes, got %d bytes", len(queued.Payload))
	}
	if len(queued.Headers) != 0 {
		t.Fatalf("expected compact queue envelope without headers, got %d", len(queued.Headers))
	}
	if queued.PayloadEncrypted != nil || queued.HeadersEncrypted != nil {
		t.Fatal("expected compact queue envelope without encrypted payload blobs")
	}
}

func TestHandleIngressReturns503WhenEventPersistenceFails(t *testing.T) {
	origResolve := resolveIngressPolicyFn
	origDB := dbClient
	origEnqueue := enqueueEventFn
	origPersist := persistIngressEventFn
	resolveIngressPolicyFn = func(context.Context, string) (ingressEndpointPolicy, bool, error) {
		return ingressEndpointPolicy{
			endpointActive: true,
			endpointID:     "123e4567-e89b-12d3-a456-426614174000",
		}, true, nil
	}
	dbClient = &sql.DB{}

	enqueueCalled := false
	persistIngressEventFn = func(context.Context, string, EventPayload) error {
		return fmt.Errorf("db write failed")
	}
	enqueueEventFn = func(context.Context, []byte) error {
		enqueueCalled = true
		return nil
	}
	defer func() {
		resolveIngressPolicyFn = origResolve
		dbClient = origDB
		enqueueEventFn = origEnqueue
		persistIngressEventFn = origPersist
	}()

	req := httptest.NewRequest(http.MethodPost, "/i/slug", strings.NewReader(`{"ok":true}`))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	handleIngress(w, req)

	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when event persistence fails, got %d", w.Code)
	}
	if enqueueCalled {
		t.Fatal("expected enqueue to be skipped when event persistence fails")
	}
}

func TestHandleIngressRejectsWhenBacklogExceeded(t *testing.T) {
	resetBacklogGuardState("")
	origMaxBacklog := maxStreamBacklog
	origDepth := streamBacklogDepth
	origLag := streamBacklogLag
	origPending := streamBacklogPending
	origHasLag := streamBacklogHasLag
	origMemPressure := streamMemoryPressure
	origHasMem := streamHasMemory
	origAdaptive := backlogAdaptiveMem
	origFailOpen := backlogGuardFailOpen
	origHyst := backlogGuardHystP
	origUpdated := streamBacklogUpdated
	maxStreamBacklog = 10
	streamBacklogDepth = 1000
	streamBacklogLag = 12
	streamBacklogPending = 1
	streamBacklogHasLag = true
	streamMemoryPressure = 0
	streamHasMemory = false
	backlogAdaptiveMem = false
	backlogGuardFailOpen = true
	backlogGuardHystP = 20
	streamBacklogUpdated = time.Now().UTC()
	defer func() {
		maxStreamBacklog = origMaxBacklog
		streamBacklogDepth = origDepth
		streamBacklogLag = origLag
		streamBacklogPending = origPending
		streamBacklogHasLag = origHasLag
		streamMemoryPressure = origMemPressure
		streamHasMemory = origHasMem
		backlogAdaptiveMem = origAdaptive
		backlogGuardFailOpen = origFailOpen
		backlogGuardHystP = origHyst
		streamBacklogUpdated = origUpdated
		resetBacklogGuardState("")
	}()

	req := httptest.NewRequest(http.MethodPost, "/i/test-slug", strings.NewReader("body"))
	w := httptest.NewRecorder()
	handleIngress(w, req)

	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when stream backlog limit is exceeded, got %d", w.Code)
	}
	if got := w.Header().Get("Retry-After"); got != "1" {
		t.Fatalf("expected Retry-After header to be set to 1, got %q", got)
	}
}

func TestHandleIngressQueueingIgnoresCanceledRequestContext(t *testing.T) {
	origEnqueue := enqueueEventFn
	origQueueBaseCtx := ingressQueueBaseCtx
	enqueueCalled := false
	enqueueEventFn = func(ctx context.Context, _ []byte) error {
		enqueueCalled = true
		if err := ctx.Err(); err != nil {
			return err
		}
		return nil
	}
	ingressQueueBaseCtx = context.Background()
	defer func() {
		enqueueEventFn = origEnqueue
		ingressQueueBaseCtx = origQueueBaseCtx
	}()

	reqCtx, cancel := context.WithCancel(context.Background())
	cancel()

	req := httptest.NewRequest(http.MethodPost, "/i/test-slug", strings.NewReader(`{"ok":true}`)).WithContext(reqCtx)
	w := httptest.NewRecorder()
	handleIngress(w, req)

	if !enqueueCalled {
		t.Fatal("expected queue enqueue to be attempted even with canceled request context")
	}
	if w.Code != http.StatusAccepted {
		t.Fatalf("expected 202 when enqueue succeeds despite canceled request context, got %d", w.Code)
	}
}

func TestHopByHopHeadersFiltered(t *testing.T) {
	headers := map[string]bool{
		"Connection":          true,
		"Keep-Alive":          true,
		"Transfer-Encoding":   true,
		"Upgrade":             true,
		"Proxy-Authenticate":  true,
		"Proxy-Authorization": true,
	}
	for h := range headers {
		if !hopByHopHeaders[h] {
			t.Errorf("expected hop-by-hop header %q to be in filter list", h)
		}
	}
}

func TestHandleHealth(t *testing.T) {
	// With nil Redis client, the health check should return 503 without panicking
	origClient := redisClient
	redisClient = nil
	defer func() { redisClient = origClient }()

	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	w := httptest.NewRecorder()
	handleHealth(w, req)
	if w.Code != http.StatusServiceUnavailable {
		t.Errorf("expected 503 when Redis is unavailable, got %d", w.Code)
	}
}

func TestHandleLivenessAlwaysOK(t *testing.T) {
	origClient := redisClient
	redisClient = nil
	defer func() { redisClient = origClient }()

	req := httptest.NewRequest(http.MethodGet, "/livez", nil)
	w := httptest.NewRecorder()
	handleLiveness(w, req)
	if w.Code != http.StatusOK {
		t.Errorf("expected 200 from liveness probe, got %d", w.Code)
	}
}

func TestIsStreamBacklogLimitExceededIgnoresStaleSnapshot(t *testing.T) {
	resetBacklogGuardState("")
	origMaxBacklog := maxStreamBacklog
	origPoll := streamBacklogPoll
	origDepth := streamBacklogDepth
	origLag := streamBacklogLag
	origPending := streamBacklogPending
	origHasLag := streamBacklogHasLag
	origMemPressure := streamMemoryPressure
	origHasMem := streamHasMemory
	origAdaptive := backlogAdaptiveMem
	origFailOpen := backlogGuardFailOpen
	origHyst := backlogGuardHystP
	origUpdated := streamBacklogUpdated
	maxStreamBacklog = 10
	streamBacklogPoll = 100 * time.Millisecond
	streamBacklogDepth = 100
	streamBacklogLag = 100
	streamBacklogPending = 1
	streamBacklogHasLag = true
	streamMemoryPressure = 0
	streamHasMemory = false
	backlogAdaptiveMem = false
	backlogGuardFailOpen = true
	backlogGuardHystP = 20
	streamBacklogUpdated = time.Now().UTC().Add(-2 * time.Second)
	defer func() {
		maxStreamBacklog = origMaxBacklog
		streamBacklogPoll = origPoll
		streamBacklogDepth = origDepth
		streamBacklogLag = origLag
		streamBacklogPending = origPending
		streamBacklogHasLag = origHasLag
		streamMemoryPressure = origMemPressure
		streamHasMemory = origHasMem
		backlogAdaptiveMem = origAdaptive
		backlogGuardFailOpen = origFailOpen
		backlogGuardHystP = origHyst
		streamBacklogUpdated = origUpdated
		resetBacklogGuardState("")
	}()

	exceeded, _, _, _, _, _, _, reason := isStreamBacklogLimitExceeded(time.Now().UTC())
	if exceeded {
		t.Fatal("expected stale backlog snapshot to fail-open")
	}
	if reason != "snapshot_stale" {
		t.Fatalf("expected snapshot_stale reason, got %q", reason)
	}
}

func TestIsStreamBacklogLimitExceededFailsOpenWithoutLagSnapshot(t *testing.T) {
	resetBacklogGuardState("")
	origMaxBacklog := maxStreamBacklog
	origPoll := streamBacklogPoll
	origDepth := streamBacklogDepth
	origLag := streamBacklogLag
	origPending := streamBacklogPending
	origHasLag := streamBacklogHasLag
	origMemPressure := streamMemoryPressure
	origHasMem := streamHasMemory
	origAdaptive := backlogAdaptiveMem
	origFailOpen := backlogGuardFailOpen
	origHyst := backlogGuardHystP
	origUpdated := streamBacklogUpdated
	maxStreamBacklog = 10
	streamBacklogPoll = 100 * time.Millisecond
	streamBacklogDepth = 100000 // XLEN can be huge historically
	streamBacklogLag = 0
	streamBacklogPending = 0
	streamBacklogHasLag = false
	streamMemoryPressure = 0
	streamHasMemory = false
	backlogAdaptiveMem = false
	backlogGuardFailOpen = true
	backlogGuardHystP = 20
	streamBacklogUpdated = time.Now().UTC()
	defer func() {
		maxStreamBacklog = origMaxBacklog
		streamBacklogPoll = origPoll
		streamBacklogDepth = origDepth
		streamBacklogLag = origLag
		streamBacklogPending = origPending
		streamBacklogHasLag = origHasLag
		streamMemoryPressure = origMemPressure
		streamHasMemory = origHasMem
		backlogAdaptiveMem = origAdaptive
		backlogGuardFailOpen = origFailOpen
		backlogGuardHystP = origHyst
		streamBacklogUpdated = origUpdated
		resetBacklogGuardState("")
	}()

	exceeded, _, _, _, _, _, _, reason := isStreamBacklogLimitExceeded(time.Now().UTC())
	if exceeded {
		t.Fatal("expected backlog guard to fail-open when forwarder group lag snapshot is unavailable")
	}
	if reason != "lag_unavailable" {
		t.Fatalf("expected lag_unavailable reason, got %q", reason)
	}
}

func TestIsStreamBacklogLimitExceededFailsClosedWithoutLagSnapshot(t *testing.T) {
	resetBacklogGuardState("")
	origMaxBacklog := maxStreamBacklog
	origPoll := streamBacklogPoll
	origDepth := streamBacklogDepth
	origLag := streamBacklogLag
	origPending := streamBacklogPending
	origHasLag := streamBacklogHasLag
	origMemPressure := streamMemoryPressure
	origHasMem := streamHasMemory
	origAdaptive := backlogAdaptiveMem
	origFailOpen := backlogGuardFailOpen
	origHyst := backlogGuardHystP
	origUpdated := streamBacklogUpdated
	maxStreamBacklog = 10
	streamBacklogPoll = 100 * time.Millisecond
	streamBacklogDepth = 100000
	streamBacklogLag = 0
	streamBacklogPending = 0
	streamBacklogHasLag = false
	streamMemoryPressure = 0
	streamHasMemory = false
	backlogAdaptiveMem = false
	backlogGuardFailOpen = false
	backlogGuardHystP = 20
	streamBacklogUpdated = time.Now().UTC()
	defer func() {
		maxStreamBacklog = origMaxBacklog
		streamBacklogPoll = origPoll
		streamBacklogDepth = origDepth
		streamBacklogLag = origLag
		streamBacklogPending = origPending
		streamBacklogHasLag = origHasLag
		streamMemoryPressure = origMemPressure
		streamHasMemory = origHasMem
		backlogAdaptiveMem = origAdaptive
		backlogGuardFailOpen = origFailOpen
		backlogGuardHystP = origHyst
		streamBacklogUpdated = origUpdated
		resetBacklogGuardState("")
	}()

	exceeded, _, _, signal, _, _, _, reason := isStreamBacklogLimitExceeded(time.Now().UTC())
	if !exceeded {
		t.Fatal("expected backlog guard to fail-closed when lag snapshot is unavailable")
	}
	if signal != 0 {
		t.Fatalf("expected zero backlog signal for unavailable snapshot, got %d", signal)
	}
	if reason != "lag_unavailable" {
		t.Fatalf("expected lag_unavailable reason, got %q", reason)
	}
}

func TestIsStreamBacklogLimitExceededUsesLagPlusPending(t *testing.T) {
	resetBacklogGuardState("")
	origMaxBacklog := maxStreamBacklog
	origPoll := streamBacklogPoll
	origDepth := streamBacklogDepth
	origLag := streamBacklogLag
	origPending := streamBacklogPending
	origHasLag := streamBacklogHasLag
	origMemPressure := streamMemoryPressure
	origHasMem := streamHasMemory
	origAdaptive := backlogAdaptiveMem
	origFailOpen := backlogGuardFailOpen
	origHyst := backlogGuardHystP
	origUpdated := streamBacklogUpdated
	maxStreamBacklog = 10
	streamBacklogPoll = 100 * time.Millisecond
	streamBacklogDepth = 1000
	streamBacklogLag = 7
	streamBacklogPending = 4
	streamBacklogHasLag = true
	streamMemoryPressure = 0
	streamHasMemory = false
	backlogAdaptiveMem = false
	backlogGuardFailOpen = true
	backlogGuardHystP = 20
	streamBacklogUpdated = time.Now().UTC()
	defer func() {
		maxStreamBacklog = origMaxBacklog
		streamBacklogPoll = origPoll
		streamBacklogDepth = origDepth
		streamBacklogLag = origLag
		streamBacklogPending = origPending
		streamBacklogHasLag = origHasLag
		streamMemoryPressure = origMemPressure
		streamHasMemory = origHasMem
		backlogAdaptiveMem = origAdaptive
		backlogGuardFailOpen = origFailOpen
		backlogGuardHystP = origHyst
		streamBacklogUpdated = origUpdated
		resetBacklogGuardState("")
	}()

	exceeded, lag, pending, signal, depth, threshold, memory, reason := isStreamBacklogLimitExceeded(time.Now().UTC())
	if !exceeded {
		t.Fatal("expected backlog guard to trigger when lag+pending exceeds threshold")
	}
	if lag != 7 || pending != 4 {
		t.Fatalf("unexpected lag/pending values: lag=%d pending=%d", lag, pending)
	}
	if signal != 11 {
		t.Fatalf("expected backlog signal 11, got %d", signal)
	}
	if depth != 1000 {
		t.Fatalf("expected depth 1000, got %d", depth)
	}
	if threshold != 10 {
		t.Fatalf("expected effective threshold 10 without adaptive mode, got %d", threshold)
	}
	if memory != 0 {
		t.Fatalf("expected zero memory pressure when unavailable, got %.4f", memory)
	}
	if reason != "" {
		t.Fatalf("expected empty unavailable reason for normal signal path, got %q", reason)
	}
}

func TestEvaluateBacklogGuardSignalUsesHysteresisWindow(t *testing.T) {
	resetBacklogGuardState("")
	origHyst := backlogGuardHystP
	backlogGuardHystP = 20
	defer func() {
		backlogGuardHystP = origHyst
		resetBacklogGuardState("")
	}()

	if !evaluateBacklogGuardSignal(101, 100) {
		t.Fatal("expected guard to enter shedding mode above threshold")
	}
	if !evaluateBacklogGuardSignal(95, 100) {
		t.Fatal("expected guard to keep shedding above release threshold with hysteresis")
	}
	if evaluateBacklogGuardSignal(79, 100) {
		t.Fatal("expected guard to exit shedding mode below release threshold")
	}
	if evaluateBacklogGuardSignal(99, 100) {
		t.Fatal("expected guard to stay disabled below enter threshold after exit")
	}
}

func TestEvaluateBacklogGuardSignalWithoutHysteresisUsesSingleThreshold(t *testing.T) {
	resetBacklogGuardState("")
	origHyst := backlogGuardHystP
	backlogGuardHystP = 0
	defer func() {
		backlogGuardHystP = origHyst
		resetBacklogGuardState("")
	}()

	if !evaluateBacklogGuardSignal(100, 100) {
		t.Fatal("expected guard to enter shedding mode at threshold")
	}
	if evaluateBacklogGuardSignal(99, 100) {
		t.Fatal("expected guard to exit immediately below threshold when hysteresis is disabled")
	}
}

func TestComputeEffectiveBacklogThresholdAdaptiveMemorySoftAndHard(t *testing.T) {
	origAdaptive := backlogAdaptiveMem
	origSoftP := backlogAdaptiveSoftP
	origHardP := backlogAdaptiveHardP
	origSoftF := backlogAdaptiveSoftF
	origHardF := backlogAdaptiveHardF
	backlogAdaptiveMem = true
	backlogAdaptiveSoftP = 90
	backlogAdaptiveHardP = 95
	backlogAdaptiveSoftF = 50
	backlogAdaptiveHardF = 25
	defer func() {
		backlogAdaptiveMem = origAdaptive
		backlogAdaptiveSoftP = origSoftP
		backlogAdaptiveHardP = origHardP
		backlogAdaptiveSoftF = origSoftF
		backlogAdaptiveHardF = origHardF
	}()

	if got := computeEffectiveBacklogThreshold(100, true, 0.80); got != 100 {
		t.Fatalf("expected base threshold below soft pressure, got %d", got)
	}
	if got := computeEffectiveBacklogThreshold(100, true, 0.91); got != 50 {
		t.Fatalf("expected soft-factor threshold 50, got %d", got)
	}
	if got := computeEffectiveBacklogThreshold(100, true, 0.96); got != 25 {
		t.Fatalf("expected hard-factor threshold 25, got %d", got)
	}
	if got := computeEffectiveBacklogThreshold(100, false, 0.99); got != 100 {
		t.Fatalf("expected base threshold when memory snapshot unavailable, got %d", got)
	}
}

func TestComputeStreamBacklogPollDelayNoJitter(t *testing.T) {
	origJitter := streamBacklogPollJ
	streamBacklogPollJ = 0
	defer func() {
		streamBacklogPollJ = origJitter
	}()

	base := 250 * time.Millisecond
	if got := computeStreamBacklogPollDelay(base); got != base {
		t.Fatalf("expected no-jitter delay %v, got %v", base, got)
	}
}

func TestComputeStreamBacklogPollDelayBounds(t *testing.T) {
	origJitter := streamBacklogPollJ
	origFn := streamBacklogPollJitterInt63nFn
	streamBacklogPollJ = 20
	base := 200 * time.Millisecond
	window := int64((base * time.Duration(streamBacklogPollJ)) / 100) // 40ms
	defer func() {
		streamBacklogPollJ = origJitter
		streamBacklogPollJitterInt63nFn = origFn
	}()

	streamBacklogPollJitterInt63nFn = func(_ int64) int64 { return 0 }
	if got := computeStreamBacklogPollDelay(base); got != 160*time.Millisecond {
		t.Fatalf("expected lower-bound jittered delay 160ms, got %v", got)
	}

	streamBacklogPollJitterInt63nFn = func(_ int64) int64 { return window * 2 }
	if got := computeStreamBacklogPollDelay(base); got != 240*time.Millisecond {
		t.Fatalf("expected upper-bound jittered delay 240ms, got %v", got)
	}
}

func TestComputeStreamBacklogPollDelayMinClamp(t *testing.T) {
	origJitter := streamBacklogPollJ
	origFn := streamBacklogPollJitterInt63nFn
	streamBacklogPollJ = 90
	streamBacklogPollJitterInt63nFn = func(_ int64) int64 { return 0 } // max negative offset
	defer func() {
		streamBacklogPollJ = origJitter
		streamBacklogPollJitterInt63nFn = origFn
	}()

	base := 60 * time.Millisecond
	if got := computeStreamBacklogPollDelay(base); got != 50*time.Millisecond {
		t.Fatalf("expected min-clamped delay 50ms, got %v", got)
	}
}

func TestParseNonNegativeIntEnv(t *testing.T) {
	t.Setenv("INGRESS_TEST_INT", "42")
	if got := parseNonNegativeIntEnv("INGRESS_TEST_INT", 7); got != 42 {
		t.Fatalf("expected 42, got %d", got)
	}

	t.Setenv("INGRESS_TEST_INT", "-1")
	if got := parseNonNegativeIntEnv("INGRESS_TEST_INT", 7); got != 7 {
		t.Fatalf("expected fallback 7 for negative value, got %d", got)
	}

	t.Setenv("INGRESS_TEST_INT", "bad")
	if got := parseNonNegativeIntEnv("INGRESS_TEST_INT", 7); got != 7 {
		t.Fatalf("expected fallback 7 for invalid value, got %d", got)
	}

	if err := os.Unsetenv("INGRESS_TEST_INT"); err != nil {
		t.Fatalf("unset env: %v", err)
	}
	if got := parseNonNegativeIntEnv("INGRESS_TEST_INT", 7); got != 7 {
		t.Fatalf("expected fallback 7 for empty value, got %d", got)
	}
}

func TestAllowLocalRateLimitSlugWindow(t *testing.T) {
	origWindows := localRateWindows
	origCleanup := localRateLastCleanup
	localRateWindows = map[string]localRateWindow{}
	localRateLastCleanup = 0
	defer func() {
		localRateWindows = origWindows
		localRateLastCleanup = origCleanup
	}()

	second := time.Now().UTC().Unix()
	for i := 0; i < perSlugRateLimit; i++ {
		if !allowLocalRateLimit("test-slug", "1.2.3.4", second) {
			t.Fatalf("request %d should be allowed within per-slug limit", i+1)
		}
	}
	if allowLocalRateLimit("test-slug", "1.2.3.4", second) {
		t.Fatal("request above per-slug limit should be rejected")
	}
	if !allowLocalRateLimit("test-slug", "1.2.3.4", second+1) {
		t.Fatal("new second should reset local per-slug limiter")
	}
}

func TestAllowLocalRateLimitIPWindow(t *testing.T) {
	origWindows := localRateWindows
	origCleanup := localRateLastCleanup
	origMaxEntries := localRateMaxEntries
	localRateWindows = map[string]localRateWindow{}
	localRateLastCleanup = 0
	localRateMaxEntries = localRateMaxEntriesDefault
	defer func() {
		localRateWindows = origWindows
		localRateLastCleanup = origCleanup
		localRateMaxEntries = origMaxEntries
	}()

	second := time.Now().UTC().Unix()
	for i := 0; i < perIPRateLimit; i++ {
		slug := fmt.Sprintf("slug-%d", i)
		if !allowLocalRateLimit(slug, "9.8.7.6", second) {
			t.Fatalf("request %d should be allowed within per-IP limit", i+1)
		}
	}
	if allowLocalRateLimit("overflow-slug", "9.8.7.6", second) {
		t.Fatal("request above per-IP limit should be rejected")
	}
}

func TestAllowLocalRateLimitCanDisableLimits(t *testing.T) {
	origWindows := localRateWindows
	origCleanup := localRateLastCleanup
	origMaxEntries := localRateMaxEntries
	origSlugLimit := perSlugRateLimit
	origIPLimit := perIPRateLimit
	localRateWindows = map[string]localRateWindow{}
	localRateLastCleanup = 0
	localRateMaxEntries = localRateMaxEntriesDefault
	perSlugRateLimit = 0
	perIPRateLimit = 0
	defer func() {
		localRateWindows = origWindows
		localRateLastCleanup = origCleanup
		localRateMaxEntries = origMaxEntries
		perSlugRateLimit = origSlugLimit
		perIPRateLimit = origIPLimit
	}()

	second := time.Now().UTC().Unix()
	for i := 0; i < 500; i++ {
		if !allowLocalRateLimit("burst-slug", "9.8.7.6", second) {
			t.Fatalf("request %d should be allowed when limits are disabled", i+1)
		}
	}
	if len(localRateWindows) != 0 {
		t.Fatalf("expected no local limiter key mutation when limits are disabled, got %d entries", len(localRateWindows))
	}
}

func TestGetClientIPTrustedProxyUsesValidXFF(t *testing.T) {
	origTrusted := trustedProxyNets
	_, proxyNet, err := net.ParseCIDR("10.0.0.0/8")
	if err != nil {
		t.Fatalf("parse cidr: %v", err)
	}
	trustedProxyNets = []*net.IPNet{proxyNet}
	defer func() { trustedProxyNets = origTrusted }()

	req := httptest.NewRequest(http.MethodPost, "/i/test", nil)
	req.RemoteAddr = "10.1.2.3:12345"
	req.Header.Set("X-Forwarded-For", "203.0.113.9")

	if got := getClientIP(req); got != "203.0.113.9" {
		t.Fatalf("expected trusted XFF IP, got %q", got)
	}
}

func TestGetClientIPTrustedProxyRejectsInvalidXFF(t *testing.T) {
	origTrusted := trustedProxyNets
	_, proxyNet, err := net.ParseCIDR("10.0.0.0/8")
	if err != nil {
		t.Fatalf("parse cidr: %v", err)
	}
	trustedProxyNets = []*net.IPNet{proxyNet}
	defer func() { trustedProxyNets = origTrusted }()

	req := httptest.NewRequest(http.MethodPost, "/i/test", nil)
	req.RemoteAddr = "10.1.2.3:12345"
	req.Header.Set("X-Forwarded-For", "invalid-ip")

	if got := getClientIP(req); got != "10.1.2.3" {
		t.Fatalf("expected fallback to peer IP, got %q", got)
	}
}

func TestGetClientIPIPv6WithoutPort(t *testing.T) {
	origTrusted := trustedProxyNets
	trustedProxyNets = nil
	defer func() { trustedProxyNets = origTrusted }()

	req := httptest.NewRequest(http.MethodPost, "/i/test", nil)
	req.RemoteAddr = "2001:db8::1"

	if got := getClientIP(req); got != "2001:db8::1" {
		t.Fatalf("expected IPv6 client IP, got %q", got)
	}
}

func TestRateLimitMiddlewareSkipsInvalidSlugLimiterMutation(t *testing.T) {
	origClient := redisClient
	origWindows := localRateWindows
	origCleanup := localRateLastCleanup
	origMaxEntries := localRateMaxEntries
	redisClient = nil
	localRateWindows = map[string]localRateWindow{}
	localRateLastCleanup = 0
	localRateMaxEntries = localRateMaxEntriesDefault
	defer func() {
		redisClient = origClient
		localRateWindows = origWindows
		localRateLastCleanup = origCleanup
		localRateMaxEntries = origMaxEntries
	}()

	nextCalled := false
	mw := rateLimitMiddleware(func(w http.ResponseWriter, r *http.Request) {
		nextCalled = true
		w.WriteHeader(http.StatusNoContent)
	})
	req := httptest.NewRequest(http.MethodPost, "/i/bad.slug", strings.NewReader("x"))
	req.RemoteAddr = "203.0.113.10:5555"
	w := httptest.NewRecorder()
	mw(w, req)

	if !nextCalled {
		t.Fatal("expected middleware to pass invalid slug to handler")
	}
	if len(localRateWindows) != 0 {
		t.Fatalf("expected no local limiter key mutation for invalid slug, got %d entries", len(localRateWindows))
	}
}

func TestRateLimitMiddlewareRedisTimeoutFallsBackToLocalLimiter(t *testing.T) {
	origClient := redisClient
	origRunner := runRateLimitCountersFn
	origTimeout := redisRateLimitTimeout
	origWindows := localRateWindows
	origCleanup := localRateLastCleanup
	origMaxEntries := localRateMaxEntries
	redisClient = &redis.Client{}
	runRateLimitCountersFn = nil
	redisRateLimitTimeout = 12 * time.Millisecond
	localRateWindows = map[string]localRateWindow{}
	localRateLastCleanup = 0
	localRateMaxEntries = localRateMaxEntriesDefault
	defer func() {
		redisClient = origClient
		runRateLimitCountersFn = origRunner
		redisRateLimitTimeout = origTimeout
		localRateWindows = origWindows
		localRateLastCleanup = origCleanup
		localRateMaxEntries = origMaxEntries
	}()

	called := false
	runRateLimitCountersFn = func(ctx context.Context, slugKey, ipKey string) (int64, int64, error) {
		called = true
		deadline, ok := ctx.Deadline()
		if !ok {
			t.Fatal("expected limiter context deadline to be set")
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			t.Fatal("expected positive limiter deadline")
		}
		// Allow scheduling jitter in CI; timeout should still stay in short range.
		if remaining > redisRateLimitTimeout+100*time.Millisecond {
			t.Fatalf("expected short limiter deadline, got %v", remaining)
		}
		return 0, 0, context.DeadlineExceeded
	}

	nextCalled := false
	mw := rateLimitMiddleware(func(w http.ResponseWriter, r *http.Request) {
		nextCalled = true
		w.WriteHeader(http.StatusNoContent)
	})
	req := httptest.NewRequest(http.MethodPost, "/i/timeout-slug", strings.NewReader("x"))
	req.RemoteAddr = "203.0.113.10:5555"
	w := httptest.NewRecorder()
	mw(w, req)

	if !called {
		t.Fatal("expected Redis limiter runner to be called")
	}
	if !nextCalled {
		t.Fatal("expected local limiter fallback to allow request")
	}
	if w.Code != http.StatusNoContent {
		t.Fatalf("expected 204 from downstream handler, got %d", w.Code)
	}
	if len(localRateWindows) == 0 {
		t.Fatal("expected local limiter state mutation after Redis timeout fallback")
	}
}

func TestRateLimitMiddlewareSkipsLimiterWhenLimitsDisabled(t *testing.T) {
	origClient := redisClient
	origRunner := runRateLimitCountersFn
	origSlugLimit := perSlugRateLimit
	origIPLimit := perIPRateLimit
	origWindows := localRateWindows
	origCleanup := localRateLastCleanup
	origMaxEntries := localRateMaxEntries
	redisClient = &redis.Client{}
	runRateLimitCountersFn = nil
	perSlugRateLimit = 0
	perIPRateLimit = 0
	localRateWindows = map[string]localRateWindow{}
	localRateLastCleanup = 0
	localRateMaxEntries = localRateMaxEntriesDefault
	defer func() {
		redisClient = origClient
		runRateLimitCountersFn = origRunner
		perSlugRateLimit = origSlugLimit
		perIPRateLimit = origIPLimit
		localRateWindows = origWindows
		localRateLastCleanup = origCleanup
		localRateMaxEntries = origMaxEntries
	}()

	runnerCalled := false
	runRateLimitCountersFn = func(context.Context, string, string) (int64, int64, error) {
		runnerCalled = true
		return 1, 1, nil
	}

	nextCalled := false
	mw := rateLimitMiddleware(func(w http.ResponseWriter, r *http.Request) {
		nextCalled = true
		w.WriteHeader(http.StatusNoContent)
	})
	req := httptest.NewRequest(http.MethodPost, "/i/limits-disabled", strings.NewReader("x"))
	req.RemoteAddr = "203.0.113.10:5555"
	w := httptest.NewRecorder()
	mw(w, req)

	if !nextCalled {
		t.Fatal("expected middleware to bypass limiter when both limits are disabled")
	}
	if w.Code != http.StatusNoContent {
		t.Fatalf("expected downstream status 204, got %d", w.Code)
	}
	if runnerCalled {
		t.Fatal("expected Redis limiter runner not to be called when limits are disabled")
	}
	if len(localRateWindows) != 0 {
		t.Fatalf("expected no local limiter state mutation when limits are disabled, got %d entries", len(localRateWindows))
	}
}

func TestRedisConfigToMap(t *testing.T) {
	config := map[string]string{"maxmemory-policy": "noeviction", "appendonly": "yes"}
	got := redisConfigToMap(config)
	if got["maxmemory-policy"] != "noeviction" {
		t.Fatalf("expected maxmemory-policy=noeviction, got %q", got["maxmemory-policy"])
	}
	if got["appendonly"] != "yes" {
		t.Fatalf("expected appendonly=yes, got %q", got["appendonly"])
	}
}

func TestRedisConfigToMapSkipsInvalidPairs(t *testing.T) {
	config := map[string]string{"": "x", "   ": "y"}
	got := redisConfigToMap(config)
	if len(got) != 0 {
		t.Fatalf("expected no parsed entries for invalid config keys, got %d", len(got))
	}
}

func TestCanAllocateLocalRateKeysRespectsCap(t *testing.T) {
	origWindows := localRateWindows
	origMaxEntries := localRateMaxEntries
	localRateWindows = map[string]localRateWindow{
		"slug:existing": {second: 1, count: 1},
		"ip:existing":   {second: 1, count: 1},
	}
	localRateMaxEntries = 2
	defer func() {
		localRateWindows = origWindows
		localRateMaxEntries = origMaxEntries
	}()

	if canAllocateLocalRateKeys("slug:new", "ip:new") {
		t.Fatal("expected key allocation to be rejected when local limiter map cap is reached")
	}
	if !canAllocateLocalRateKeys("slug:existing", "ip:existing") {
		t.Fatal("expected existing keys to remain allowed even at cap")
	}
}

func TestScriptInt64ParsesSupportedTypes(t *testing.T) {
	tests := []struct {
		name  string
		input interface{}
		want  int64
	}{
		{name: "int64", input: int64(42), want: 42},
		{name: "int", input: int(7), want: 7},
		{name: "float64", input: float64(11), want: 11},
		{name: "string", input: "99", want: 99},
		{name: "bytes", input: []byte("123"), want: 123},
	}
	for _, tt := range tests {
		got, err := scriptInt64(tt.input)
		if err != nil {
			t.Fatalf("%s: unexpected error: %v", tt.name, err)
		}
		if got != tt.want {
			t.Fatalf("%s: got %d, want %d", tt.name, got, tt.want)
		}
	}
}

func TestScriptInt64RejectsUnsupportedType(t *testing.T) {
	if _, err := scriptInt64(struct{}{}); err == nil {
		t.Fatal("expected error for unsupported numeric type")
	}
}

func TestRunRedisRateLimitCountersDoesNotRefreshTTLOnEveryIncrement(t *testing.T) {
	mr, err := miniredis.Run()
	if err != nil {
		t.Fatalf("start miniredis: %v", err)
	}
	defer mr.Close()

	origClient := redisClient
	redisClient = redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer func() {
		redisClient = origClient
	}()

	ctx := context.Background()
	slugKey := "rl:slug:test:1"
	ipKey := "rl:ip:203.0.113.10:1"

	slugCount, ipCount, err := runRedisRateLimitCounters(ctx, slugKey, ipKey)
	if err != nil {
		t.Fatalf("first limiter run failed: %v", err)
	}
	if slugCount != 1 || ipCount != 1 {
		t.Fatalf("unexpected first counts slug=%d ip=%d", slugCount, ipCount)
	}

	ttlAfterFirst, err := redisClient.PTTL(ctx, slugKey).Result()
	if err != nil {
		t.Fatalf("read first slug ttl: %v", err)
	}
	if ttlAfterFirst <= 0 {
		t.Fatalf("expected positive ttl after first increment, got %v", ttlAfterFirst)
	}

	mr.FastForward(300 * time.Millisecond)

	slugCount, ipCount, err = runRedisRateLimitCounters(ctx, slugKey, ipKey)
	if err != nil {
		t.Fatalf("second limiter run failed: %v", err)
	}
	if slugCount != 2 || ipCount != 2 {
		t.Fatalf("unexpected second counts slug=%d ip=%d", slugCount, ipCount)
	}

	ttlAfterSecond, err := redisClient.PTTL(ctx, slugKey).Result()
	if err != nil {
		t.Fatalf("read second slug ttl: %v", err)
	}
	if ttlAfterSecond <= 0 {
		t.Fatalf("expected positive ttl after second increment, got %v", ttlAfterSecond)
	}

	// TTL should keep decaying for per-second keys; it must not be refreshed on
	// every hit, otherwise Redis does unnecessary write work under sustained RPS.
	if ttlAfterSecond >= ttlAfterFirst {
		t.Fatalf("expected second ttl to decay (first=%v second=%v)", ttlAfterFirst, ttlAfterSecond)
	}
}

func TestPollMainStreamDepthReadsRedisXLen(t *testing.T) {
	mr, err := miniredis.Run()
	if err != nil {
		t.Fatalf("start miniredis: %v", err)
	}
	defer mr.Close()

	origClient := redisClient
	origPoll := streamBacklogPoll
	redisClient = redis.NewClient(&redis.Options{Addr: mr.Addr()})
	streamBacklogPoll = 100 * time.Millisecond
	defer func() {
		redisClient = origClient
		streamBacklogPoll = origPoll
	}()

	ctx := context.Background()
	if err := redisClient.XAdd(ctx, &redis.XAddArgs{
		Stream: ingressStreamName,
		Values: map[string]interface{}{"payload": "1"},
	}).Err(); err != nil {
		t.Fatalf("xadd #1: %v", err)
	}
	if err := redisClient.XAdd(ctx, &redis.XAddArgs{
		Stream: ingressStreamName,
		Values: map[string]interface{}{"payload": "2"},
	}).Err(); err != nil {
		t.Fatalf("xadd #2: %v", err)
	}

	depth, err := pollMainStreamDepth(ctx)
	if err != nil {
		t.Fatalf("pollMainStreamDepth failed: %v", err)
	}
	if depth != 2 {
		t.Fatalf("expected stream depth 2, got %d", depth)
	}
}

func TestPollForwarderGroupLagReturnsNotAvailableWhenGroupMissing(t *testing.T) {
	mr, err := miniredis.Run()
	if err != nil {
		t.Fatalf("start miniredis: %v", err)
	}
	defer mr.Close()

	origClient := redisClient
	origPoll := streamBacklogPoll
	redisClient = redis.NewClient(&redis.Options{Addr: mr.Addr()})
	streamBacklogPoll = 100 * time.Millisecond
	defer func() {
		redisClient = origClient
		streamBacklogPoll = origPoll
	}()

	ctx := context.Background()
	if err := redisClient.XAdd(ctx, &redis.XAddArgs{
		Stream: ingressStreamName,
		Values: map[string]interface{}{"payload": "1"},
	}).Err(); err != nil {
		t.Fatalf("xadd: %v", err)
	}

	lag, pending, ok, err := pollForwarderGroupLag(ctx)
	if err != nil {
		t.Fatalf("pollForwarderGroupLag failed: %v", err)
	}
	if ok {
		t.Fatalf("expected missing forwarder group to be reported as unavailable, got lag=%d pending=%d", lag, pending)
	}
}

func TestRecoverPersistedEventsOnceEnqueuesAndDeduplicates(t *testing.T) {
	mr, err := miniredis.Run()
	if err != nil {
		t.Fatalf("start miniredis: %v", err)
	}
	defer mr.Close()

	origRedis := redisClient
	origDB := dbClient
	origEnabled := recoveryEnabled
	origScanLimit := recoveryScanLimit
	origMinAge := recoveryMinAge
	origQueryTimeout := recoveryQueryTimeout
	origDedupeTTL := recoveryDedupeTTL
	origList := listRecoverableEventsFn
	origEnqueue := enqueueEventFn
	origQueueCtx := ingressQueueBaseCtx
	redisClient = redis.NewClient(&redis.Options{Addr: mr.Addr()})
	dbClient = &sql.DB{}
	recoveryEnabled = true
	recoveryScanLimit = 10
	recoveryMinAge = 30 * time.Second
	recoveryQueryTimeout = 500 * time.Millisecond
	recoveryDedupeTTL = 5 * time.Minute
	ingressQueueBaseCtx = context.Background()
	defer func() {
		redisClient = origRedis
		dbClient = origDB
		recoveryEnabled = origEnabled
		recoveryScanLimit = origScanLimit
		recoveryMinAge = origMinAge
		recoveryQueryTimeout = origQueryTimeout
		recoveryDedupeTTL = origDedupeTTL
		listRecoverableEventsFn = origList
		enqueueEventFn = origEnqueue
		ingressQueueBaseCtx = origQueueCtx
	}()

	eventID := "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
	listRecoverableEventsFn = func(_ context.Context, _ time.Time, _ int) ([]recoverableEventRef, error) {
		return []recoverableEventRef{
			{
				EventID:     eventID,
				Slug:        "recovery-slug",
				HTTPMethod:  http.MethodPost,
				PayloadSize: 42,
				ReceivedAt:  time.Now().UTC(),
			},
		}, nil
	}

	enqueueCalls := 0
	var lastQueued EventPayload
	enqueueEventFn = func(_ context.Context, payload []byte) error {
		enqueueCalls++
		if err := json.Unmarshal(payload, &lastQueued); err != nil {
			t.Fatalf("unmarshal queued payload: %v", err)
		}
		return nil
	}

	scanned, enqueued, err := recoverPersistedEventsOnce(context.Background(), time.Now().UTC())
	if err != nil {
		t.Fatalf("first recovery run failed: %v", err)
	}
	if scanned != 1 || enqueued != 1 {
		t.Fatalf("unexpected first recovery counts scanned=%d enqueued=%d", scanned, enqueued)
	}
	if enqueueCalls != 1 {
		t.Fatalf("expected exactly one enqueue call after first run, got %d", enqueueCalls)
	}
	if lastQueued.EventID != eventID || lastQueued.DeliveryID != eventID {
		t.Fatalf("unexpected queued envelope ids event_id=%q delivery_id=%q", lastQueued.EventID, lastQueued.DeliveryID)
	}
	if len(lastQueued.Payload) != 0 || len(lastQueued.Headers) != 0 {
		t.Fatalf("expected compact reference envelope, got payload_len=%d headers_len=%d", len(lastQueued.Payload), len(lastQueued.Headers))
	}

	scanned, enqueued, err = recoverPersistedEventsOnce(context.Background(), time.Now().UTC())
	if err != nil {
		t.Fatalf("second recovery run failed: %v", err)
	}
	if scanned != 1 || enqueued != 0 {
		t.Fatalf("unexpected second recovery counts scanned=%d enqueued=%d", scanned, enqueued)
	}
	if enqueueCalls != 1 {
		t.Fatalf("expected dedupe to prevent second enqueue, got %d enqueue calls", enqueueCalls)
	}
}

func TestRecoverPersistedEventsOnceClearsDedupOnEnqueueError(t *testing.T) {
	mr, err := miniredis.Run()
	if err != nil {
		t.Fatalf("start miniredis: %v", err)
	}
	defer mr.Close()

	origRedis := redisClient
	origDB := dbClient
	origEnabled := recoveryEnabled
	origScanLimit := recoveryScanLimit
	origMinAge := recoveryMinAge
	origQueryTimeout := recoveryQueryTimeout
	origDedupeTTL := recoveryDedupeTTL
	origList := listRecoverableEventsFn
	origEnqueue := enqueueEventFn
	origQueueCtx := ingressQueueBaseCtx
	redisClient = redis.NewClient(&redis.Options{Addr: mr.Addr()})
	dbClient = &sql.DB{}
	recoveryEnabled = true
	recoveryScanLimit = 10
	recoveryMinAge = 30 * time.Second
	recoveryQueryTimeout = 500 * time.Millisecond
	recoveryDedupeTTL = 5 * time.Minute
	ingressQueueBaseCtx = context.Background()
	defer func() {
		redisClient = origRedis
		dbClient = origDB
		recoveryEnabled = origEnabled
		recoveryScanLimit = origScanLimit
		recoveryMinAge = origMinAge
		recoveryQueryTimeout = origQueryTimeout
		recoveryDedupeTTL = origDedupeTTL
		listRecoverableEventsFn = origList
		enqueueEventFn = origEnqueue
		ingressQueueBaseCtx = origQueueCtx
	}()

	eventID := "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
	listRecoverableEventsFn = func(_ context.Context, _ time.Time, _ int) ([]recoverableEventRef, error) {
		return []recoverableEventRef{
			{
				EventID:     eventID,
				Slug:        "recovery-slug",
				HTTPMethod:  http.MethodPost,
				PayloadSize: 5,
				ReceivedAt:  time.Now().UTC(),
			},
		}, nil
	}

	enqueueCalls := 0
	enqueueEventFn = func(_ context.Context, _ []byte) error {
		enqueueCalls++
		if enqueueCalls == 1 {
			return fmt.Errorf("transient redis failure")
		}
		return nil
	}

	scanned, enqueued, err := recoverPersistedEventsOnce(context.Background(), time.Now().UTC())
	if err != nil {
		t.Fatalf("first recovery run failed: %v", err)
	}
	if scanned != 1 || enqueued != 0 {
		t.Fatalf("unexpected first recovery counts scanned=%d enqueued=%d", scanned, enqueued)
	}

	scanned, enqueued, err = recoverPersistedEventsOnce(context.Background(), time.Now().UTC())
	if err != nil {
		t.Fatalf("second recovery run failed: %v", err)
	}
	if scanned != 1 || enqueued != 1 {
		t.Fatalf("unexpected second recovery counts scanned=%d enqueued=%d", scanned, enqueued)
	}
	if enqueueCalls != 2 {
		t.Fatalf("expected second run to retry enqueue after first failure, got %d calls", enqueueCalls)
	}
}
