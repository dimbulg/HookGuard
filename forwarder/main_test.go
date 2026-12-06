package main

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
)

// TestMain disables the SSRF host-check so existing tests can target httptest
// servers running on 127.0.0.1 without being rejected.
func TestMain(m *testing.M) {
	// Disable SSRF check for unit tests that use loopback httptest servers.
	// The SSRF check is exercised separately in TestForwardRequestSSRFBlocked.
	blockedHostFn = func(_ string) bool { return false }
	// Disable DNS lookup for unit tests that use loopback httptest servers.
	// DNS rebinding protection is exercised in TestForwardRequestDNSRebindingBlocked.
	dnsLookupFn = func(_ string) ([]string, error) { return []string{"1.2.3.4"}, nil }
	os.Exit(m.Run())
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestRetryBackoffDelays(t *testing.T) {
	// Verify the exponential backoff schedule: 30s, 60s, 120s, 240s, 480s
	origJitter := retryJitterPercent
	origBase := retryBaseDelay
	retryJitterPercent = 0
	retryBaseDelay = retryBaseDelayDefault
	defer func() {
		retryJitterPercent = origJitter
		retryBaseDelay = origBase
	}()

	expected := []time.Duration{
		30 * time.Second,
		60 * time.Second,
		120 * time.Second,
		240 * time.Second,
		480 * time.Second,
	}
	for i, want := range expected {
		got := computeRetryDelay(i, "delivery-fixed")
		if got != want {
			t.Errorf("backoff attempt %d: got %v, want %v", i, got, want)
		}
	}
}

func TestComputeRetryDelayJitterBounds(t *testing.T) {
	origJitter := retryJitterPercent
	origBase := retryBaseDelay
	retryJitterPercent = 20
	retryBaseDelay = retryBaseDelayDefault
	defer func() {
		retryJitterPercent = origJitter
		retryBaseDelay = origBase
	}()

	attempt := 2
	base := time.Duration(math.Pow(2, float64(attempt))) * retryBaseDelay // 120s
	lower := time.Duration(float64(base) * 0.8)
	upper := time.Duration(float64(base) * 1.2)

	for i := 0; i < 100; i++ {
		got := computeRetryDelay(attempt, fmt.Sprintf("delivery-%d", i))
		if got < lower || got > upper {
			t.Fatalf("retry delay out of jitter bounds: got=%v expected within [%v,%v]", got, lower, upper)
		}
	}
}

func TestComputeRetryDelayDeterministicPerDeliveryAndAttempt(t *testing.T) {
	origJitter := retryJitterPercent
	origBase := retryBaseDelay
	retryJitterPercent = 25
	retryBaseDelay = retryBaseDelayDefault
	defer func() {
		retryJitterPercent = origJitter
		retryBaseDelay = origBase
	}()

	a := computeRetryDelay(3, "delivery-abc")
	b := computeRetryDelay(3, "delivery-abc")
	if a != b {
		t.Fatalf("expected deterministic jitter for same delivery+attempt, got %v and %v", a, b)
	}

	c := computeRetryDelay(3, "delivery-xyz")
	if c == a {
		t.Fatalf("expected different jitter for different delivery keys, got same delay %v", c)
	}
}

func TestComputePeriodicLoopDelayNoJitter(t *testing.T) {
	origJitter := periodicLoopJitterPercent
	periodicLoopJitterPercent = 0
	defer func() {
		periodicLoopJitterPercent = origJitter
	}()

	base := 10 * time.Second
	if got := computePeriodicLoopDelay(base); got != base {
		t.Fatalf("expected base delay without jitter, got %v", got)
	}
}

func TestComputePeriodicLoopDelayJitterBounds(t *testing.T) {
	origJitter := periodicLoopJitterPercent
	origRand := periodicJitterInt63nFn
	periodicLoopJitterPercent = 20
	defer func() {
		periodicLoopJitterPercent = origJitter
		periodicJitterInt63nFn = origRand
	}()

	base := 10 * time.Second
	window := (base * time.Duration(periodicLoopJitterPercent)) / 100 // 2s
	maxJitter := int64(window)
	lower := 8 * time.Second
	upper := 12 * time.Second

	periodicJitterInt63nFn = func(n int64) int64 {
		if n != maxJitter*2+1 {
			t.Fatalf("unexpected jitter range: got %d want %d", n, maxJitter*2+1)
		}
		return 0 // -max jitter
	}
	if got := computePeriodicLoopDelay(base); got != lower {
		t.Fatalf("expected lower jitter bound %v, got %v", lower, got)
	}

	periodicJitterInt63nFn = func(_ int64) int64 {
		return maxJitter * 2 // +max jitter
	}
	if got := computePeriodicLoopDelay(base); got != upper {
		t.Fatalf("expected upper jitter bound %v, got %v", upper, got)
	}
}

func TestBuildPeriodicJitterSeedNonZero(t *testing.T) {
	if got := buildPeriodicJitterSeed("consumer-a"); got == 0 {
		t.Fatal("expected non-zero periodic jitter seed")
	}
}

func TestConfigurePeriodicJitterRNGProducesBoundedValues(t *testing.T) {
	origFn := periodicJitterInt63nFn
	defer func() { periodicJitterInt63nFn = origFn }()

	configurePeriodicJitterRNG("consumer-test")

	if got := periodicJitterInt63nFn(1); got != 0 {
		t.Fatalf("expected zero jitter for n<=1, got %d", got)
	}

	for i := 0; i < 100; i++ {
		got := periodicJitterInt63nFn(10)
		if got < 0 || got >= 10 {
			t.Fatalf("jitter value out of bounds: got=%d want [0,9]", got)
		}
	}
}

func TestComputeInactiveEndpointRequeueDelayDeterministicBounds(t *testing.T) {
	origDelay := inactiveEndpointRequeue
	origJitter := inactiveEndpointRequeueJ
	inactiveEndpointRequeue = 2 * time.Minute
	inactiveEndpointRequeueJ = 20
	defer func() {
		inactiveEndpointRequeue = origDelay
		inactiveEndpointRequeueJ = origJitter
	}()

	lower := 96 * time.Second
	upper := 144 * time.Second

	first := computeInactiveEndpointRequeueDelay("delivery-a")
	second := computeInactiveEndpointRequeueDelay("delivery-a")
	if first != second {
		t.Fatalf("expected deterministic inactive requeue delay, got %v and %v", first, second)
	}
	if first < lower || first > upper {
		t.Fatalf("inactive requeue delay out of bounds: got=%v expected within [%v,%v]", first, lower, upper)
	}
}

func TestComputeInactiveEndpointRequeueDelayNoJitter(t *testing.T) {
	origDelay := inactiveEndpointRequeue
	origJitter := inactiveEndpointRequeueJ
	inactiveEndpointRequeue = 75 * time.Second
	inactiveEndpointRequeueJ = 0
	defer func() {
		inactiveEndpointRequeue = origDelay
		inactiveEndpointRequeueJ = origJitter
	}()

	got := computeInactiveEndpointRequeueDelay("delivery-no-jitter")
	if got != 75*time.Second {
		t.Fatalf("expected base delay without jitter, got %v", got)
	}
}

func TestComputeTransientRequeueDelayDeterministicBounds(t *testing.T) {
	origJitter := retryJitterPercent
	retryJitterPercent = 20
	defer func() { retryJitterPercent = origJitter }()

	lower := 24 * time.Second
	upper := 36 * time.Second

	first := computeTransientRequeueDelay("delivery-transient-a")
	second := computeTransientRequeueDelay("delivery-transient-a")
	if first != second {
		t.Fatalf("expected deterministic transient requeue delay, got %v and %v", first, second)
	}
	if first < lower || first > upper {
		t.Fatalf("transient requeue delay out of bounds: got=%v expected within [%v,%v]", first, lower, upper)
	}
}

func TestComputeTransientRequeueDelayNoJitter(t *testing.T) {
	origJitter := retryJitterPercent
	retryJitterPercent = 0
	defer func() { retryJitterPercent = origJitter }()

	got := computeTransientRequeueDelay("delivery-transient-no-jitter")
	if got != transientRetryDelay {
		t.Fatalf("expected base transient delay without jitter, got %v", got)
	}
}

func TestComputeEndpointInflightAcquireRetryDelayBoundsAndCap(t *testing.T) {
	if got := computeEndpointInflightAcquireRetryDelay(1, "endpoint-a"); got < 16*time.Millisecond || got > 24*time.Millisecond {
		t.Fatalf("attempt=1 delay out of bounds: got=%v expected within [16ms,24ms]", got)
	}
	if got := computeEndpointInflightAcquireRetryDelay(2, "endpoint-a"); got < 32*time.Millisecond || got > 48*time.Millisecond {
		t.Fatalf("attempt=2 delay out of bounds: got=%v expected within [32ms,48ms]", got)
	}
	if got := computeEndpointInflightAcquireRetryDelay(4, "endpoint-a"); got < 128*time.Millisecond || got > 192*time.Millisecond {
		t.Fatalf("attempt=4 delay out of bounds: got=%v expected within [128ms,192ms]", got)
	}
	if got := computeEndpointInflightAcquireRetryDelay(8, "endpoint-a"); got < 200*time.Millisecond || got > 250*time.Millisecond {
		t.Fatalf("attempt=8 capped delay out of bounds: got=%v expected within [200ms,250ms]", got)
	}
}

func TestComputeEndpointInflightAcquireRetryDelayDeterministicForEndpointAndAttempt(t *testing.T) {
	a := computeEndpointInflightAcquireRetryDelay(3, "endpoint-a")
	b := computeEndpointInflightAcquireRetryDelay(3, "endpoint-a")
	if a != b {
		t.Fatalf("expected deterministic delay for same endpoint+attempt, got %v and %v", a, b)
	}

	if got := computeEndpointInflightAcquireRetryDelay(3, ""); got != 80*time.Millisecond {
		t.Fatalf("expected base delay without endpoint jitter key, got %v", got)
	}
}

func TestComputeRetryEndpointFairnessDelayDeterministicBounds(t *testing.T) {
	origJitter := retryJitterPercent
	origDelay := retryEndpointFairnessDly
	retryJitterPercent = 20
	retryEndpointFairnessDly = 2 * time.Second
	defer func() {
		retryJitterPercent = origJitter
		retryEndpointFairnessDly = origDelay
	}()

	lower := 1600 * time.Millisecond
	upper := 2400 * time.Millisecond

	first := computeRetryEndpointFairnessDelay("delivery-fairness-a")
	second := computeRetryEndpointFairnessDelay("delivery-fairness-a")
	if first != second {
		t.Fatalf("expected deterministic retry fairness delay, got %v and %v", first, second)
	}
	if first < lower || first > upper {
		t.Fatalf("retry fairness delay out of bounds: got=%v expected within [%v,%v]", first, lower, upper)
	}
}

func TestComputeRetryEndpointFairnessDelayNoJitter(t *testing.T) {
	origJitter := retryJitterPercent
	origDelay := retryEndpointFairnessDly
	retryJitterPercent = 0
	retryEndpointFairnessDly = 1750 * time.Millisecond
	defer func() {
		retryJitterPercent = origJitter
		retryEndpointFairnessDly = origDelay
	}()

	got := computeRetryEndpointFairnessDelay("delivery-fairness-no-jitter")
	if got != 1750*time.Millisecond {
		t.Fatalf("expected base fairness delay without jitter, got %v", got)
	}
}

func TestNormalizeDeliveryCircuitBreakerPolicy(t *testing.T) {
	threshold, openDuration := normalizeDeliveryCircuitBreakerPolicy(0, 30)
	if threshold != 0 || openDuration != 0 {
		t.Fatalf("expected disabled policy for threshold=0, got threshold=%d open=%v", threshold, openDuration)
	}

	threshold, openDuration = normalizeDeliveryCircuitBreakerPolicy(5, 0)
	if threshold != 5 {
		t.Fatalf("expected threshold to remain 5, got %d", threshold)
	}
	if openDuration != time.Duration(deliveryCircuitBreakerOpenSecondsDefault)*time.Second {
		t.Fatalf("expected default open duration %ds, got %v", deliveryCircuitBreakerOpenSecondsDefault, openDuration)
	}

	threshold, openDuration = normalizeDeliveryCircuitBreakerPolicy(deliveryCircuitBreakerThresholdMax+100, deliveryCircuitBreakerOpenSecondsMax+100)
	if threshold != deliveryCircuitBreakerThresholdMax {
		t.Fatalf("expected threshold to be clamped to %d, got %d", deliveryCircuitBreakerThresholdMax, threshold)
	}
	if openDuration != time.Duration(deliveryCircuitBreakerOpenSecondsMax)*time.Second {
		t.Fatalf("expected open duration to be clamped to %ds, got %v", deliveryCircuitBreakerOpenSecondsMax, openDuration)
	}
}

func TestEndpointCircuitBreakerFailureAndResetFlow(t *testing.T) {
	_, client, cleanup := setupTestRedis(t)
	defer cleanup()

	origRedis := redisClient
	redisClient = client
	defer func() { redisClient = origRedis }()

	ctx := t.Context()
	endpointID := "cb-endpoint"

	open, retryAfter, err := readEndpointCircuitBreakerState(ctx, endpointID, 2, 5)
	if err != nil {
		t.Fatalf("readEndpointCircuitBreakerState returned error: %v", err)
	}
	if open || retryAfter > 0 {
		t.Fatalf("expected breaker to start closed, got open=%v retry_after=%v", open, retryAfter)
	}

	opened, _, err := recordEndpointCircuitBreakerFailure(ctx, endpointID, 2, 5)
	if err != nil {
		t.Fatalf("first recordEndpointCircuitBreakerFailure returned error: %v", err)
	}
	if opened {
		t.Fatal("expected breaker to remain closed after first failure")
	}

	opened, retryAfter, err = recordEndpointCircuitBreakerFailure(ctx, endpointID, 2, 5)
	if err != nil {
		t.Fatalf("second recordEndpointCircuitBreakerFailure returned error: %v", err)
	}
	if !opened {
		t.Fatal("expected breaker to open after reaching threshold")
	}
	if retryAfter <= 0 {
		t.Fatalf("expected positive retry_after after breaker opens, got %v", retryAfter)
	}

	open, retryAfter, err = readEndpointCircuitBreakerState(ctx, endpointID, 2, 5)
	if err != nil {
		t.Fatalf("readEndpointCircuitBreakerState after open returned error: %v", err)
	}
	if !open {
		t.Fatal("expected breaker to be open")
	}
	if retryAfter <= 0 {
		t.Fatalf("expected positive retry_after for open breaker, got %v", retryAfter)
	}

	resetEndpointCircuitBreaker(ctx, endpointID, 2, 5)
	open, retryAfter, err = readEndpointCircuitBreakerState(ctx, endpointID, 2, 5)
	if err != nil {
		t.Fatalf("readEndpointCircuitBreakerState after reset returned error: %v", err)
	}
	if open || retryAfter > 0 {
		t.Fatalf("expected breaker closed after reset, got open=%v retry_after=%v", open, retryAfter)
	}
}

func TestMaxRetriesDefault(t *testing.T) {
	if maxRetriesDefault != 5 {
		t.Errorf("maxRetriesDefault = %d, want 5", maxRetriesDefault)
	}
}

func TestParseHostAllowlistNormalizesValues(t *testing.T) {
	parsed := parseHostAllowlist(" example.com,10.0.0.1;[2001:db8::1]\nEXAMPLE.com ")
	if len(parsed) != 3 {
		t.Fatalf("expected 3 unique entries, got %d", len(parsed))
	}
	for _, host := range []string{"example.com", "10.0.0.1", "2001:db8::1"} {
		if _, ok := parsed[host]; !ok {
			t.Fatalf("expected allowlist to contain %q", host)
		}
	}
}

func TestForwardRequestSuccess(t *testing.T) {
	// Start a test HTTP server that always returns 200
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Verify X-HookGuard-Delivery header is forwarded
		if r.Header.Get("X-HookGuard-Delivery") == "" {
			t.Error("expected X-HookGuard-Delivery header to be set")
		}
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("ok"))
	}))
	defer ts.Close()

	// Initialise HTTP client (usually done in initServices)
	httpClient = &http.Client{Timeout: 10 * time.Second}

	event := EventPayload{
		HTTPMethod:  http.MethodPost,
		Headers:     map[string][]string{"Content-Type": {"application/json"}},
		QueryParams: url.Values{},
		Payload:     []byte(`{"test":true}`),
	}

	status, statusCode, responseTimeMs, _ := forwardRequest(t.Context(), ts.URL, "test-delivery-id", event)
	if status != "SUCCESS" {
		t.Errorf("expected status SUCCESS, got %s", status)
	}
	if statusCode == nil || *statusCode != 200 {
		t.Errorf("expected status code 200")
	}
	if responseTimeMs == nil || *responseTimeMs < 0 {
		t.Errorf("expected non-negative response time")
	}
}

func TestForwardRequestNonSuccessStatus(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer ts.Close()

	httpClient = &http.Client{Timeout: 10 * time.Second}

	event := EventPayload{
		HTTPMethod:  http.MethodPost,
		Headers:     map[string][]string{},
		QueryParams: url.Values{},
		Payload:     []byte{},
	}

	status, statusCode, _, _ := forwardRequest(t.Context(), ts.URL, "test-delivery-id-2", event)
	if status != "FAILED" {
		t.Errorf("expected status FAILED for 500 response, got %s", status)
	}
	if statusCode == nil || *statusCode != 500 {
		t.Errorf("expected status code 500")
	}
}

func TestForwardRequestInvalidURL(t *testing.T) {
	httpClient = &http.Client{Timeout: 10 * time.Second}

	event := EventPayload{
		HTTPMethod:  http.MethodPost,
		Headers:     map[string][]string{},
		QueryParams: url.Values{},
		Payload:     []byte{},
	}

	status, _, _, errMsg := forwardRequest(t.Context(), "ftp://bad-scheme.example.com", "test-delivery-id-3", event)
	if status != "FAILED" {
		t.Errorf("expected status FAILED for invalid URL scheme, got %s", status)
	}
	if errMsg == nil || *errMsg == "" {
		t.Error("expected non-empty error message for invalid URL")
	}
}

func TestForwardRequestManualReplayHeader(t *testing.T) {
	replayHeader := ""
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		replayHeader = r.Header.Get("X-HookGuard-Replay")
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	httpClient = &http.Client{Timeout: 10 * time.Second}

	event := EventPayload{
		HTTPMethod:  http.MethodPost,
		IsManual:    true,
		Headers:     map[string][]string{},
		QueryParams: url.Values{},
		Payload:     []byte(`{}`),
	}

	status, statusCode, _, _ := forwardRequest(t.Context(), ts.URL, "manual-replay-delivery", event)
	if status != "SUCCESS" {
		t.Fatalf("expected SUCCESS, got %s", status)
	}
	if statusCode == nil || *statusCode != http.StatusOK {
		t.Fatalf("expected status code %d, got %v", http.StatusOK, statusCode)
	}
	if replayHeader != "true" {
		t.Fatalf("expected X-HookGuard-Replay=true, got %q", replayHeader)
	}
}

func TestHopByHopHeadersNotForwarded(t *testing.T) {
	receivedHeaders := map[string]string{}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for k := range r.Header {
			receivedHeaders[k] = r.Header.Get(k)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	httpClient = &http.Client{Timeout: 10 * time.Second}

	event := EventPayload{
		HTTPMethod: http.MethodPost,
		Headers: map[string][]string{
			"Connection":        {"keep-alive"},
			"Transfer-Encoding": {"chunked"},
			"X-Custom-Header":   {"value"},
		},
		QueryParams: url.Values{},
		Payload:     []byte{},
	}

	forwardRequest(t.Context(), ts.URL, "test-delivery-hop", event)

	if _, found := receivedHeaders["Connection"]; found {
		t.Error("Connection header should not be forwarded (hop-by-hop)")
	}
	if _, found := receivedHeaders["Transfer-Encoding"]; found {
		t.Error("Transfer-Encoding header should not be forwarded (hop-by-hop)")
	}
	if _, found := receivedHeaders["X-Custom-Header"]; !found {
		t.Error("X-Custom-Header should be forwarded")
	}
}

func TestIsBlockedHost(t *testing.T) {
	origAllowlist := ssrfAllowlistedHosts
	ssrfAllowlistedHosts = map[string]struct{}{}
	defer func() {
		ssrfAllowlistedHosts = origAllowlist
	}()

	blocked := []string{
		"localhost",
		"127.0.0.1",
		"::1",
		"0.0.0.0",
		"10.0.0.1",
		"192.168.1.1",
		"172.16.0.1",
		"172.31.255.255",
		"169.254.169.254", // AWS metadata
		"internal.service.internal",
		"myhost.local",
	}
	for _, h := range blocked {
		if !isBlockedHost(h) {
			t.Errorf("isBlockedHost(%q) = false, want true", h)
		}
	}

	allowed := []string{
		"example.com",
		"webhook.site",
		"8.8.8.8",
		"2001:db8::1",
	}
	for _, h := range allowed {
		if isBlockedHost(h) {
			t.Errorf("isBlockedHost(%q) = true, want false", h)
		}
	}
}

func TestIsBlockedHostAllowsExplicitAllowlistedHost(t *testing.T) {
	origAllowlist := ssrfAllowlistedHosts
	ssrfAllowlistedHosts = parseHostAllowlist("localhost,10.0.0.7")
	defer func() {
		ssrfAllowlistedHosts = origAllowlist
	}()

	if isBlockedHost("localhost") {
		t.Fatal("expected localhost to be allowed when explicitly allowlisted")
	}
	if isBlockedHost("10.0.0.7") {
		t.Fatal("expected private IP to be allowed when explicitly allowlisted")
	}
}

func TestForwardRequestSSRFBlocked(t *testing.T) {
	// Restore the real SSRF check for this test only, then reset it.
	origFn := blockedHostFn
	blockedHostFn = isBlockedHost
	defer func() { blockedHostFn = origFn }()

	httpClient = &http.Client{Timeout: 10 * time.Second}

	event := EventPayload{
		HTTPMethod:  http.MethodPost,
		Headers:     map[string][]string{},
		QueryParams: url.Values{},
		Payload:     []byte{},
	}

	// Try to forward to an AWS metadata endpoint — should be blocked
	status, _, _, errMsg := forwardRequest(t.Context(), "http://169.254.169.254/latest/meta-data", "ssrf-test", event)
	if status != "FAILED" {
		t.Errorf("expected FAILED for SSRF-blocked host, got %s", status)
	}
	if errMsg == nil || *errMsg == "" {
		t.Error("expected non-empty error message for SSRF-blocked host")
	}
}

func TestIsPrivateIP(t *testing.T) {
	private := []string{
		"127.0.0.1",
		"127.0.0.2",
		"10.0.0.1",
		"10.255.255.255",
		"172.16.0.1",
		"172.31.255.255",
		"192.168.0.1",
		"192.168.255.255",
		"169.254.169.254", // AWS metadata
		"100.64.0.1",      // CGNAT
		"198.18.0.1",      // benchmark/test network
		"::1",             // IPv6 loopback
		"fc00::1",         // IPv6 ULA
		"fe80::1",         // IPv6 link-local
	}
	for _, ip := range private {
		if !isPrivateIP(ip) {
			t.Errorf("isPrivateIP(%q) = false, want true", ip)
		}
	}

	public := []string{
		"8.8.8.8",
		"1.1.1.1",
		"203.0.113.1",
		"2001:db8::1",
	}
	for _, ip := range public {
		if isPrivateIP(ip) {
			t.Errorf("isPrivateIP(%q) = true, want false", ip)
		}
	}
}

func TestForwardRequestDNSRebindingBlocked(t *testing.T) {
	// Restore the real DNS lookup function and SSRF check for this test.
	origDNS := dnsLookupFn
	origSSRF := blockedHostFn
	dnsLookupFn = func(_ string) ([]string, error) { return []string{"10.0.0.1"}, nil }
	blockedHostFn = func(_ string) bool { return false } // don't block by hostname string
	defer func() {
		dnsLookupFn = origDNS
		blockedHostFn = origSSRF
	}()

	httpClient = &http.Client{Timeout: 10 * time.Second}

	event := EventPayload{
		HTTPMethod:  http.MethodPost,
		Headers:     map[string][]string{},
		QueryParams: url.Values{},
		Payload:     []byte{},
	}

	// evil.com resolves to 10.0.0.1 (private) — DNS rebinding attack
	status, _, _, errMsg := forwardRequest(t.Context(), "http://evil.example.com/hook", "dns-rebind-test", event)
	if status != "FAILED" {
		t.Errorf("expected FAILED for DNS rebinding attack, got %s", status)
	}
	if errMsg == nil || *errMsg == "" {
		t.Error("expected non-empty error message for DNS rebinding blocked host")
	}
}

func TestValidateTargetHostnameDNSAllowsAllowlistedHost(t *testing.T) {
	origAllowlist := ssrfAllowlistedHosts
	origDNS := dnsLookupFn
	ssrfAllowlistedHosts = parseHostAllowlist("mock-target")
	dnsLookupFn = func(_ string) ([]string, error) {
		t.Fatal("dnsLookupFn should not be called for allowlisted host")
		return nil, nil
	}
	defer func() {
		ssrfAllowlistedHosts = origAllowlist
		dnsLookupFn = origDNS
	}()

	if err := validateTargetHostnameDNS("mock-target", "delivery-allowlisted"); err != nil {
		t.Fatalf("expected allowlisted host to bypass DNS private-range check, got %v", err)
	}
}

func TestDialValidatedAddressTriesMultipleResolvedIPs(t *testing.T) {
	origDNS := dnsLookupFn
	dnsLookupFn = func(_ string) ([]string, error) {
		return []string{"203.0.113.10", "203.0.113.11"}, nil
	}
	defer func() { dnsLookupFn = origDNS }()

	attempted := make([]string, 0, 2)
	dialFn := func(_ context.Context, _ string, addr string) (net.Conn, error) {
		attempted = append(attempted, addr)
		if strings.HasPrefix(addr, "203.0.113.10:") {
			return nil, fmt.Errorf("simulated first IP dial failure")
		}
		conn, peer := net.Pipe()
		peer.Close()
		return conn, nil
	}

	conn, err := dialValidatedAddress(t.Context(), "tcp", "example.com:443", dialFn)
	if err != nil {
		t.Fatalf("expected successful dial via second resolved IP, got error: %v", err)
	}
	if conn != nil {
		_ = conn.Close()
	}
	if len(attempted) != 2 {
		t.Fatalf("expected 2 dial attempts, got %d (%v)", len(attempted), attempted)
	}
	if attempted[0] != "203.0.113.10:443" || attempted[1] != "203.0.113.11:443" {
		t.Fatalf("unexpected dial attempt order: %v", attempted)
	}
}

func TestDialValidatedAddressBlocksPrivateResolvedIPBeforeDial(t *testing.T) {
	origDNS := dnsLookupFn
	dnsLookupFn = func(_ string) ([]string, error) {
		return []string{"10.0.0.1", "8.8.8.8"}, nil
	}
	defer func() { dnsLookupFn = origDNS }()

	dialCalls := 0
	dialFn := func(_ context.Context, _ string, _ string) (net.Conn, error) {
		dialCalls++
		return nil, fmt.Errorf("dial should not be called for private-resolving host")
	}

	_, err := dialValidatedAddress(t.Context(), "tcp", "evil.example.com:443", dialFn)
	if err == nil {
		t.Fatal("expected SSRF block error for private resolved IP")
	}
	if !strings.Contains(err.Error(), "SSRF blocked") {
		t.Fatalf("expected SSRF block error, got: %v", err)
	}
	if dialCalls != 0 {
		t.Fatalf("expected zero dial attempts when DNS resolution includes private IP, got %d", dialCalls)
	}
}

func TestDialValidatedAddressAllowsPrivateResolvedIPForAllowlistedHost(t *testing.T) {
	origAllowlist := ssrfAllowlistedHosts
	origDNS := dnsLookupFn
	ssrfAllowlistedHosts = parseHostAllowlist("mock-target")
	dnsLookupFn = func(_ string) ([]string, error) {
		return []string{"10.0.0.5"}, nil
	}
	defer func() {
		ssrfAllowlistedHosts = origAllowlist
		dnsLookupFn = origDNS
	}()

	dialCalls := 0
	dialFn := func(_ context.Context, _ string, addr string) (net.Conn, error) {
		dialCalls++
		if addr != "10.0.0.5:8080" {
			t.Fatalf("unexpected dial addr: %s", addr)
		}
		conn, peer := net.Pipe()
		peer.Close()
		return conn, nil
	}

	conn, err := dialValidatedAddress(t.Context(), "tcp", "mock-target:8080", dialFn)
	if err != nil {
		t.Fatalf("expected allowlisted host dial to succeed, got %v", err)
	}
	if conn != nil {
		_ = conn.Close()
	}
	if dialCalls != 1 {
		t.Fatalf("expected exactly one dial call, got %d", dialCalls)
	}
}

func TestReclaimStalePendingOnceRespectsMaxPerCycleCap(t *testing.T) {
	origBatch := pelReclaimBatchSize
	origMax := pelReclaimMaxPerCycle
	origAutoClaim := xAutoClaimFn
	origProcess := processReclaimedMessageFn
	pelReclaimBatchSize = 2
	pelReclaimMaxPerCycle = 3
	defer func() {
		pelReclaimBatchSize = origBatch
		pelReclaimMaxPerCycle = origMax
		xAutoClaimFn = origAutoClaim
		processReclaimedMessageFn = origProcess
	}()

	autoClaimCalls := 0
	xAutoClaimFn = func(callCtx context.Context, args *redis.XAutoClaimArgs) ([]redis.XMessage, string, error) {
		autoClaimCalls++
		if args.Consumer != "test-consumer" {
			t.Fatalf("expected reclaim consumer id test-consumer, got %s", args.Consumer)
		}
		if _, ok := callCtx.Deadline(); !ok {
			t.Fatal("expected reclaim XAUTOCLAIM context to have deadline")
		}
		switch autoClaimCalls {
		case 1:
			if args.Count != 2 {
				t.Fatalf("expected first reclaim count=2, got %d", args.Count)
			}
			return []redis.XMessage{{ID: "m1"}, {ID: "m2"}}, "2-0", nil
		case 2:
			if args.Count != 1 {
				t.Fatalf("expected second reclaim count=1, got %d", args.Count)
			}
			return []redis.XMessage{{ID: "m3"}, {ID: "m4"}}, "4-0", nil
		default:
			return nil, "0-0", nil
		}
	}

	processed := 0
	processReclaimedMessageFn = func(_ context.Context, _ redis.XMessage) error {
		processed++
		return nil
	}

	reclaimed, capped, err := reclaimStalePendingOnce(t.Context(), "test-consumer")
	if err != nil {
		t.Fatalf("unexpected reclaim error: %v", err)
	}
	if !capped {
		t.Fatal("expected reclaim cycle to be capped")
	}
	if reclaimed != 3 {
		t.Fatalf("expected reclaimed=3, got %d", reclaimed)
	}
	if processed != 3 {
		t.Fatalf("expected processed=3, got %d", processed)
	}
	if autoClaimCalls != 2 {
		t.Fatalf("expected 2 XAUTOCLAIM calls, got %d", autoClaimCalls)
	}
}

func TestReclaimStalePendingOnceReturnsErrorOnAutoClaimFailure(t *testing.T) {
	origBatch := pelReclaimBatchSize
	origMax := pelReclaimMaxPerCycle
	origTimeout := pelReclaimRedisTimeout
	origAutoClaim := xAutoClaimFn
	origProcess := processReclaimedMessageFn
	pelReclaimBatchSize = 5
	pelReclaimMaxPerCycle = 10
	pelReclaimRedisTimeout = 750 * time.Millisecond
	defer func() {
		pelReclaimBatchSize = origBatch
		pelReclaimMaxPerCycle = origMax
		pelReclaimRedisTimeout = origTimeout
		xAutoClaimFn = origAutoClaim
		processReclaimedMessageFn = origProcess
	}()

	xAutoClaimFn = func(callCtx context.Context, args *redis.XAutoClaimArgs) ([]redis.XMessage, string, error) {
		if args.Consumer != "test-consumer" {
			t.Fatalf("expected reclaim consumer id test-consumer, got %s", args.Consumer)
		}
		if _, ok := callCtx.Deadline(); !ok {
			t.Fatal("expected reclaim XAUTOCLAIM context to have deadline")
		}
		return nil, "0-0", fmt.Errorf("simulated autoclaim failure")
	}

	processed := 0
	processReclaimedMessageFn = func(_ context.Context, _ redis.XMessage) error {
		processed++
		return nil
	}

	reclaimed, capped, err := reclaimStalePendingOnce(t.Context(), "test-consumer")
	if err == nil {
		t.Fatal("expected reclaim error, got nil")
	}
	if capped {
		t.Fatal("expected capped=false on reclaim error")
	}
	if reclaimed != 0 {
		t.Fatalf("expected reclaimed=0 on error, got %d", reclaimed)
	}
	if processed != 0 {
		t.Fatalf("expected no reclaimed-message processing on error, got %d", processed)
	}
}

func TestReclaimStalePendingOnceContinuesAfterReclaimedMessageProcessingError(t *testing.T) {
	origBatch := pelReclaimBatchSize
	origMax := pelReclaimMaxPerCycle
	origAutoClaim := xAutoClaimFn
	origProcess := processReclaimedMessageFn
	pelReclaimBatchSize = 3
	pelReclaimMaxPerCycle = 10
	defer func() {
		pelReclaimBatchSize = origBatch
		pelReclaimMaxPerCycle = origMax
		xAutoClaimFn = origAutoClaim
		processReclaimedMessageFn = origProcess
	}()

	autoClaimCalls := 0
	xAutoClaimFn = func(_ context.Context, args *redis.XAutoClaimArgs) ([]redis.XMessage, string, error) {
		autoClaimCalls++
		if args.Consumer != "crashed-worker-reclaim" {
			t.Fatalf("unexpected reclaim consumer id: %s", args.Consumer)
		}
		if autoClaimCalls == 1 {
			return []redis.XMessage{{ID: "m1"}, {ID: "m2"}, {ID: "m3"}}, "3-0", nil
		}
		return nil, "0-0", nil
	}

	processed := make([]string, 0, 3)
	processReclaimedMessageFn = func(_ context.Context, msg redis.XMessage) error {
		processed = append(processed, msg.ID)
		if msg.ID == "m2" {
			return fmt.Errorf("simulated downstream error for reclaimed message")
		}
		return nil
	}

	reclaimed, capped, err := reclaimStalePendingOnce(t.Context(), "crashed-worker-reclaim")
	if err != nil {
		t.Fatalf("unexpected reclaim error: %v", err)
	}
	if capped {
		t.Fatal("expected capped=false for single reclaim page below cap")
	}
	if reclaimed != 3 {
		t.Fatalf("expected reclaimed=3 despite one processing error, got %d", reclaimed)
	}
	if len(processed) != 3 {
		t.Fatalf("expected all reclaimed messages to be attempted, got %v", processed)
	}
	if autoClaimCalls != 2 {
		t.Fatalf("expected second XAUTOCLAIM call to observe exhaustion, got %d", autoClaimCalls)
	}
}

func TestForwardRequestUsesDNSValidationCache(t *testing.T) {
	origDNS := dnsLookupFn
	origHTTP := httpClient
	origSSRF := blockedHostFn
	dnsLookupCalls := 0
	dnsLookupFn = func(_ string) ([]string, error) {
		dnsLookupCalls++
		return []string{"93.184.216.34"}, nil
	}
	blockedHostFn = func(_ string) bool { return false }
	httpClient = &http.Client{
		Transport: roundTripperFunc(func(_ *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader("ok")),
				Header:     make(http.Header),
			}, nil
		}),
		Timeout: 5 * time.Second,
	}
	defer func() {
		dnsLookupFn = origDNS
		httpClient = origHTTP
		blockedHostFn = origSSRF
	}()

	dnsValidationMu.Lock()
	dnsValidationCache = map[string]dnsValidationCacheEntry{}
	dnsValidationLastGC = time.Time{}
	dnsValidationMu.Unlock()

	event := EventPayload{
		HTTPMethod:  http.MethodPost,
		Headers:     map[string][]string{},
		QueryParams: url.Values{},
		Payload:     []byte{},
	}

	for i := 0; i < 2; i++ {
		status, _, _, errMsg := forwardRequest(t.Context(), "http://cached.example.com/hook", "dns-cache-test", event)
		if status != "SUCCESS" {
			t.Fatalf("request %d expected SUCCESS, got status=%s err=%v", i+1, status, errMsg)
		}
	}

	if dnsLookupCalls != 1 {
		t.Fatalf("expected single DNS lookup due cache hit, got %d", dnsLookupCalls)
	}
}

func TestForwardRequestDNSCacheNormalizesHostnameCase(t *testing.T) {
	origDNS := dnsLookupFn
	origHTTP := httpClient
	origSSRF := blockedHostFn
	dnsLookupCalls := 0
	dnsLookupFn = func(_ string) ([]string, error) {
		dnsLookupCalls++
		return []string{"93.184.216.34"}, nil
	}
	blockedHostFn = func(_ string) bool { return false }
	httpClient = &http.Client{
		Transport: roundTripperFunc(func(_ *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader("ok")),
				Header:     make(http.Header),
			}, nil
		}),
		Timeout: 5 * time.Second,
	}
	defer func() {
		dnsLookupFn = origDNS
		httpClient = origHTTP
		blockedHostFn = origSSRF
	}()

	dnsValidationMu.Lock()
	dnsValidationCache = map[string]dnsValidationCacheEntry{}
	dnsValidationLastGC = time.Time{}
	dnsValidationMu.Unlock()

	event := EventPayload{
		HTTPMethod:  http.MethodPost,
		Headers:     map[string][]string{},
		QueryParams: url.Values{},
		Payload:     []byte{},
	}

	status, _, _, errMsg := forwardRequest(t.Context(), "http://CaChEd.ExAmPlE.com/hook", "dns-cache-case-1", event)
	if status != "SUCCESS" {
		t.Fatalf("first request expected SUCCESS, got status=%s err=%v", status, errMsg)
	}
	status, _, _, errMsg = forwardRequest(t.Context(), "http://cached.example.com/hook", "dns-cache-case-2", event)
	if status != "SUCCESS" {
		t.Fatalf("second request expected SUCCESS, got status=%s err=%v", status, errMsg)
	}
	if dnsLookupCalls != 1 {
		t.Fatalf("expected one DNS lookup for case-insensitive hostname cache, got %d", dnsLookupCalls)
	}
}

func TestAckFailureCacheLifecycle(t *testing.T) {
	ackFailureMu.Lock()
	origMessages := ackFailureMessages
	origLastGC := ackFailureLastGC
	ackFailureMessages = map[string]time.Time{}
	ackFailureLastGC = time.Time{}
	ackFailureMu.Unlock()

	defer func() {
		ackFailureMu.Lock()
		ackFailureMessages = origMessages
		ackFailureLastGC = origLastGC
		ackFailureMu.Unlock()
	}()

	const msgID = "ack-failure-test-message"

	if wasAckFailureRecently(msgID) {
		t.Fatal("expected cache miss before rememberAckFailure")
	}

	rememberAckFailure(msgID)
	if !wasAckFailureRecently(msgID) {
		t.Fatal("expected cache hit right after rememberAckFailure")
	}

	clearAckFailure(msgID)
	if wasAckFailureRecently(msgID) {
		t.Fatal("expected cache miss after clearAckFailure")
	}
}

func TestProcessMessageWithTransientBackoffDefersRepeatedFailures(t *testing.T) {
	origFn := processStreamMessageFn
	origBase := streamTransientBackoffBase
	origMax := streamTransientBackoffMax
	origJitter := streamTransientBackoffJ
	streamFailureMu.Lock()
	origEntries := streamFailureEntries
	origLastGC := streamFailureLastGC
	streamFailureEntries = map[string]streamFailureEntry{}
	streamFailureLastGC = time.Time{}
	streamFailureMu.Unlock()
	defer func() {
		processStreamMessageFn = origFn
		streamTransientBackoffBase = origBase
		streamTransientBackoffMax = origMax
		streamTransientBackoffJ = origJitter
		streamFailureMu.Lock()
		streamFailureEntries = origEntries
		streamFailureLastGC = origLastGC
		streamFailureMu.Unlock()
	}()

	streamTransientBackoffBase = 20 * time.Millisecond
	streamTransientBackoffMax = 80 * time.Millisecond
	streamTransientBackoffJ = 0

	calls := 0
	processStreamMessageFn = func(ctx context.Context, msg redis.XMessage) error {
		calls++
		return fmt.Errorf("transient upstream failure")
	}

	msg := redis.XMessage{ID: "transient-backoff-msg"}
	if err := processMessageWithTransientBackoff(t.Context(), msg); err == nil {
		t.Fatal("expected first attempt to return transient error")
	}
	if calls != 1 {
		t.Fatalf("expected one processing attempt, got %d", calls)
	}

	// Immediate retry should be deferred by in-memory backoff.
	if err := processMessageWithTransientBackoff(t.Context(), msg); err != nil {
		t.Fatalf("expected deferred retry to return nil, got error: %v", err)
	}
	if calls != 1 {
		t.Fatalf("expected deferred retry to skip processing, calls=%d", calls)
	}

	time.Sleep(25 * time.Millisecond)
	if err := processMessageWithTransientBackoff(t.Context(), msg); err == nil {
		t.Fatal("expected retry after cooldown to attempt processing and fail again")
	}
	if calls != 2 {
		t.Fatalf("expected second processing attempt after cooldown, got %d", calls)
	}
}

func TestProcessMessageWithTransientBackoffClearsStateAfterSuccess(t *testing.T) {
	origFn := processStreamMessageFn
	origBase := streamTransientBackoffBase
	origMax := streamTransientBackoffMax
	origJitter := streamTransientBackoffJ
	streamFailureMu.Lock()
	origEntries := streamFailureEntries
	origLastGC := streamFailureLastGC
	streamFailureEntries = map[string]streamFailureEntry{}
	streamFailureLastGC = time.Time{}
	streamFailureMu.Unlock()
	defer func() {
		processStreamMessageFn = origFn
		streamTransientBackoffBase = origBase
		streamTransientBackoffMax = origMax
		streamTransientBackoffJ = origJitter
		streamFailureMu.Lock()
		streamFailureEntries = origEntries
		streamFailureLastGC = origLastGC
		streamFailureMu.Unlock()
	}()

	streamTransientBackoffBase = 20 * time.Millisecond
	streamTransientBackoffMax = 80 * time.Millisecond
	streamTransientBackoffJ = 0

	calls := 0
	processStreamMessageFn = func(ctx context.Context, msg redis.XMessage) error {
		calls++
		if calls == 1 {
			return fmt.Errorf("transient once")
		}
		return nil
	}

	msg := redis.XMessage{ID: "transient-clear-msg"}
	if err := processMessageWithTransientBackoff(t.Context(), msg); err == nil {
		t.Fatal("expected first attempt to fail")
	}

	time.Sleep(25 * time.Millisecond)
	if err := processMessageWithTransientBackoff(t.Context(), msg); err != nil {
		t.Fatalf("expected second attempt to succeed, got %v", err)
	}
	if calls != 2 {
		t.Fatalf("expected two processing attempts by now, got %d", calls)
	}

	// Since success clears transient state, immediate next attempt should not defer.
	if err := processMessageWithTransientBackoff(t.Context(), msg); err != nil {
		t.Fatalf("expected immediate post-success attempt to run without deferral, got %v", err)
	}
	if calls != 3 {
		t.Fatalf("expected third processing attempt without deferral, got %d", calls)
	}
}

func TestComputeStreamTransientBackoffJitterBounds(t *testing.T) {
	origBase := streamTransientBackoffBase
	origMax := streamTransientBackoffMax
	origJitter := streamTransientBackoffJ
	defer func() {
		streamTransientBackoffBase = origBase
		streamTransientBackoffMax = origMax
		streamTransientBackoffJ = origJitter
	}()

	streamTransientBackoffBase = 200 * time.Millisecond
	streamTransientBackoffMax = 5 * time.Second
	streamTransientBackoffJ = 20

	delay1 := computeStreamTransientBackoff(3, "msg-a")
	delay2 := computeStreamTransientBackoff(3, "msg-a")
	if delay1 != delay2 {
		t.Fatalf("expected deterministic jitter for same key/attempt, got %v and %v", delay1, delay2)
	}
	if delay1 < 400*time.Millisecond || delay1 > 5*time.Second {
		t.Fatalf("delay out of expected bounds: %v", delay1)
	}
}

func TestValidateTargetHostnameDNSRejectsEmptyAddressSet(t *testing.T) {
	origDNS := dnsLookupFn
	dnsLookupFn = func(_ string) ([]string, error) { return []string{}, nil }
	defer func() { dnsLookupFn = origDNS }()

	dnsValidationMu.Lock()
	dnsValidationCache = map[string]dnsValidationCacheEntry{}
	dnsValidationLastGC = time.Time{}
	dnsValidationMu.Unlock()

	if err := validateTargetHostnameDNS("empty.example.com", "delivery-empty-dns"); err == nil {
		t.Fatal("expected validation error when DNS resolution returns empty address set")
	}
}

func TestForwardRequestAppendsOriginalQueryParams(t *testing.T) {
	var receivedFoo string
	var receivedExisting string

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedFoo = r.URL.Query().Get("foo")
		receivedExisting = r.URL.Query().Get("existing")
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	httpClient = &http.Client{Timeout: 10 * time.Second}

	event := EventPayload{
		HTTPMethod:  http.MethodPost,
		Headers:     map[string][]string{},
		QueryParams: url.Values{"foo": {"bar"}},
		Payload:     []byte{},
	}

	status, _, _, _ := forwardRequest(t.Context(), ts.URL+"?existing=1", "qp-test-delivery", event)
	if status != "SUCCESS" {
		t.Fatalf("expected SUCCESS, got %s", status)
	}
	if receivedFoo != "bar" {
		t.Fatalf("expected forwarded query foo=bar, got %q", receivedFoo)
	}
	if receivedExisting != "1" {
		t.Fatalf("expected preserved target query existing=1, got %q", receivedExisting)
	}
}

func TestDecodeIncomingEventEncrypted(t *testing.T) {
	origKey := encryptionKey
	defer func() { encryptionKey = origKey }()

	encryptionKey = []byte("0123456789abcdef0123456789abcdef")

	headers := map[string][]string{"Content-Type": {"application/json"}}
	headersJSON, err := json.Marshal(headers)
	if err != nil {
		t.Fatalf("marshal headers: %v", err)
	}
	payload := []byte(`{"ok":true}`)

	encHeaders, err := testEncryptBlob(headersJSON, encryptionKey)
	if err != nil {
		t.Fatalf("encrypt headers: %v", err)
	}
	encPayload, err := testEncryptBlob(payload, encryptionKey)
	if err != nil {
		t.Fatalf("encrypt payload: %v", err)
	}

	event := EventPayload{
		DeliveryID:        "11111111-1111-1111-1111-111111111111",
		Slug:              "test",
		HTTPMethod:        http.MethodPost,
		QueryParams:       url.Values{},
		HeadersEncrypted:  encHeaders,
		PayloadEncrypted:  encPayload,
		EncryptionVersion: encryptionVersion,
	}

	decoded, err := decodeIncomingEvent(event)
	if err != nil {
		t.Fatalf("decodeIncomingEvent returned error: %v", err)
	}
	if string(decoded.forwardPayload) != string(payload) {
		t.Fatalf("forward payload mismatch: got %q want %q", string(decoded.forwardPayload), string(payload))
	}
	if ct := decoded.forwardHeaders["Content-Type"]; len(ct) != 1 || ct[0] != "application/json" {
		t.Fatalf("forward headers mismatch: %+v", decoded.forwardHeaders)
	}
	if !decoded.encryptionVersion.Valid || decoded.encryptionVersion.String != encryptionVersion {
		t.Fatalf("expected encryption version %s in DB metadata, got %+v", encryptionVersion, decoded.encryptionVersion)
	}
	if len(decoded.payloadForDB) == 0 || len(decoded.payloadNonceForDB) == 0 {
		t.Fatal("expected encrypted payload+nonce for DB storage")
	}
}

func TestDecodeIncomingEventWithoutDecryptForMissingKey(t *testing.T) {
	origKey := encryptionKey
	defer func() { encryptionKey = origKey }()

	key := []byte("0123456789abcdef0123456789abcdef")
	headers := map[string][]string{"Content-Type": {"application/json"}}
	headersJSON, err := json.Marshal(headers)
	if err != nil {
		t.Fatalf("marshal headers: %v", err)
	}
	payload := []byte(`{"retry":"later"}`)

	encHeaders, err := testEncryptBlob(headersJSON, key)
	if err != nil {
		t.Fatalf("encrypt headers: %v", err)
	}
	encPayload, err := testEncryptBlob(payload, key)
	if err != nil {
		t.Fatalf("encrypt payload: %v", err)
	}

	encryptionKey = nil
	event := EventPayload{
		DeliveryID:        "22222222-2222-2222-2222-222222222222",
		Slug:              "test",
		HTTPMethod:        http.MethodPost,
		QueryParams:       url.Values{},
		HeadersEncrypted:  encHeaders,
		PayloadEncrypted:  encPayload,
		EncryptionVersion: encryptionVersion,
	}

	stored, err := decodeIncomingEventWithoutDecrypt(event)
	if err != nil {
		t.Fatalf("decodeIncomingEventWithoutDecrypt returned error: %v", err)
	}
	if !stored.encryptionVersion.Valid || stored.encryptionVersion.String != encryptionVersion {
		t.Fatalf("expected encryption version %s in stored metadata, got %+v", encryptionVersion, stored.encryptionVersion)
	}
	if len(stored.payloadForDB) == 0 || len(stored.payloadNonceForDB) == 0 {
		t.Fatal("expected encrypted payload+nonce to be preserved for storage")
	}

	encryptionKey = key
	decodedHeaders, decodedPayload, err := decodeStoredEvent(stored.headersForDB, stored.payloadForDB, stored.payloadNonceForDB, stored.encryptionVersion)
	if err != nil {
		t.Fatalf("decodeStoredEvent returned error: %v", err)
	}
	if string(decodedPayload) != string(payload) {
		t.Fatalf("decoded payload mismatch: got %q want %q", string(decodedPayload), string(payload))
	}
	if ct := decodedHeaders["Content-Type"]; len(ct) != 1 || ct[0] != "application/json" {
		t.Fatalf("decoded headers mismatch: %+v", decodedHeaders)
	}
}

func TestDecodeIncomingEventWithoutDecryptRejectsShortCiphertext(t *testing.T) {
	nonce := make([]byte, aesGCMNonceSize)
	event := EventPayload{
		DeliveryID:  "33333333-3333-3333-3333-333333333333",
		Slug:        "test",
		HTTPMethod:  http.MethodPost,
		QueryParams: url.Values{},
		HeadersEncrypted: &encryptedBlob{
			Nonce:      base64.StdEncoding.EncodeToString(nonce),
			Ciphertext: base64.StdEncoding.EncodeToString([]byte{1, 2, 3}),
		},
		PayloadEncrypted: &encryptedBlob{
			Nonce:      base64.StdEncoding.EncodeToString(nonce),
			Ciphertext: base64.StdEncoding.EncodeToString([]byte{1, 2, 3}),
		},
		EncryptionVersion: encryptionVersion,
	}

	if _, err := decodeIncomingEventWithoutDecrypt(event); err == nil {
		t.Fatal("expected short AES-GCM ciphertext to be rejected")
	}
}

func testEncryptBlob(plaintext []byte, key []byte) (*encryptedBlob, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	for i := range nonce {
		nonce[i] = byte(i + 1)
	}
	ciphertext := gcm.Seal(nil, nonce, plaintext, nil)
	return &encryptedBlob{
		Nonce:      base64.StdEncoding.EncodeToString(nonce),
		Ciphertext: base64.StdEncoding.EncodeToString(ciphertext),
	}, nil
}

func TestAcquireEndpointInflightSlotRespectsContext(t *testing.T) {
	origLimit := endpointInflightLimit
	origSlots := endpointInflightSlots
	endpointInflightLimit = 1
	endpointInflightSlots = map[string]*endpointInflightEntry{}
	defer func() {
		endpointInflightLimit = origLimit
		endpointInflightSlots = origSlots
	}()

	release, err := acquireEndpointInflightSlot(t.Context(), "endpoint-1")
	if err != nil {
		t.Fatalf("first acquire failed: %v", err)
	}
	defer release()

	blockedCtx, cancel := context.WithTimeout(t.Context(), 10*time.Millisecond)
	defer cancel()
	_, err = acquireEndpointInflightSlot(blockedCtx, "endpoint-1")
	if err == nil {
		t.Fatal("expected second acquire to fail by context timeout when inflight limit is reached")
	}
}

func TestTryAcquireEndpointSlotLocalFallback(t *testing.T) {
	origRedis := redisClient
	origLimit := endpointRPSLimit
	origCap := endpointLocalRateMaxKeys
	origWindows := localRateWindows
	origCleanup := localRateLastCleanup
	redisClient = nil
	endpointRPSLimit = 2
	endpointLocalRateMaxKeys = endpointLocalRateMaxEntriesDefault
	localRateWindows = map[string]endpointRateWindow{}
	localRateLastCleanup = 0
	defer func() {
		redisClient = origRedis
		endpointRPSLimit = origLimit
		endpointLocalRateMaxKeys = origCap
		localRateWindows = origWindows
		localRateLastCleanup = origCleanup
	}()

	second := time.Now().UTC().Unix()
	allowed, err := tryAcquireEndpointSlot(t.Context(), "endpoint-local", second)
	if err != nil {
		t.Fatalf("expected nil error for local fallback, got %v", err)
	}
	if !allowed {
		t.Fatal("first request in window must be allowed")
	}

	allowed, err = tryAcquireEndpointSlot(t.Context(), "endpoint-local", second)
	if err != nil {
		t.Fatalf("expected nil error for local fallback, got %v", err)
	}
	if !allowed {
		t.Fatal("second request in window must be allowed at limit=2")
	}

	allowed, err = tryAcquireEndpointSlot(t.Context(), "endpoint-local", second)
	if err != nil {
		t.Fatalf("expected nil error for local fallback, got %v", err)
	}
	if allowed {
		t.Fatal("third request in same second must be throttled")
	}

	allowed, err = tryAcquireEndpointSlot(t.Context(), "endpoint-local", second+1)
	if err != nil {
		t.Fatalf("expected nil error for local fallback, got %v", err)
	}
	if !allowed {
		t.Fatal("new second should reset local limiter window")
	}
}

func TestTryAcquireEndpointSlotLocalFallbackMapCap(t *testing.T) {
	origLimit := endpointRPSLimit
	origCap := endpointLocalRateMaxKeys
	origWindows := localRateWindows
	origCleanup := localRateLastCleanup
	endpointRPSLimit = 10
	endpointLocalRateMaxKeys = 1
	localRateWindows = map[string]endpointRateWindow{
		"endpoint-existing": {second: time.Now().UTC().Unix(), count: 1},
	}
	localRateLastCleanup = 0
	defer func() {
		endpointRPSLimit = origLimit
		endpointLocalRateMaxKeys = origCap
		localRateWindows = origWindows
		localRateLastCleanup = origCleanup
	}()

	if allowed := tryAcquireEndpointSlotLocal("endpoint-new", time.Now().UTC().Unix()); allowed {
		t.Fatal("expected new endpoint key to be rejected when local limiter map cap is reached")
	}
	if allowed := tryAcquireEndpointSlotLocal("endpoint-existing", time.Now().UTC().Unix()); !allowed {
		t.Fatal("expected existing endpoint key to remain processable at cap")
	}
}

func TestTryAcquireEndpointTokenLocalRetryAfter(t *testing.T) {
	origRedis := redisClient
	origLimit := endpointRPSLimit
	origWindows := localRateWindows
	origCleanup := localRateLastCleanup
	redisClient = nil
	endpointRPSLimit = 1
	localRateWindows = map[string]endpointRateWindow{}
	localRateLastCleanup = 0
	defer func() {
		redisClient = origRedis
		endpointRPSLimit = origLimit
		localRateWindows = origWindows
		localRateLastCleanup = origCleanup
	}()

	now := time.Now().UTC()
	allowed, retryAfter, err := tryAcquireEndpointToken(t.Context(), "endpoint-local-token", now)
	if err != nil {
		t.Fatalf("first token acquisition returned error: %v", err)
	}
	if !allowed {
		t.Fatal("first token acquisition should be allowed")
	}
	if retryAfter != 0 {
		t.Fatalf("expected zero retryAfter for allowed token, got %v", retryAfter)
	}

	allowed, retryAfter, err = tryAcquireEndpointToken(t.Context(), "endpoint-local-token", now)
	if err != nil {
		t.Fatalf("second token acquisition returned error: %v", err)
	}
	if allowed {
		t.Fatal("second token acquisition in same second should be throttled")
	}
	if retryAfter <= 0 || retryAfter > time.Second {
		t.Fatalf("expected retryAfter within (0, 1s], got %v", retryAfter)
	}
}

func TestRunEndpointInflightCleanupDropsIdleEntries(t *testing.T) {
	origSlots := endpointInflightSlots
	endpointInflightSlots = map[string]*endpointInflightEntry{
		"idle": &endpointInflightEntry{
			slots:    make(chan struct{}, 1),
			lastUsed: time.Now().UTC().Add(-2 * endpointInflightSlotIdleTTL),
		},
		"active": &endpointInflightEntry{
			slots:    make(chan struct{}, 1),
			lastUsed: time.Now().UTC(),
		},
	}
	endpointInflightSlots["active"].slots <- struct{}{}
	defer func() { endpointInflightSlots = origSlots }()

	runEndpointInflightCleanup(time.Now().UTC())

	if _, ok := endpointInflightSlots["idle"]; ok {
		t.Fatal("expected idle endpoint inflight entry to be removed by cleanup")
	}
	if _, ok := endpointInflightSlots["active"]; !ok {
		t.Fatal("expected active endpoint inflight entry to be retained")
	}
}

func TestParseNonNegativeIntEnv(t *testing.T) {
	t.Setenv("FORWARDER_TEST_NON_NEGATIVE", "12")
	if got := parseNonNegativeIntEnv("FORWARDER_TEST_NON_NEGATIVE", 7); got != 12 {
		t.Fatalf("expected 12, got %d", got)
	}

	t.Setenv("FORWARDER_TEST_NON_NEGATIVE", "0")
	if got := parseNonNegativeIntEnv("FORWARDER_TEST_NON_NEGATIVE", 7); got != 0 {
		t.Fatalf("expected 0, got %d", got)
	}

	t.Setenv("FORWARDER_TEST_NON_NEGATIVE", "-1")
	if got := parseNonNegativeIntEnv("FORWARDER_TEST_NON_NEGATIVE", 7); got != 7 {
		t.Fatalf("expected fallback 7 for negative value, got %d", got)
	}

	t.Setenv("FORWARDER_TEST_NON_NEGATIVE", "bad")
	if got := parseNonNegativeIntEnv("FORWARDER_TEST_NON_NEGATIVE", 7); got != 7 {
		t.Fatalf("expected fallback 7 for invalid value, got %d", got)
	}
}

func TestCheckForwarderReadinessSuccess(t *testing.T) {
	origReady := forwarderReady.Load()
	origRedisPing := redisReadinessPingFn
	origDBPing := dbReadinessPingFn
	forwarderReady.Store(true)
	redisReadinessPingFn = func(_ context.Context) error { return nil }
	dbReadinessPingFn = func(_ context.Context) error { return nil }
	defer func() {
		forwarderReady.Store(origReady)
		redisReadinessPingFn = origRedisPing
		dbReadinessPingFn = origDBPing
	}()

	if err := checkForwarderReadiness(t.Context()); err != nil {
		t.Fatalf("expected readiness check to succeed, got error: %v", err)
	}
}

func TestCheckForwarderReadinessReturnsNotReadyWhenFlagUnset(t *testing.T) {
	origReady := forwarderReady.Load()
	origRedisPing := redisReadinessPingFn
	origDBPing := dbReadinessPingFn
	forwarderReady.Store(false)
	redisReadinessPingFn = func(_ context.Context) error {
		t.Fatal("redis ping should not be called when forwarder is not ready")
		return nil
	}
	dbReadinessPingFn = func(_ context.Context) error {
		t.Fatal("db ping should not be called when forwarder is not ready")
		return nil
	}
	defer func() {
		forwarderReady.Store(origReady)
		redisReadinessPingFn = origRedisPing
		dbReadinessPingFn = origDBPing
	}()

	err := checkForwarderReadiness(t.Context())
	if err == nil {
		t.Fatal("expected readiness check to fail when ready flag is unset")
	}
	if !strings.Contains(err.Error(), "not ready") {
		t.Fatalf("expected not-ready error, got: %v", err)
	}
}

func TestCheckForwarderReadinessPropagatesDependencyFailures(t *testing.T) {
	origReady := forwarderReady.Load()
	origRedisPing := redisReadinessPingFn
	origDBPing := dbReadinessPingFn
	forwarderReady.Store(true)
	defer func() {
		forwarderReady.Store(origReady)
		redisReadinessPingFn = origRedisPing
		dbReadinessPingFn = origDBPing
	}()

	redisReadinessPingFn = func(_ context.Context) error { return errors.New("redis down") }
	dbReadinessPingFn = func(_ context.Context) error { return nil }
	err := checkForwarderReadiness(t.Context())
	if err == nil || !strings.Contains(err.Error(), "redis readiness ping failed") {
		t.Fatalf("expected redis readiness failure, got: %v", err)
	}

	redisReadinessPingFn = func(_ context.Context) error { return nil }
	dbReadinessPingFn = func(_ context.Context) error { return errors.New("db down") }
	err = checkForwarderReadiness(t.Context())
	if err == nil || !strings.Contains(err.Error(), "database readiness ping failed") {
		t.Fatalf("expected database readiness failure, got: %v", err)
	}
}

func TestPreviousRedisStreamID(t *testing.T) {
	if got, ok := previousRedisStreamID("1700000000000-5"); !ok || got != "1700000000000-4" {
		t.Fatalf("unexpected previous stream id for non-zero seq: got=%q ok=%v", got, ok)
	}

	if got, ok := previousRedisStreamID("1700000000000-0"); !ok || got != "1699999999999-18446744073709551615" {
		t.Fatalf("unexpected previous stream id for seq zero: got=%q ok=%v", got, ok)
	}

	if got, ok := previousRedisStreamID("0-0"); ok || got != "" {
		t.Fatalf("expected no previous stream id for 0-0, got=%q ok=%v", got, ok)
	}
}

func TestNextRedisStreamID(t *testing.T) {
	if got, ok := nextRedisStreamID("1700000000000-5"); !ok || got != "1700000000000-6" {
		t.Fatalf("unexpected next stream id for regular sequence: got=%q ok=%v", got, ok)
	}

	if got, ok := nextRedisStreamID("1700000000000-18446744073709551615"); !ok || got != "1700000000001-0" {
		t.Fatalf("unexpected next stream id for max sequence: got=%q ok=%v", got, ok)
	}
}

func TestCompareRedisStreamIDs(t *testing.T) {
	if got := compareRedisStreamIDs("1700000000000-1", "1700000000000-2"); got >= 0 {
		t.Fatalf("expected first id to be smaller, compare result=%d", got)
	}
	if got := compareRedisStreamIDs("1700000000001-0", "1700000000000-999"); got <= 0 {
		t.Fatalf("expected first id to be greater, compare result=%d", got)
	}
	if got := compareRedisStreamIDs("1700000000000-42", "1700000000000-42"); got != 0 {
		t.Fatalf("expected equal ids, compare result=%d", got)
	}
}

func TestTrimMainStreamOnceTrimsOnlySafeAcknowledgedRange(t *testing.T) {
	_, client, cleanup := setupTestRedis(t)
	defer cleanup()

	origRedis := redisClient
	origRetention := streamTrimRetention
	origMax := streamTrimMaxPerCycle
	origTimeout := streamTrimRedisTimeout
	redisClient = client
	streamTrimRetention = 24 * time.Hour
	streamTrimMaxPerCycle = 100
	streamTrimRedisTimeout = 2 * time.Second
	defer func() {
		redisClient = origRedis
		streamTrimRetention = origRetention
		streamTrimMaxPerCycle = origMax
		streamTrimRedisTimeout = origTimeout
	}()

	ctx := t.Context()
	if err := redisClient.XGroupCreateMkStream(ctx, streamName, forwarderGroup, "0").Err(); err != nil && !strings.Contains(err.Error(), "BUSYGROUP") {
		t.Fatalf("create stream group: %v", err)
	}

	ids := make([]string, 0, 3)
	for i := 0; i < 3; i++ {
		id, err := redisClient.XAdd(ctx, &redis.XAddArgs{
			Stream: streamName,
			Values: map[string]interface{}{"payload": fmt.Sprintf(`{"n":%d}`, i)},
		}).Result()
		if err != nil {
			t.Fatalf("xadd %d: %v", i, err)
		}
		ids = append(ids, id)
	}

	messages, err := readStreamMessages(ctx, "trim-test-consumer", ">", 0, 10)
	if err != nil {
		t.Fatalf("read stream messages: %v", err)
	}
	if len(messages) != 3 {
		t.Fatalf("expected 3 stream messages, got %d", len(messages))
	}

	if _, err := redisClient.XAck(ctx, streamName, forwarderGroup, ids[0]).Result(); err != nil {
		t.Fatalf("ack first message: %v", err)
	}

	trimmed, changed, err := trimMainStreamOnce(ctx, time.Now().UTC().Add(48*time.Hour))
	if err != nil {
		t.Fatalf("trimMainStreamOnce returned error: %v", err)
	}
	if !changed {
		t.Fatal("expected stream trim to report changed=true")
	}
	if trimmed != 1 {
		t.Fatalf("expected exactly one trimmed entry, got %d", trimmed)
	}

	mainLen, err := redisClient.XLen(ctx, streamName).Result()
	if err != nil {
		t.Fatalf("read stream len: %v", err)
	}
	if mainLen != 2 {
		t.Fatalf("expected 2 stream entries after trim, got %d", mainLen)
	}

	pending, err := redisClient.XPending(ctx, streamName, forwarderGroup).Result()
	if err != nil {
		t.Fatalf("xpending: %v", err)
	}
	if pending.Count != 2 {
		t.Fatalf("expected 2 pending messages after trim, got %d", pending.Count)
	}
	if pending.Lower != ids[1] {
		t.Fatalf("expected oldest pending id %s, got %s", ids[1], pending.Lower)
	}
}

func TestTrimMainStreamOnceTrimsAllAckedWhenNoPending(t *testing.T) {
	_, client, cleanup := setupTestRedis(t)
	defer cleanup()

	origRedis := redisClient
	origRetention := streamTrimRetention
	origMax := streamTrimMaxPerCycle
	origTimeout := streamTrimRedisTimeout
	redisClient = client
	streamTrimRetention = 24 * time.Hour
	streamTrimMaxPerCycle = 100
	streamTrimRedisTimeout = 2 * time.Second
	defer func() {
		redisClient = origRedis
		streamTrimRetention = origRetention
		streamTrimMaxPerCycle = origMax
		streamTrimRedisTimeout = origTimeout
	}()

	ctx := t.Context()
	if err := redisClient.XGroupCreateMkStream(ctx, streamName, forwarderGroup, "0").Err(); err != nil && !strings.Contains(err.Error(), "BUSYGROUP") {
		t.Fatalf("create stream group: %v", err)
	}

	ids := make([]string, 0, 2)
	for i := 0; i < 2; i++ {
		id, err := redisClient.XAdd(ctx, &redis.XAddArgs{
			Stream: streamName,
			Values: map[string]interface{}{"payload": fmt.Sprintf(`{"n":%d}`, i)},
		}).Result()
		if err != nil {
			t.Fatalf("xadd %d: %v", i, err)
		}
		ids = append(ids, id)
	}

	messages, err := readStreamMessages(ctx, "trim-test-consumer-no-pending", ">", 0, 10)
	if err != nil {
		t.Fatalf("read stream messages: %v", err)
	}
	if len(messages) != 2 {
		t.Fatalf("expected 2 stream messages, got %d", len(messages))
	}
	if _, err := redisClient.XAck(ctx, streamName, forwarderGroup, ids...).Result(); err != nil {
		t.Fatalf("ack messages: %v", err)
	}

	trimmed, changed, err := trimMainStreamOnce(ctx, time.Now().UTC().Add(48*time.Hour))
	if err != nil {
		t.Fatalf("trimMainStreamOnce returned error: %v", err)
	}
	if !changed {
		t.Fatal("expected stream trim to report changed=true")
	}
	if trimmed != 2 {
		t.Fatalf("expected exactly two trimmed entries, got %d", trimmed)
	}

	mainLen, err := redisClient.XLen(ctx, streamName).Result()
	if err != nil {
		t.Fatalf("read stream len: %v", err)
	}
	if mainLen != 0 {
		t.Fatalf("expected empty stream after trim, got %d entries", mainLen)
	}
}

func setupTestRedis(t *testing.T) (*miniredis.Miniredis, *redis.Client, func()) {
	t.Helper()

	mr, err := miniredis.Run()
	if err != nil {
		t.Fatalf("start miniredis: %v", err)
	}

	client := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	cleanup := func() {
		_ = client.Close()
		mr.Close()
	}
	return mr, client, cleanup
}

func TestClaimInitialDeliveryInsertsThenClaims(t *testing.T) {
	mockDB, mock, err := sqlmock.New()
	if err != nil {
		t.Fatalf("sqlmock.New: %v", err)
	}
	defer mockDB.Close()

	origDB := db
	db = mockDB
	defer func() { db = origDB }()

	deliveryID := "11111111-1111-1111-1111-111111111111"
	eventID := "22222222-2222-2222-2222-222222222222"
	leaseID := "33333333-3333-3333-3333-333333333333"

	mock.ExpectBegin()
	mock.ExpectExec("INSERT INTO deliveries").
		WithArgs(deliveryID, eventID, true).
		WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectQuery("UPDATE deliveries\\s+SET status = 'RETRY_IN_PROGRESS'").
		WithArgs(deliveryID, eventID, sqlmock.AnyArg(), sqlmock.AnyArg()).
		WillReturnRows(sqlmock.NewRows([]string{"retry_lease_id"}).AddRow(leaseID))
	mock.ExpectCommit()

	gotLease, claimed, err := claimInitialDelivery(t.Context(), deliveryID, eventID, true)
	if err != nil {
		t.Fatalf("claimInitialDelivery returned error: %v", err)
	}
	if !claimed {
		t.Fatal("expected claimInitialDelivery to claim delivery")
	}
	if gotLease != leaseID {
		t.Fatalf("unexpected lease id: got %s want %s", gotLease, leaseID)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("sql expectations not met: %v", err)
	}
}

func TestClaimInitialDeliveryReturnsFalseWhenAlreadyClaimed(t *testing.T) {
	mockDB, mock, err := sqlmock.New()
	if err != nil {
		t.Fatalf("sqlmock.New: %v", err)
	}
	defer mockDB.Close()

	origDB := db
	db = mockDB
	defer func() { db = origDB }()

	deliveryID := "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
	eventID := "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"

	mock.ExpectBegin()
	mock.ExpectExec("INSERT INTO deliveries").
		WithArgs(deliveryID, eventID, false).
		WillReturnResult(sqlmock.NewResult(0, 0))
	mock.ExpectQuery("UPDATE deliveries\\s+SET status = 'RETRY_IN_PROGRESS'").
		WithArgs(deliveryID, eventID, sqlmock.AnyArg(), sqlmock.AnyArg()).
		WillReturnRows(sqlmock.NewRows([]string{"retry_lease_id"}))
	mock.ExpectRollback()

	gotLease, claimed, err := claimInitialDelivery(t.Context(), deliveryID, eventID, false)
	if err != nil {
		t.Fatalf("claimInitialDelivery returned error: %v", err)
	}
	if claimed {
		t.Fatal("expected claimInitialDelivery to return claimed=false")
	}
	if gotLease != "" {
		t.Fatalf("expected empty lease id, got %q", gotLease)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("sql expectations not met: %v", err)
	}
}

func TestProcessMessageMissingPayloadMovesToDLQAndAcks(t *testing.T) {
	_, client, cleanup := setupTestRedis(t)
	defer cleanup()

	origRedis := redisClient
	redisClient = client
	defer func() { redisClient = origRedis }()

	ctx := t.Context()
	if err := redisClient.XGroupCreateMkStream(ctx, streamName, forwarderGroup, "0").Err(); err != nil && !strings.Contains(err.Error(), "BUSYGROUP") {
		t.Fatalf("create stream group: %v", err)
	}

	msgID, err := redisClient.XAdd(ctx, &redis.XAddArgs{
		Stream: streamName,
		Values: map[string]interface{}{
			"unexpected_field": "value",
		},
	}).Result()
	if err != nil {
		t.Fatalf("xadd malformed message: %v", err)
	}

	consumerID := "test-consumer-missing-payload"
	messages, err := readStreamMessages(ctx, consumerID, ">", 0, 10)
	if err != nil {
		t.Fatalf("read new stream messages: %v", err)
	}
	if len(messages) != 1 {
		t.Fatalf("expected one message, got %d", len(messages))
	}
	if messages[0].ID != msgID {
		t.Fatalf("unexpected message id: got %s want %s", messages[0].ID, msgID)
	}

	if err := processMessage(ctx, messages[0]); err != nil {
		t.Fatalf("processMessage returned error: %v", err)
	}

	pendingMessages, err := readStreamMessages(ctx, consumerID, "0", 0, 10)
	if err != nil {
		t.Fatalf("read pending stream messages: %v", err)
	}
	if len(pendingMessages) != 0 {
		t.Fatalf("expected malformed message to be acked, pending=%d", len(pendingMessages))
	}

	dlqEntries, err := redisClient.XRange(ctx, dlqStreamName, "-", "+").Result()
	if err != nil {
		t.Fatalf("read dlq stream: %v", err)
	}
	if len(dlqEntries) != 1 {
		t.Fatalf("expected one DLQ entry, got %d", len(dlqEntries))
	}
	reason := fmt.Sprintf("%v", dlqEntries[0].Values["reason"])
	if reason != "missing_stream_payload" {
		t.Fatalf("unexpected dlq reason: got %q", reason)
	}
	dlqMessageID := fmt.Sprintf("%v", dlqEntries[0].Values["message_id"])
	if dlqMessageID != msgID {
		t.Fatalf("unexpected dlq message_id: got %q want %q", dlqMessageID, msgID)
	}
}

func TestProcessMessageMissingPayloadKeepsMessageUnackedWhenDLQFails(t *testing.T) {
	_, client, cleanup := setupTestRedis(t)
	defer cleanup()

	origRedis := redisClient
	origDLQ := pushToDLQStrictFn
	redisClient = client
	pushToDLQStrictFn = func(_ context.Context, _ map[string]interface{}) error {
		return fmt.Errorf("dlq unavailable")
	}
	defer func() {
		redisClient = origRedis
		pushToDLQStrictFn = origDLQ
	}()

	ctx := t.Context()
	if err := redisClient.XGroupCreateMkStream(ctx, streamName, forwarderGroup, "0").Err(); err != nil && !strings.Contains(err.Error(), "BUSYGROUP") {
		t.Fatalf("create stream group: %v", err)
	}

	msgID, err := redisClient.XAdd(ctx, &redis.XAddArgs{
		Stream: streamName,
		Values: map[string]interface{}{
			"unexpected_field": "value",
		},
	}).Result()
	if err != nil {
		t.Fatalf("xadd malformed message: %v", err)
	}

	consumerID := "test-consumer-missing-payload-dlq-fail"
	messages, err := readStreamMessages(ctx, consumerID, ">", 0, 10)
	if err != nil {
		t.Fatalf("read new stream messages: %v", err)
	}
	if len(messages) != 1 {
		t.Fatalf("expected one message, got %d", len(messages))
	}
	if messages[0].ID != msgID {
		t.Fatalf("unexpected message id: got %s want %s", messages[0].ID, msgID)
	}

	if err := processMessage(ctx, messages[0]); err == nil {
		t.Fatal("expected processMessage to fail when DLQ write fails")
	}

	pendingMessages, err := readStreamMessages(ctx, consumerID, "0", 0, 10)
	if err != nil {
		t.Fatalf("read pending stream messages: %v", err)
	}
	if len(pendingMessages) != 1 {
		t.Fatalf("expected malformed message to remain pending when DLQ write fails, pending=%d", len(pendingMessages))
	}
	if pendingMessages[0].ID != msgID {
		t.Fatalf("unexpected pending message id: got %s want %s", pendingMessages[0].ID, msgID)
	}

	dlqLen, err := redisClient.XLen(ctx, dlqStreamName).Result()
	if err != nil {
		t.Fatalf("read dlq length: %v", err)
	}
	if dlqLen != 0 {
		t.Fatalf("expected DLQ stream to remain empty when strict DLQ hook fails, got len=%d", dlqLen)
	}
}

func TestProcessMessageInvalidQueryParamsMovesToDLQAndAcks(t *testing.T) {
	_, client, cleanup := setupTestRedis(t)
	defer cleanup()

	mockDB, mock, err := sqlmock.New()
	if err != nil {
		t.Fatalf("sqlmock.New: %v", err)
	}
	defer mockDB.Close()

	origDB := db
	origRedis := redisClient
	origMarshal := marshalQueryParamsFn
	db = mockDB
	redisClient = client
	marshalQueryParamsFn = func(_ url.Values) ([]byte, error) {
		return nil, fmt.Errorf("marshal failure")
	}
	defer func() {
		db = origDB
		redisClient = origRedis
		marshalQueryParamsFn = origMarshal
	}()

	ctx := t.Context()
	if err := redisClient.XGroupCreateMkStream(ctx, streamName, forwarderGroup, "0").Err(); err != nil && !strings.Contains(err.Error(), "BUSYGROUP") {
		t.Fatalf("create stream group: %v", err)
	}

	event := EventPayload{
		DeliveryID:  "aaaaaaaa-0000-0000-0000-000000000001",
		Slug:        "query-params-dlq-slug",
		HTTPMethod:  http.MethodPost,
		Headers:     map[string][]string{"Content-Type": {"application/json"}},
		QueryParams: url.Values{"foo": {"bar"}},
		Payload:     []byte(`{"hello":"world"}`),
		PayloadSize: int64(len(`{"hello":"world"}`)),
		ReceivedAt:  time.Now().UTC(),
	}
	payloadJSON, err := json.Marshal(event)
	if err != nil {
		t.Fatalf("marshal event payload: %v", err)
	}

	msgID, err := redisClient.XAdd(ctx, &redis.XAddArgs{
		Stream: streamName,
		Values: map[string]interface{}{"payload": string(payloadJSON)},
	}).Result()
	if err != nil {
		t.Fatalf("xadd stream message: %v", err)
	}

	mock.ExpectQuery("SELECT id,\\s+target_url,\\s+is_active,\\s+COALESCE\\(delivery_circuit_breaker_threshold, \\$2\\),\\s+COALESCE\\(delivery_circuit_breaker_open_seconds, \\$3\\)\\s+FROM endpoints\\s+WHERE slug = \\$1").
		WithArgs(event.Slug, deliveryCircuitBreakerThresholdDefault, deliveryCircuitBreakerOpenSecondsDefault).
		WillReturnRows(sqlmock.NewRows([]string{"id", "target_url", "is_active", "delivery_circuit_breaker_threshold", "delivery_circuit_breaker_open_seconds"}).
			AddRow("bbbbbbbb-0000-0000-0000-000000000001", "https://example.com/hook", true, 0, 60))

	consumerID := "test-consumer-invalid-query-params"
	messages, err := readStreamMessages(ctx, consumerID, ">", 0, 10)
	if err != nil {
		t.Fatalf("read new stream messages: %v", err)
	}
	if len(messages) != 1 {
		t.Fatalf("expected one message, got %d", len(messages))
	}
	if messages[0].ID != msgID {
		t.Fatalf("unexpected message id: got %s want %s", messages[0].ID, msgID)
	}

	if err := processMessage(ctx, messages[0]); err != nil {
		t.Fatalf("processMessage returned error: %v", err)
	}

	pendingMessages, err := readStreamMessages(ctx, consumerID, "0", 0, 10)
	if err != nil {
		t.Fatalf("read pending stream messages: %v", err)
	}
	if len(pendingMessages) != 0 {
		t.Fatalf("expected invalid-query-params message to be acked, pending=%d", len(pendingMessages))
	}

	dlqEntries, err := redisClient.XRange(ctx, dlqStreamName, "-", "+").Result()
	if err != nil {
		t.Fatalf("read dlq stream: %v", err)
	}
	if len(dlqEntries) != 1 {
		t.Fatalf("expected one DLQ entry, got %d", len(dlqEntries))
	}
	reason := fmt.Sprintf("%v", dlqEntries[0].Values["reason"])
	if reason != "invalid_query_params" {
		t.Fatalf("unexpected dlq reason: got %q", reason)
	}
	if got := fmt.Sprintf("%v", dlqEntries[0].Values["message_id"]); got != msgID {
		t.Fatalf("unexpected dlq message_id: got %q want %q", got, msgID)
	}

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("sql expectations not met: %v", err)
	}
}

func TestProcessMessageInvalidQueryParamsKeepsMessageUnackedWhenDLQFails(t *testing.T) {
	_, client, cleanup := setupTestRedis(t)
	defer cleanup()

	mockDB, mock, err := sqlmock.New()
	if err != nil {
		t.Fatalf("sqlmock.New: %v", err)
	}
	defer mockDB.Close()

	origDB := db
	origRedis := redisClient
	origMarshal := marshalQueryParamsFn
	origDLQ := pushToDLQStrictFn
	db = mockDB
	redisClient = client
	marshalQueryParamsFn = func(_ url.Values) ([]byte, error) {
		return nil, fmt.Errorf("marshal failure")
	}
	pushToDLQStrictFn = func(_ context.Context, _ map[string]interface{}) error {
		return fmt.Errorf("dlq unavailable")
	}
	defer func() {
		db = origDB
		redisClient = origRedis
		marshalQueryParamsFn = origMarshal
		pushToDLQStrictFn = origDLQ
	}()

	ctx := t.Context()
	if err := redisClient.XGroupCreateMkStream(ctx, streamName, forwarderGroup, "0").Err(); err != nil && !strings.Contains(err.Error(), "BUSYGROUP") {
		t.Fatalf("create stream group: %v", err)
	}

	event := EventPayload{
		DeliveryID:  "aaaaaaaa-0000-0000-0000-000000000002",
		Slug:        "query-params-dlq-fail-slug",
		HTTPMethod:  http.MethodPost,
		Headers:     map[string][]string{"Content-Type": {"application/json"}},
		QueryParams: url.Values{"foo": {"bar"}},
		Payload:     []byte(`{"hello":"world"}`),
		PayloadSize: int64(len(`{"hello":"world"}`)),
		ReceivedAt:  time.Now().UTC(),
	}
	payloadJSON, err := json.Marshal(event)
	if err != nil {
		t.Fatalf("marshal event payload: %v", err)
	}

	msgID, err := redisClient.XAdd(ctx, &redis.XAddArgs{
		Stream: streamName,
		Values: map[string]interface{}{"payload": string(payloadJSON)},
	}).Result()
	if err != nil {
		t.Fatalf("xadd stream message: %v", err)
	}

	mock.ExpectQuery("SELECT id,\\s+target_url,\\s+is_active,\\s+COALESCE\\(delivery_circuit_breaker_threshold, \\$2\\),\\s+COALESCE\\(delivery_circuit_breaker_open_seconds, \\$3\\)\\s+FROM endpoints\\s+WHERE slug = \\$1").
		WithArgs(event.Slug, deliveryCircuitBreakerThresholdDefault, deliveryCircuitBreakerOpenSecondsDefault).
		WillReturnRows(sqlmock.NewRows([]string{"id", "target_url", "is_active", "delivery_circuit_breaker_threshold", "delivery_circuit_breaker_open_seconds"}).
			AddRow("bbbbbbbb-0000-0000-0000-000000000002", "https://example.com/hook", true, 0, 60))

	consumerID := "test-consumer-invalid-query-params-dlq-fail"
	messages, err := readStreamMessages(ctx, consumerID, ">", 0, 10)
	if err != nil {
		t.Fatalf("read new stream messages: %v", err)
	}
	if len(messages) != 1 {
		t.Fatalf("expected one message, got %d", len(messages))
	}
	if messages[0].ID != msgID {
		t.Fatalf("unexpected message id: got %s want %s", messages[0].ID, msgID)
	}

	if err := processMessage(ctx, messages[0]); err == nil {
		t.Fatal("expected processMessage to fail when DLQ write fails")
	}

	pendingMessages, err := readStreamMessages(ctx, consumerID, "0", 0, 10)
	if err != nil {
		t.Fatalf("read pending stream messages: %v", err)
	}
	if len(pendingMessages) != 1 {
		t.Fatalf("expected invalid-query-params message to remain pending, pending=%d", len(pendingMessages))
	}
	if pendingMessages[0].ID != msgID {
		t.Fatalf("unexpected pending message id: got %s want %s", pendingMessages[0].ID, msgID)
	}

	dlqLen, err := redisClient.XLen(ctx, dlqStreamName).Result()
	if err != nil {
		t.Fatalf("read dlq length: %v", err)
	}
	if dlqLen != 0 {
		t.Fatalf("expected DLQ stream to remain empty when strict DLQ hook fails, got len=%d", dlqLen)
	}

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("sql expectations not met: %v", err)
	}
}

func TestEnqueueRetryDeliveryBatch(t *testing.T) {
	_, client, cleanup := setupTestRedis(t)
	defer cleanup()

	origRedis := redisClient
	redisClient = client
	defer func() { redisClient = origRedis }()

	now := time.Now().UTC()
	batch := []redis.Z{
		{Score: float64(now.Add(2 * time.Second).UnixMilli()), Member: "batch-a"},
		{Score: float64(now.Add(4 * time.Second).UnixMilli()), Member: "batch-b"},
	}

	if err := enqueueRetryDeliveryBatch(t.Context(), batch); err != nil {
		t.Fatalf("enqueueRetryDeliveryBatch returned error: %v", err)
	}

	members, err := redisClient.ZRange(t.Context(), retryZSetName, 0, -1).Result()
	if err != nil {
		t.Fatalf("read retry zset members: %v", err)
	}
	if len(members) != 2 || members[0] != "batch-a" || members[1] != "batch-b" {
		t.Fatalf("unexpected retry zset members: %v", members)
	}
}

func TestListDueRetryDeliveryIDsReturnsOnlyDue(t *testing.T) {
	_, client, cleanup := setupTestRedis(t)
	defer cleanup()

	origRedis := redisClient
	redisClient = client
	defer func() { redisClient = origRedis }()

	now := time.Now().UTC()
	dueA := "11111111-1111-1111-1111-111111111111"
	dueB := "22222222-2222-2222-2222-222222222222"
	future := "33333333-3333-3333-3333-333333333333"

	if err := redisClient.ZAdd(t.Context(), retryZSetName,
		redis.Z{Score: float64(now.Add(-2 * time.Second).UnixMilli()), Member: dueA},
		redis.Z{Score: float64(now.Add(-1 * time.Second).UnixMilli()), Member: dueB},
		redis.Z{Score: float64(now.Add(10 * time.Second).UnixMilli()), Member: future},
	).Err(); err != nil {
		t.Fatalf("seed retry zset: %v", err)
	}

	got, err := listDueRetryDeliveryIDs(t.Context(), now, 10)
	if err != nil {
		t.Fatalf("listDueRetryDeliveryIDs returned error: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("expected 2 due ids, got %d: %v", len(got), got)
	}
	if got[0] != dueA || got[1] != dueB {
		t.Fatalf("unexpected due order: %v", got)
	}
}

func TestClaimDueRetryDeliveryIDsRemovesOnlyDueMembers(t *testing.T) {
	_, client, cleanup := setupTestRedis(t)
	defer cleanup()

	origRedis := redisClient
	redisClient = client
	defer func() { redisClient = origRedis }()

	now := time.Now().UTC()
	dueA := "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
	dueB := "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
	future := "cccccccc-cccc-cccc-cccc-cccccccccccc"

	if err := redisClient.ZAdd(t.Context(), retryZSetName,
		redis.Z{Score: float64(now.Add(-2 * time.Second).UnixMilli()), Member: dueA},
		redis.Z{Score: float64(now.Add(-1 * time.Second).UnixMilli()), Member: dueB},
		redis.Z{Score: float64(now.Add(10 * time.Second).UnixMilli()), Member: future},
	).Err(); err != nil {
		t.Fatalf("seed retry zset: %v", err)
	}

	claimed, err := claimDueRetryDeliveryIDs(t.Context(), now, []string{dueA, future, dueB})
	if err != nil {
		t.Fatalf("claimDueRetryDeliveryIDs returned error: %v", err)
	}
	if len(claimed) != 2 {
		t.Fatalf("expected 2 claimed ids, got %d: %v", len(claimed), claimed)
	}
	if claimed[0] != dueA || claimed[1] != dueB {
		t.Fatalf("unexpected claimed order: %v", claimed)
	}

	remaining, err := redisClient.ZRange(t.Context(), retryZSetName, 0, -1).Result()
	if err != nil {
		t.Fatalf("read remaining retry zset: %v", err)
	}
	if len(remaining) != 1 || remaining[0] != future {
		t.Fatalf("expected only future member to remain, got %v", remaining)
	}
}

func TestReconcileRetryQueueUsesLookaheadAndEnqueues(t *testing.T) {
	mockDB, mock, err := sqlmock.New()
	if err != nil {
		t.Fatalf("sqlmock.New: %v", err)
	}
	defer mockDB.Close()

	_, redis, cleanupRedis := setupTestRedis(t)
	defer cleanupRedis()

	origDB := db
	origRedis := redisClient
	origLookahead := retryReconcileLookahead
	db = mockDB
	redisClient = redis
	retryReconcileLookahead = 15 * time.Minute
	defer func() {
		db = origDB
		redisClient = origRedis
		retryReconcileLookahead = origLookahead
	}()

	deliveryID := "dededede-dede-dede-dede-dededededede"
	nextRetryAt := time.Now().UTC().Add(5 * time.Minute)

	mock.ExpectQuery("SELECT id, next_retry_at\\s+FROM deliveries\\s+WHERE status = 'PENDING_RETRY'\\s+AND next_retry_at IS NOT NULL\\s+AND next_retry_at <= \\$3\\s+AND \\(next_retry_at > \\$1 OR \\(next_retry_at = \\$1 AND id::text > \\$2\\)\\)\\s+ORDER BY next_retry_at ASC, id::text ASC\\s+LIMIT \\$4").
		WithArgs(sqlmock.AnyArg(), "00000000-0000-0000-0000-000000000000", sqlmock.AnyArg(), retryReconcileBatch).
		WillReturnRows(sqlmock.NewRows([]string{"id", "next_retry_at"}).
			AddRow(deliveryID, nextRetryAt))

	if err := reconcileRetryQueue(t.Context()); err != nil {
		t.Fatalf("reconcileRetryQueue returned error: %v", err)
	}

	members, err := redisClient.ZRange(t.Context(), retryZSetName, 0, -1).Result()
	if err != nil {
		t.Fatalf("read retry zset: %v", err)
	}
	if len(members) != 1 || members[0] != deliveryID {
		t.Fatalf("expected zset to contain reconciled delivery %q, got %v", deliveryID, members)
	}

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("sql expectations not met: %v", err)
	}
}

func TestReconcileRetryQueueNoRows(t *testing.T) {
	mockDB, mock, err := sqlmock.New()
	if err != nil {
		t.Fatalf("sqlmock.New: %v", err)
	}
	defer mockDB.Close()

	_, redis, cleanupRedis := setupTestRedis(t)
	defer cleanupRedis()

	origDB := db
	origRedis := redisClient
	origLookahead := retryReconcileLookahead
	db = mockDB
	redisClient = redis
	retryReconcileLookahead = 15 * time.Minute
	defer func() {
		db = origDB
		redisClient = origRedis
		retryReconcileLookahead = origLookahead
	}()

	mock.ExpectQuery("SELECT id, next_retry_at\\s+FROM deliveries\\s+WHERE status = 'PENDING_RETRY'\\s+AND next_retry_at IS NOT NULL\\s+AND next_retry_at <= \\$3\\s+AND \\(next_retry_at > \\$1 OR \\(next_retry_at = \\$1 AND id::text > \\$2\\)\\)\\s+ORDER BY next_retry_at ASC, id::text ASC\\s+LIMIT \\$4").
		WithArgs(sqlmock.AnyArg(), "00000000-0000-0000-0000-000000000000", sqlmock.AnyArg(), retryReconcileBatch).
		WillReturnRows(sqlmock.NewRows([]string{"id", "next_retry_at"}))

	if err := reconcileRetryQueue(t.Context()); err != nil {
		t.Fatalf("reconcileRetryQueue returned error: %v", err)
	}

	members, err := redisClient.ZRange(t.Context(), retryZSetName, 0, -1).Result()
	if err != nil {
		t.Fatalf("read retry zset: %v", err)
	}
	if len(members) != 0 {
		t.Fatalf("expected empty retry zset, got %v", members)
	}

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("sql expectations not met: %v", err)
	}
}

func TestRecoverStaleRetryClaimsBatchedAndEnqueues(t *testing.T) {
	mockDB, mock, err := sqlmock.New()
	if err != nil {
		t.Fatalf("sqlmock.New: %v", err)
	}
	defer mockDB.Close()

	_, redis, cleanupRedis := setupTestRedis(t)
	defer cleanupRedis()

	origDB := db
	origRedis := redisClient
	origBatchSize := retryRecoveryBatchSize
	origMaxBatches := retryRecoveryMaxBatches
	origRecoveryJitterMs := retryRecoveryJitterMs
	db = mockDB
	redisClient = redis
	retryRecoveryBatchSize = 2
	retryRecoveryMaxBatches = 5
	retryRecoveryJitterMs = 0
	defer func() {
		db = origDB
		redisClient = origRedis
		retryRecoveryBatchSize = origBatchSize
		retryRecoveryMaxBatches = origMaxBatches
		retryRecoveryJitterMs = origRecoveryJitterMs
	}()

	t1 := time.Now().UTC()
	t2 := t1.Add(1 * time.Second)
	t3 := t1.Add(2 * time.Second)
	d1 := "11111111-1111-1111-1111-111111111111"
	d2 := "22222222-2222-2222-2222-222222222222"
	d3 := "33333333-3333-3333-3333-333333333333"

	query := "WITH candidates AS \\(\\s+SELECT id\\s+FROM deliveries\\s+WHERE status = 'RETRY_IN_PROGRESS'\\s+AND next_retry_at IS NOT NULL\\s+AND next_retry_at <= NOW\\(\\)\\s+ORDER BY next_retry_at ASC, id ASC\\s+LIMIT \\$1\\s+FOR UPDATE SKIP LOCKED\\s+\\),\\s+recovered AS \\(\\s+UPDATE deliveries d\\s+SET status = 'PENDING_RETRY',\\s+next_retry_at = NOW\\(\\) \\+ \\(random\\(\\) \\* \\$2::double precision\\) \\* INTERVAL '1 millisecond',\\s+retry_lease_id = NULL\\s+FROM candidates c\\s+WHERE d.id = c.id\\s+RETURNING d.id, d.next_retry_at\\s+\\)\\s+SELECT id, next_retry_at FROM recovered"

	mock.ExpectQuery(query).
		WithArgs(retryRecoveryBatchSize, retryRecoveryJitterMs).
		WillReturnRows(sqlmock.NewRows([]string{"id", "next_retry_at"}).
			AddRow(d1, t1).
			AddRow(d2, t2))
	mock.ExpectQuery(query).
		WithArgs(retryRecoveryBatchSize, retryRecoveryJitterMs).
		WillReturnRows(sqlmock.NewRows([]string{"id", "next_retry_at"}).
			AddRow(d3, t3))

	if err := recoverStaleRetryClaims(t.Context()); err != nil {
		t.Fatalf("recoverStaleRetryClaims returned error: %v", err)
	}

	members, err := redisClient.ZRange(t.Context(), retryZSetName, 0, -1).Result()
	if err != nil {
		t.Fatalf("read retry zset: %v", err)
	}
	if len(members) != 3 {
		t.Fatalf("expected 3 recovered members, got %d: %v", len(members), members)
	}
	if members[0] != d1 || members[1] != d2 || members[2] != d3 {
		t.Fatalf("unexpected recovered order: %v", members)
	}

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("sql expectations not met: %v", err)
	}
}

func TestTryAcquireEndpointGlobalInflightAcquireRelease(t *testing.T) {
	_, client, cleanup := setupTestRedis(t)
	defer cleanup()

	origRedis := redisClient
	origLimit := endpointGlobalInflight
	origLease := endpointGlobalLease
	redisClient = client
	endpointGlobalInflight = 2
	endpointGlobalLease = 5 * time.Second
	defer func() {
		redisClient = origRedis
		endpointGlobalInflight = origLimit
		endpointGlobalLease = origLease
	}()

	allowed, err := tryAcquireEndpointGlobalInflight(t.Context(), "endpoint-a")
	if err != nil {
		t.Fatalf("first acquire returned error: %v", err)
	}
	if !allowed {
		t.Fatal("first acquire should be allowed")
	}

	allowed, err = tryAcquireEndpointGlobalInflight(t.Context(), "endpoint-a")
	if err != nil {
		t.Fatalf("second acquire returned error: %v", err)
	}
	if !allowed {
		t.Fatal("second acquire should be allowed at limit=2")
	}

	allowed, err = tryAcquireEndpointGlobalInflight(t.Context(), "endpoint-a")
	if err != nil {
		t.Fatalf("third acquire returned error: %v", err)
	}
	if allowed {
		t.Fatal("third acquire should be denied at limit=2")
	}

	releaseEndpointGlobalInflight("endpoint-a")

	allowed, err = tryAcquireEndpointGlobalInflight(t.Context(), "endpoint-a")
	if err != nil {
		t.Fatalf("acquire after release returned error: %v", err)
	}
	if !allowed {
		t.Fatal("acquire after release should be allowed")
	}
}

func TestTryAcquireEndpointGlobalInflightDenyDoesNotRefreshTTL(t *testing.T) {
	mr, client, cleanup := setupTestRedis(t)
	defer cleanup()

	origRedis := redisClient
	origLimit := endpointGlobalInflight
	origLease := endpointGlobalLease
	redisClient = client
	endpointGlobalInflight = 1
	endpointGlobalLease = 1 * time.Second
	defer func() {
		redisClient = origRedis
		endpointGlobalInflight = origLimit
		endpointGlobalLease = origLease
	}()

	allowed, err := tryAcquireEndpointGlobalInflight(t.Context(), "endpoint-ttl")
	if err != nil {
		t.Fatalf("acquire returned error: %v", err)
	}
	if !allowed {
		t.Fatal("acquire should be allowed")
	}

	key := "frl:inflight:endpoint-ttl"
	mr.FastForward(700 * time.Millisecond)
	ttlBefore := mr.TTL(key)
	if ttlBefore <= 0 {
		t.Fatalf("expected positive ttl before deny, got %v", ttlBefore)
	}

	allowed, err = tryAcquireEndpointGlobalInflight(t.Context(), "endpoint-ttl")
	if err != nil {
		t.Fatalf("deny acquire returned error: %v", err)
	}
	if allowed {
		t.Fatal("second acquire should be denied at limit=1")
	}

	ttlAfter := mr.TTL(key)
	if ttlAfter > ttlBefore+50*time.Millisecond {
		t.Fatalf("deny path unexpectedly refreshed ttl: before=%v after=%v", ttlBefore, ttlAfter)
	}
}

func TestAcquireEndpointInflightSlotUsesGlobalLimit(t *testing.T) {
	_, client, cleanup := setupTestRedis(t)
	defer cleanup()

	origRedis := redisClient
	origGlobalLimit := endpointGlobalInflight
	origGlobalLease := endpointGlobalLease
	origLocalLimit := endpointInflightLimit
	origSlots := endpointInflightSlots
	redisClient = client
	endpointGlobalInflight = 1
	endpointGlobalLease = 5 * time.Second
	endpointInflightLimit = 10
	endpointInflightSlots = map[string]*endpointInflightEntry{}
	defer func() {
		redisClient = origRedis
		endpointGlobalInflight = origGlobalLimit
		endpointGlobalLease = origGlobalLease
		endpointInflightLimit = origLocalLimit
		endpointInflightSlots = origSlots
	}()

	release, err := acquireEndpointInflightSlot(t.Context(), "endpoint-global")
	if err != nil {
		t.Fatalf("first acquire failed: %v", err)
	}
	defer release()

	blockedCtx, cancel := context.WithTimeout(t.Context(), 40*time.Millisecond)
	defer cancel()
	_, err = acquireEndpointInflightSlot(blockedCtx, "endpoint-global")
	if err == nil {
		t.Fatal("second acquire should be blocked by global inflight limit")
	}
}

func TestAcquireEndpointInflightSlotContextErrorDoesNotFallbackToLocalOnly(t *testing.T) {
	origGlobalLimit := endpointGlobalInflight
	origLocalLimit := endpointInflightLimit
	origSlots := endpointInflightSlots
	origAcquireFn := endpointGlobalInflightAcquireFn
	endpointGlobalInflight = 1
	endpointInflightLimit = 1
	endpointInflightSlots = map[string]*endpointInflightEntry{}
	endpointGlobalInflightAcquireFn = func(ctx context.Context, _ string) (bool, error) {
		<-ctx.Done()
		return false, ctx.Err()
	}
	defer func() {
		endpointGlobalInflight = origGlobalLimit
		endpointInflightLimit = origLocalLimit
		endpointInflightSlots = origSlots
		endpointGlobalInflightAcquireFn = origAcquireFn
	}()

	acquireCtx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()

	_, err := acquireEndpointInflightSlot(acquireCtx, "endpoint-timeout")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context deadline error, got %v", err)
	}

	endpointGlobalInflightAcquireFn = func(context.Context, string) (bool, error) { return true, nil }
	release, err := acquireEndpointInflightSlot(t.Context(), "endpoint-timeout")
	if err != nil {
		t.Fatalf("expected local slot to be released after context failure, got %v", err)
	}
	release()
}

func TestTryAcquireRetryEndpointSlotRespectsCap(t *testing.T) {
	origCap := retryEndpointMaxInflight
	origSlots := retryEndpointSlots
	retryEndpointMaxInflight = 1
	retryEndpointSlots = map[string]*endpointInflightEntry{}
	defer func() {
		retryEndpointMaxInflight = origCap
		retryEndpointSlots = origSlots
	}()

	release, ok := tryAcquireRetryEndpointSlot("endpoint-retry-cap")
	if !ok {
		t.Fatal("first retry endpoint slot acquisition should succeed")
	}
	defer release()

	_, ok = tryAcquireRetryEndpointSlot("endpoint-retry-cap")
	if ok {
		t.Fatal("second retry endpoint slot acquisition should fail at cap")
	}
}

func TestLoadRetryDispatchHintPendingActive(t *testing.T) {
	mockDB, mock, err := sqlmock.New()
	if err != nil {
		t.Fatalf("sqlmock.New: %v", err)
	}
	defer mockDB.Close()

	origDB := db
	db = mockDB
	defer func() { db = origDB }()

	deliveryID := "99999999-aaaa-bbbb-cccc-dddddddddddd"
	endpointID := "12121212-aaaa-bbbb-cccc-dddddddddddd"

	mock.ExpectQuery("SELECT d.status, ep.id, ep.is_active\\s+FROM deliveries d\\s+JOIN events e ON e.id = d.event_id\\s+JOIN endpoints ep ON ep.id = e.endpoint_id\\s+WHERE d.id = \\$1").
		WithArgs(deliveryID).
		WillReturnRows(sqlmock.NewRows([]string{"status", "id", "is_active"}).
			AddRow("PENDING_RETRY", endpointID, true))

	hint, err := loadRetryDispatchHint(t.Context(), deliveryID)
	if err != nil {
		t.Fatalf("loadRetryDispatchHint returned error: %v", err)
	}
	if !hint.pendingRetry || !hint.endpointActive || hint.endpointID != endpointID {
		t.Fatalf("unexpected retry dispatch hint: %+v", hint)
	}

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("sql expectations not met: %v", err)
	}
}

func TestLoadRetryDispatchHintsBulk(t *testing.T) {
	mockDB, mock, err := sqlmock.New()
	if err != nil {
		t.Fatalf("sqlmock.New: %v", err)
	}
	defer mockDB.Close()

	origDB := db
	db = mockDB
	defer func() { db = origDB }()

	deliveryA := "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
	deliveryB := "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
	endpointA := "11111111-1111-1111-1111-111111111111"
	endpointB := "22222222-2222-2222-2222-222222222222"

	mock.ExpectQuery("SELECT d.id::text, d.status, ep.id::text, ep.is_active\\s+FROM deliveries d\\s+JOIN events e ON e.id = d.event_id\\s+JOIN endpoints ep ON ep.id = e.endpoint_id\\s+WHERE d.id IN \\(\\$1,\\$2\\)").
		WithArgs(deliveryA, deliveryB).
		WillReturnRows(sqlmock.NewRows([]string{"id", "status", "endpoint_id", "is_active"}).
			AddRow(deliveryA, "PENDING_RETRY", endpointA, true).
			AddRow(deliveryB, "SUCCESS", endpointB, true))

	hints, err := loadRetryDispatchHints(t.Context(), []string{deliveryA, deliveryB})
	if err != nil {
		t.Fatalf("loadRetryDispatchHints returned error: %v", err)
	}

	hintA, ok := hints[deliveryA]
	if !ok {
		t.Fatalf("missing hint for %s", deliveryA)
	}
	if !hintA.pendingRetry || !hintA.endpointActive || hintA.endpointID != endpointA {
		t.Fatalf("unexpected hint A: %+v", hintA)
	}

	hintB, ok := hints[deliveryB]
	if !ok {
		t.Fatalf("missing hint for %s", deliveryB)
	}
	if hintB.pendingRetry || !hintB.endpointActive || hintB.endpointID != endpointB {
		t.Fatalf("unexpected hint B: %+v", hintB)
	}

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("sql expectations not met: %v", err)
	}
}

func TestReorderRetryIDsByEndpointFairnessRoundRobin(t *testing.T) {
	ids := []string{"a1", "a2", "a3", "b1", "b2", "c1"}
	hints := map[string]retryDispatchHint{
		"a1": {endpointID: "ep-a", pendingRetry: true, endpointActive: true},
		"a2": {endpointID: "ep-a", pendingRetry: true, endpointActive: true},
		"a3": {endpointID: "ep-a", pendingRetry: true, endpointActive: true},
		"b1": {endpointID: "ep-b", pendingRetry: true, endpointActive: true},
		"b2": {endpointID: "ep-b", pendingRetry: true, endpointActive: true},
		"c1": {endpointID: "ep-c", pendingRetry: true, endpointActive: true},
	}

	ordered := reorderRetryIDsByEndpointFairness(ids, hints)
	expected := []string{"a1", "b1", "c1", "a2", "b2", "a3"}
	if len(ordered) != len(expected) {
		t.Fatalf("unexpected ordered length: got=%d want=%d (%v)", len(ordered), len(expected), ordered)
	}
	for i := range expected {
		if ordered[i] != expected[i] {
			t.Fatalf("unexpected ordering at %d: got=%q want=%q (%v)", i, ordered[i], expected[i], ordered)
		}
	}
}

func TestLoadRetryDispatchHintNotFound(t *testing.T) {
	mockDB, mock, err := sqlmock.New()
	if err != nil {
		t.Fatalf("sqlmock.New: %v", err)
	}
	defer mockDB.Close()

	origDB := db
	db = mockDB
	defer func() { db = origDB }()

	deliveryID := "no-row-delivery-id"

	mock.ExpectQuery("SELECT d.status, ep.id, ep.is_active\\s+FROM deliveries d\\s+JOIN events e ON e.id = d.event_id\\s+JOIN endpoints ep ON ep.id = e.endpoint_id\\s+WHERE d.id = \\$1").
		WithArgs(deliveryID).
		WillReturnError(sql.ErrNoRows)

	hint, err := loadRetryDispatchHint(t.Context(), deliveryID)
	if err != nil {
		t.Fatalf("loadRetryDispatchHint returned error: %v", err)
	}
	if hint.pendingRetry || hint.endpointActive || hint.endpointID != "" {
		t.Fatalf("expected empty hint for missing delivery, got %+v", hint)
	}

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("sql expectations not met: %v", err)
	}
}

func TestProcessRetryIDBatchDefersOnPerEndpointRetryCap(t *testing.T) {
	mockDB, mock, err := sqlmock.New()
	if err != nil {
		t.Fatalf("sqlmock.New: %v", err)
	}
	defer mockDB.Close()

	_, redis, cleanupRedis := setupTestRedis(t)
	defer cleanupRedis()

	origDB := db
	origRedis := redisClient
	origPartitions := payloadPartitionsEnabled
	origRetryEndpointCap := retryEndpointMaxInflight
	origRetryEndpointSlots := retryEndpointSlots
	origRetryEndpointDelay := retryEndpointFairnessDly
	origEndpointRPS := endpointRPSLimit
	origEndpointInflight := endpointInflightLimit
	origEndpointGlobal := endpointGlobalInflight
	origEncryptionKey := encryptionKey
	origJitter := retryJitterPercent
	db = mockDB
	redisClient = redis
	payloadPartitionsEnabled = false
	retryEndpointMaxInflight = 1
	retryEndpointSlots = map[string]*endpointInflightEntry{}
	retryEndpointFairnessDly = 1500 * time.Millisecond
	retryJitterPercent = 0
	endpointRPSLimit = 0
	endpointInflightLimit = 0
	endpointGlobalInflight = 0
	encryptionKey = nil
	defer func() {
		db = origDB
		redisClient = origRedis
		payloadPartitionsEnabled = origPartitions
		retryEndpointMaxInflight = origRetryEndpointCap
		retryEndpointSlots = origRetryEndpointSlots
		retryEndpointFairnessDly = origRetryEndpointDelay
		endpointRPSLimit = origEndpointRPS
		endpointInflightLimit = origEndpointInflight
		endpointGlobalInflight = origEndpointGlobal
		encryptionKey = origEncryptionKey
		retryJitterPercent = origJitter
	}()

	deliveryID := "41414141-4141-4141-4141-414141414141"
	endpointID := "61616161-6161-6161-6161-616161616161"

	// Occupy the per-endpoint retry slot so the batch path must defer this retry.
	heldRelease, ok := tryAcquireRetryEndpointSlot(endpointID)
	if !ok {
		t.Fatal("failed to pre-acquire retry endpoint slot for test setup")
	}
	defer heldRelease()

	mock.ExpectQuery("SELECT d.id::text, d.status, ep.id::text, ep.is_active\\s+FROM deliveries d\\s+JOIN events e ON e.id = d.event_id\\s+JOIN endpoints ep ON ep.id = e.endpoint_id\\s+WHERE d.id IN \\(\\$1\\)").
		WithArgs(deliveryID).
		WillReturnRows(sqlmock.NewRows([]string{"id", "status", "endpoint_id", "is_active"}).
			AddRow(deliveryID, "PENDING_RETRY", endpointID, true))

	mock.ExpectExec("UPDATE deliveries\\s+SET next_retry_at = \\$2").
		WithArgs(deliveryID, sqlmock.AnyArg()).
		WillReturnResult(sqlmock.NewResult(0, 1))

	start := time.Now().UTC()
	processRetryIDBatch(t.Context(), []string{deliveryID})

	retries, err := redis.ZRange(t.Context(), retryZSetName, 0, -1).Result()
	if err != nil {
		t.Fatalf("read retry zset: %v", err)
	}
	if len(retries) != 1 || retries[0] != deliveryID {
		t.Fatalf("expected deferred retry delivery in zset, got %v", retries)
	}
	score, err := redis.ZScore(t.Context(), retryZSetName, deliveryID).Result()
	if err != nil {
		t.Fatalf("read retry zset score: %v", err)
	}
	lower := float64(start.Add(1200 * time.Millisecond).UnixMilli())
	upper := float64(start.Add(2500 * time.Millisecond).UnixMilli())
	if score < lower || score > upper {
		t.Fatalf("retry fairness requeue score outside expected window: got=%f expected within [%f,%f]", score, lower, upper)
	}

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("sql expectations not met: %v", err)
	}
}

func TestMarkUndeliverableDeliveryFailedPreservesManualFlag(t *testing.T) {
	mockDB, mock, err := sqlmock.New()
	if err != nil {
		t.Fatalf("sqlmock.New: %v", err)
	}
	defer mockDB.Close()

	origDB := db
	db = mockDB
	defer func() { db = origDB }()

	deliveryID := "11111111-1111-1111-1111-111111111111"
	eventID := "22222222-2222-2222-2222-222222222222"
	reason := "endpoint_not_found"

	mock.ExpectExec("INSERT INTO deliveries").
		WithArgs(deliveryID, eventID, reason, true).
		WillReturnResult(sqlmock.NewResult(0, 1))

	marked, err := markUndeliverableDeliveryFailed(t.Context(), deliveryID, eventID, reason, true)
	if err != nil {
		t.Fatalf("markUndeliverableDeliveryFailed returned error: %v", err)
	}
	if !marked {
		t.Fatal("expected markUndeliverableDeliveryFailed to return marked=true")
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("sql expectations not met: %v", err)
	}
}

func TestParkInactiveEndpointDeliveryPreservesManualFlagAndEnqueuesRetry(t *testing.T) {
	mockDB, mock, err := sqlmock.New()
	if err != nil {
		t.Fatalf("sqlmock.New: %v", err)
	}
	defer mockDB.Close()

	origDB := db
	db = mockDB
	defer func() { db = origDB }()

	_, redis, cleanupRedis := setupTestRedis(t)
	defer cleanupRedis()

	origRedis := redisClient
	redisClient = redis
	defer func() { redisClient = origRedis }()

	deliveryID := "33333333-3333-3333-3333-333333333333"
	eventID := "44444444-4444-4444-4444-444444444444"

	mock.ExpectExec("INSERT INTO deliveries").
		WithArgs(deliveryID, eventID, sqlmock.AnyArg(), true).
		WillReturnResult(sqlmock.NewResult(0, 1))

	nextRetryAt, scheduled, err := parkInactiveEndpointDelivery(t.Context(), deliveryID, eventID, true)
	if err != nil {
		t.Fatalf("parkInactiveEndpointDelivery returned error: %v", err)
	}
	if !scheduled {
		t.Fatal("expected parked delivery to be scheduled")
	}
	if nextRetryAt.IsZero() {
		t.Fatal("expected non-zero nextRetryAt")
	}

	members, err := redisClient.ZRange(t.Context(), retryZSetName, 0, -1).Result()
	if err != nil {
		t.Fatalf("read retry zset: %v", err)
	}
	if len(members) != 1 || members[0] != deliveryID {
		t.Fatalf("expected retry zset to contain %q once, got %v", deliveryID, members)
	}

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("sql expectations not met: %v", err)
	}
}

func TestParkDeliveryForRetryUsesProvidedDelay(t *testing.T) {
	mockDB, mock, err := sqlmock.New()
	if err != nil {
		t.Fatalf("sqlmock.New: %v", err)
	}
	defer mockDB.Close()

	origDB := db
	db = mockDB
	defer func() { db = origDB }()

	_, redis, cleanupRedis := setupTestRedis(t)
	defer cleanupRedis()
	origRedis := redisClient
	redisClient = redis
	defer func() { redisClient = origRedis }()

	deliveryID := "55555555-5555-5555-5555-555555555555"
	eventID := "66666666-6666-6666-6666-666666666666"
	delay := 2 * time.Minute
	start := time.Now().UTC()

	mock.ExpectExec("INSERT INTO deliveries").
		WithArgs(deliveryID, eventID, sqlmock.AnyArg(), true).
		WillReturnResult(sqlmock.NewResult(0, 1))

	nextRetryAt, scheduled, err := parkDeliveryForRetry(t.Context(), deliveryID, eventID, true, delay)
	if err != nil {
		t.Fatalf("parkDeliveryForRetry returned error: %v", err)
	}
	if !scheduled {
		t.Fatal("expected delivery to be scheduled")
	}
	if nextRetryAt.Before(start.Add(delay-2*time.Second)) || nextRetryAt.After(start.Add(delay+2*time.Second)) {
		t.Fatalf("nextRetryAt outside expected delay window: got=%v", nextRetryAt)
	}

	score, err := redisClient.ZScore(t.Context(), retryZSetName, deliveryID).Result()
	if err != nil {
		t.Fatalf("read zset score: %v", err)
	}
	if score < float64(start.Add(delay-2*time.Second).UnixMilli()) || score > float64(start.Add(delay+2*time.Second).UnixMilli()) {
		t.Fatalf("zset retry score outside expected window: got=%f", score)
	}

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("sql expectations not met: %v", err)
	}
}

func TestRequeueRetryWithDelayUsesProvidedDelay(t *testing.T) {
	mockDB, mock, err := sqlmock.New()
	if err != nil {
		t.Fatalf("sqlmock.New: %v", err)
	}
	defer mockDB.Close()

	origDB := db
	db = mockDB
	defer func() { db = origDB }()

	_, redis, cleanupRedis := setupTestRedis(t)
	defer cleanupRedis()
	origRedis := redisClient
	redisClient = redis
	defer func() { redisClient = origRedis }()

	deliveryID := "77777777-7777-7777-7777-777777777777"
	leaseID := "88888888-8888-8888-8888-888888888888"
	delay := 3 * time.Minute
	start := time.Now().UTC()

	mock.ExpectExec("UPDATE deliveries").
		WithArgs(deliveryID, sqlmock.AnyArg(), leaseID).
		WillReturnResult(sqlmock.NewResult(0, 1))

	if err := requeueRetryWithDelay(t.Context(), deliveryID, leaseID, delay); err != nil {
		t.Fatalf("requeueRetryWithDelay returned error: %v", err)
	}

	score, err := redisClient.ZScore(t.Context(), retryZSetName, deliveryID).Result()
	if err != nil {
		t.Fatalf("read zset score: %v", err)
	}
	if score < float64(start.Add(delay-2*time.Second).UnixMilli()) || score > float64(start.Add(delay+2*time.Second).UnixMilli()) {
		t.Fatalf("zset retry score outside expected window: got=%f", score)
	}

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("sql expectations not met: %v", err)
	}
}

func TestRequeuePendingRetryDeliveryReturnsTrueAndEnqueues(t *testing.T) {
	mockDB, mock, err := sqlmock.New()
	if err != nil {
		t.Fatalf("sqlmock.New: %v", err)
	}
	defer mockDB.Close()

	origDB := db
	db = mockDB
	defer func() { db = origDB }()

	_, redis, cleanupRedis := setupTestRedis(t)
	defer cleanupRedis()
	origRedis := redisClient
	redisClient = redis
	defer func() { redisClient = origRedis }()

	deliveryID := "9a9a9a9a-9a9a-9a9a-9a9a-9a9a9a9a9a9a"
	delay := 90 * time.Second
	start := time.Now().UTC()

	mock.ExpectExec("UPDATE deliveries\\s+SET next_retry_at = \\$2").
		WithArgs(deliveryID, sqlmock.AnyArg()).
		WillReturnResult(sqlmock.NewResult(0, 1))

	requeued, err := requeuePendingRetryDelivery(t.Context(), deliveryID, delay)
	if err != nil {
		t.Fatalf("requeuePendingRetryDelivery returned error: %v", err)
	}
	if !requeued {
		t.Fatal("expected requeued=true when delivery row is updated")
	}

	score, err := redisClient.ZScore(t.Context(), retryZSetName, deliveryID).Result()
	if err != nil {
		t.Fatalf("read zset score: %v", err)
	}
	if score < float64(start.Add(delay-2*time.Second).UnixMilli()) || score > float64(start.Add(delay+2*time.Second).UnixMilli()) {
		t.Fatalf("zset retry score outside expected window: got=%f", score)
	}

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("sql expectations not met: %v", err)
	}
}

func TestRequeuePendingRetryDeliveryReturnsFalseWhenNotPending(t *testing.T) {
	mockDB, mock, err := sqlmock.New()
	if err != nil {
		t.Fatalf("sqlmock.New: %v", err)
	}
	defer mockDB.Close()

	origDB := db
	db = mockDB
	defer func() { db = origDB }()

	_, redis, cleanupRedis := setupTestRedis(t)
	defer cleanupRedis()
	origRedis := redisClient
	redisClient = redis
	defer func() { redisClient = origRedis }()

	deliveryID := "abababab-cdcd-efef-1212-343434343434"

	mock.ExpectExec("UPDATE deliveries\\s+SET next_retry_at = \\$2").
		WithArgs(deliveryID, sqlmock.AnyArg()).
		WillReturnResult(sqlmock.NewResult(0, 0))

	requeued, err := requeuePendingRetryDelivery(t.Context(), deliveryID, 45*time.Second)
	if err != nil {
		t.Fatalf("requeuePendingRetryDelivery returned error: %v", err)
	}
	if requeued {
		t.Fatal("expected requeued=false when no row is updated")
	}

	members, err := redisClient.ZRange(t.Context(), retryZSetName, 0, -1).Result()
	if err != nil {
		t.Fatalf("read retry zset: %v", err)
	}
	if len(members) != 0 {
		t.Fatalf("expected empty retry zset when nothing was requeued, got %v", members)
	}

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("sql expectations not met: %v", err)
	}
}

func TestResolveEndpointBySlugCachesPositiveRows(t *testing.T) {
	mockDB, mock, err := sqlmock.New()
	if err != nil {
		t.Fatalf("sqlmock.New: %v", err)
	}
	defer mockDB.Close()

	origDB := db
	origTTL := endpointCacheTTL
	origMaxEntries := endpointCacheMaxEntries
	endpointCacheMu.Lock()
	origCache := endpointCache
	origLastGC := endpointCacheLastGC
	endpointCache = map[string]endpointCacheEntry{}
	endpointCacheLastGC = time.Time{}
	endpointCacheMu.Unlock()

	db = mockDB
	endpointCacheTTL = 2 * time.Second
	endpointCacheMaxEntries = 100
	defer func() {
		db = origDB
		endpointCacheTTL = origTTL
		endpointCacheMaxEntries = origMaxEntries
		endpointCacheMu.Lock()
		endpointCache = origCache
		endpointCacheLastGC = origLastGC
		endpointCacheMu.Unlock()
	}()

	slug := "cache-hit-slug"
	expectedID := "10101010-1010-1010-1010-101010101010"
	expectedTarget := "https://example.com/hook"

	mock.ExpectQuery("SELECT id,\\s+target_url,\\s+is_active,\\s+COALESCE\\(delivery_circuit_breaker_threshold, \\$2\\),\\s+COALESCE\\(delivery_circuit_breaker_open_seconds, \\$3\\)\\s+FROM endpoints\\s+WHERE slug = \\$1").
		WithArgs(slug, deliveryCircuitBreakerThresholdDefault, deliveryCircuitBreakerOpenSecondsDefault).
		WillReturnRows(sqlmock.NewRows([]string{"id", "target_url", "is_active", "delivery_circuit_breaker_threshold", "delivery_circuit_breaker_open_seconds"}).
			AddRow(expectedID, expectedTarget, true, 5, 120))

	id1, target1, active1, cbThreshold1, cbOpenSeconds1, found1, err := resolveEndpointBySlug(t.Context(), slug)
	if err != nil {
		t.Fatalf("resolveEndpointBySlug first call returned error: %v", err)
	}
	if !found1 || id1 != expectedID || target1 != expectedTarget || !active1 || cbThreshold1 != 5 || cbOpenSeconds1 != 120 {
		t.Fatalf("unexpected first lookup result: found=%v id=%q target=%q active=%v cb_threshold=%d cb_open_seconds=%d", found1, id1, target1, active1, cbThreshold1, cbOpenSeconds1)
	}

	id2, target2, active2, cbThreshold2, cbOpenSeconds2, found2, err := resolveEndpointBySlug(t.Context(), slug)
	if err != nil {
		t.Fatalf("resolveEndpointBySlug second call returned error: %v", err)
	}
	if !found2 || id2 != expectedID || target2 != expectedTarget || !active2 || cbThreshold2 != 5 || cbOpenSeconds2 != 120 {
		t.Fatalf("unexpected second lookup result: found=%v id=%q target=%q active=%v cb_threshold=%d cb_open_seconds=%d", found2, id2, target2, active2, cbThreshold2, cbOpenSeconds2)
	}

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("sql expectations not met: %v", err)
	}
}

func TestResolveEndpointBySlugCacheExpires(t *testing.T) {
	mockDB, mock, err := sqlmock.New()
	if err != nil {
		t.Fatalf("sqlmock.New: %v", err)
	}
	defer mockDB.Close()

	origDB := db
	origTTL := endpointCacheTTL
	origMaxEntries := endpointCacheMaxEntries
	endpointCacheMu.Lock()
	origCache := endpointCache
	origLastGC := endpointCacheLastGC
	endpointCache = map[string]endpointCacheEntry{}
	endpointCacheLastGC = time.Time{}
	endpointCacheMu.Unlock()

	db = mockDB
	endpointCacheTTL = 50 * time.Millisecond
	endpointCacheMaxEntries = 100
	defer func() {
		db = origDB
		endpointCacheTTL = origTTL
		endpointCacheMaxEntries = origMaxEntries
		endpointCacheMu.Lock()
		endpointCache = origCache
		endpointCacheLastGC = origLastGC
		endpointCacheMu.Unlock()
	}()

	slug := "cache-expire-slug"
	expectedID := "20202020-2020-2020-2020-202020202020"
	expectedTarget := "https://example.com/expire"

	mock.ExpectQuery("SELECT id,\\s+target_url,\\s+is_active,\\s+COALESCE\\(delivery_circuit_breaker_threshold, \\$2\\),\\s+COALESCE\\(delivery_circuit_breaker_open_seconds, \\$3\\)\\s+FROM endpoints\\s+WHERE slug = \\$1").
		WithArgs(slug, deliveryCircuitBreakerThresholdDefault, deliveryCircuitBreakerOpenSecondsDefault).
		WillReturnRows(sqlmock.NewRows([]string{"id", "target_url", "is_active", "delivery_circuit_breaker_threshold", "delivery_circuit_breaker_open_seconds"}).
			AddRow(expectedID, expectedTarget, true, 0, 60))
	mock.ExpectQuery("SELECT id,\\s+target_url,\\s+is_active,\\s+COALESCE\\(delivery_circuit_breaker_threshold, \\$2\\),\\s+COALESCE\\(delivery_circuit_breaker_open_seconds, \\$3\\)\\s+FROM endpoints\\s+WHERE slug = \\$1").
		WithArgs(slug, deliveryCircuitBreakerThresholdDefault, deliveryCircuitBreakerOpenSecondsDefault).
		WillReturnRows(sqlmock.NewRows([]string{"id", "target_url", "is_active", "delivery_circuit_breaker_threshold", "delivery_circuit_breaker_open_seconds"}).
			AddRow(expectedID, expectedTarget, true, 0, 60))

	if _, _, _, _, _, _, err := resolveEndpointBySlug(t.Context(), slug); err != nil {
		t.Fatalf("resolveEndpointBySlug first call returned error: %v", err)
	}

	time.Sleep(70 * time.Millisecond)

	if _, _, _, _, _, _, err := resolveEndpointBySlug(t.Context(), slug); err != nil {
		t.Fatalf("resolveEndpointBySlug second call returned error: %v", err)
	}

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("sql expectations not met: %v", err)
	}
}

func TestResolveEndpointBySlugDoesNotNegativeCacheMisses(t *testing.T) {
	mockDB, mock, err := sqlmock.New()
	if err != nil {
		t.Fatalf("sqlmock.New: %v", err)
	}
	defer mockDB.Close()

	origDB := db
	origTTL := endpointCacheTTL
	origMaxEntries := endpointCacheMaxEntries
	endpointCacheMu.Lock()
	origCache := endpointCache
	origLastGC := endpointCacheLastGC
	endpointCache = map[string]endpointCacheEntry{}
	endpointCacheLastGC = time.Time{}
	endpointCacheMu.Unlock()

	db = mockDB
	endpointCacheTTL = 2 * time.Second
	endpointCacheMaxEntries = 100
	defer func() {
		db = origDB
		endpointCacheTTL = origTTL
		endpointCacheMaxEntries = origMaxEntries
		endpointCacheMu.Lock()
		endpointCache = origCache
		endpointCacheLastGC = origLastGC
		endpointCacheMu.Unlock()
	}()

	slug := "cache-miss-slug"
	expectedID := "30303030-3030-3030-3030-303030303030"
	expectedTarget := "https://example.com/new-endpoint"

	mock.ExpectQuery("SELECT id,\\s+target_url,\\s+is_active,\\s+COALESCE\\(delivery_circuit_breaker_threshold, \\$2\\),\\s+COALESCE\\(delivery_circuit_breaker_open_seconds, \\$3\\)\\s+FROM endpoints\\s+WHERE slug = \\$1").
		WithArgs(slug, deliveryCircuitBreakerThresholdDefault, deliveryCircuitBreakerOpenSecondsDefault).
		WillReturnError(sql.ErrNoRows)
	mock.ExpectQuery("SELECT id,\\s+target_url,\\s+is_active,\\s+COALESCE\\(delivery_circuit_breaker_threshold, \\$2\\),\\s+COALESCE\\(delivery_circuit_breaker_open_seconds, \\$3\\)\\s+FROM endpoints\\s+WHERE slug = \\$1").
		WithArgs(slug, deliveryCircuitBreakerThresholdDefault, deliveryCircuitBreakerOpenSecondsDefault).
		WillReturnRows(sqlmock.NewRows([]string{"id", "target_url", "is_active", "delivery_circuit_breaker_threshold", "delivery_circuit_breaker_open_seconds"}).
			AddRow(expectedID, expectedTarget, true, 2, 90))

	id1, target1, active1, cbThreshold1, cbOpenSeconds1, found1, err := resolveEndpointBySlug(t.Context(), slug)
	if err != nil {
		t.Fatalf("resolveEndpointBySlug first call returned error: %v", err)
	}
	if found1 || id1 != "" || target1 != "" || active1 || cbThreshold1 != 0 || cbOpenSeconds1 != 0 {
		t.Fatalf("expected first lookup to be not found without endpoint data, got found=%v id=%q target=%q active=%v cb_threshold=%d cb_open_seconds=%d", found1, id1, target1, active1, cbThreshold1, cbOpenSeconds1)
	}

	id2, target2, active2, cbThreshold2, cbOpenSeconds2, found2, err := resolveEndpointBySlug(t.Context(), slug)
	if err != nil {
		t.Fatalf("resolveEndpointBySlug second call returned error: %v", err)
	}
	if !found2 || id2 != expectedID || target2 != expectedTarget || !active2 || cbThreshold2 != 2 || cbOpenSeconds2 != 90 {
		t.Fatalf("expected second lookup to read fresh DB row, got found=%v id=%q target=%q active=%v cb_threshold=%d cb_open_seconds=%d", found2, id2, target2, active2, cbThreshold2, cbOpenSeconds2)
	}

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("sql expectations not met: %v", err)
	}
}

func TestDeriveFanoutDeliveryIDDeterministic(t *testing.T) {
	rootDeliveryID := "40404040-4040-4040-4040-404040404040"
	targetID := "50505050-5050-5050-5050-505050505050"

	first := deriveFanoutDeliveryID(rootDeliveryID, targetID)
	second := deriveFanoutDeliveryID(rootDeliveryID, targetID)
	if first == "" {
		t.Fatal("expected derived fanout delivery id to be non-empty")
	}
	if first != second {
		t.Fatalf("expected deterministic fanout delivery id, got %q and %q", first, second)
	}
	if first == rootDeliveryID {
		t.Fatalf("expected derived fanout delivery id to differ from root id %q", rootDeliveryID)
	}

	if got := deriveFanoutDeliveryID(rootDeliveryID, ""); got != rootDeliveryID {
		t.Fatalf("expected root delivery id when target id is empty, got %q", got)
	}
}

func TestFilterTargetsForQueuedTargetID(t *testing.T) {
	targets := []deliveryTarget{
		{targetID: "", targetURL: "https://primary.example/hook", primary: true},
		{targetID: "60606060-6060-6060-6060-606060606060", targetURL: "https://secondary-1.example/hook"},
		{targetID: "70707070-7070-7070-7070-707070707070", targetURL: "https://secondary-2.example/hook"},
	}

	all := filterTargetsForQueuedTargetID(targets, "")
	if len(all) != len(targets) {
		t.Fatalf("expected empty queued target id to keep all targets, got %d", len(all))
	}

	selected := filterTargetsForQueuedTargetID(targets, "60606060-6060-6060-6060-606060606060")
	if len(selected) != 1 {
		t.Fatalf("expected single selected target, got %d", len(selected))
	}
	if selected[0].targetID != "60606060-6060-6060-6060-606060606060" {
		t.Fatalf("unexpected selected target id: %q", selected[0].targetID)
	}

	missing := filterTargetsForQueuedTargetID(targets, "80808080-8080-8080-8080-808080808080")
	if missing != nil {
		t.Fatalf("expected nil for unknown queued target id, got %#v", missing)
	}
}

func TestLoadEndpointFanoutTargetsIncludesPrimaryAndDeduplicates(t *testing.T) {
	mockDB, mock, err := sqlmock.New()
	if err != nil {
		t.Fatalf("sqlmock.New: %v", err)
	}
	defer mockDB.Close()

	origDB := db
	db = mockDB
	defer func() { db = origDB }()

	endpointID := "90909090-9090-9090-9090-909090909090"
	primaryTargetURL := "https://primary.example/hook"

	mock.ExpectQuery("SELECT id::text, target_url\\s+FROM endpoint_targets").
		WithArgs(endpointID).
		WillReturnRows(sqlmock.NewRows([]string{"id", "target_url"}).
			AddRow("a1a1a1a1-a1a1-a1a1-a1a1-a1a1a1a1a1a1", primaryTargetURL).
			AddRow("b2b2b2b2-b2b2-b2b2-b2b2-b2b2b2b2b2b2", "https://secondary.example/hook").
			AddRow("c3c3c3c3-c3c3-c3c3-c3c3-c3c3c3c3c3c3", "").
			AddRow("", "https://ignored.example/hook"))

	targets := loadEndpointFanoutTargets(t.Context(), endpointID, primaryTargetURL)
	if len(targets) != 2 {
		t.Fatalf("expected primary + one unique secondary target, got %d: %#v", len(targets), targets)
	}
	if targets[0].targetID != "" || targets[0].targetURL != primaryTargetURL || !targets[0].primary {
		t.Fatalf("unexpected primary target entry: %#v", targets[0])
	}
	if targets[1].targetID != "b2b2b2b2-b2b2-b2b2-b2b2-b2b2b2b2b2b2" || targets[1].targetURL != "https://secondary.example/hook" || targets[1].primary {
		t.Fatalf("unexpected secondary target entry: %#v", targets[1])
	}

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("sql expectations not met: %v", err)
	}
}

func TestLoadEndpointFanoutTargetsFallbackOnQueryError(t *testing.T) {
	mockDB, mock, err := sqlmock.New()
	if err != nil {
		t.Fatalf("sqlmock.New: %v", err)
	}
	defer mockDB.Close()

	origDB := db
	db = mockDB
	defer func() { db = origDB }()

	endpointID := "a4a4a4a4-a4a4-a4a4-a4a4-a4a4a4a4a4a4"
	primaryTargetURL := "https://primary.example/hook"

	mock.ExpectQuery("SELECT id::text, target_url\\s+FROM endpoint_targets").
		WithArgs(endpointID).
		WillReturnError(errors.New("db unavailable"))

	targets := loadEndpointFanoutTargets(t.Context(), endpointID, primaryTargetURL)
	if len(targets) != 1 {
		t.Fatalf("expected fallback to primary target only, got %d", len(targets))
	}
	if targets[0].targetID != "" || targets[0].targetURL != primaryTargetURL || !targets[0].primary {
		t.Fatalf("unexpected fallback primary target: %#v", targets[0])
	}

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("sql expectations not met: %v", err)
	}
}

func TestResolveBoundDeliveryTargetURLUsesStoredValue(t *testing.T) {
	mockDB, mock, err := sqlmock.New()
	if err != nil {
		t.Fatalf("sqlmock.New: %v", err)
	}
	defer mockDB.Close()

	origDB := db
	db = mockDB
	defer func() { db = origDB }()

	deliveryID := "b5b5b5b5-b5b5-b5b5-b5b5-b5b5b5b5b5b5"
	fallback := "https://primary.example/hook"
	stored := "https://secondary.example/hook"

	mock.ExpectQuery("SELECT COALESCE\\(target_url, ''\\)\\s+FROM deliveries\\s+WHERE id = \\$1").
		WithArgs(deliveryID).
		WillReturnRows(sqlmock.NewRows([]string{"target_url"}).AddRow(stored))

	resolved := resolveBoundDeliveryTargetURL(t.Context(), deliveryID, fallback)
	if resolved != stored {
		t.Fatalf("expected stored target url %q, got %q", stored, resolved)
	}

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("sql expectations not met: %v", err)
	}
}

func TestResolveBoundDeliveryTargetURLFallsBackOnMissingRow(t *testing.T) {
	mockDB, mock, err := sqlmock.New()
	if err != nil {
		t.Fatalf("sqlmock.New: %v", err)
	}
	defer mockDB.Close()

	origDB := db
	db = mockDB
	defer func() { db = origDB }()

	deliveryID := "c6c6c6c6-c6c6-c6c6-c6c6-c6c6c6c6c6c6"
	fallback := "https://primary.example/hook"

	mock.ExpectQuery("SELECT COALESCE\\(target_url, ''\\)\\s+FROM deliveries\\s+WHERE id = \\$1").
		WithArgs(deliveryID).
		WillReturnError(sql.ErrNoRows)

	resolved := resolveBoundDeliveryTargetURL(t.Context(), deliveryID, fallback)
	if resolved != fallback {
		t.Fatalf("expected fallback target url %q, got %q", fallback, resolved)
	}

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("sql expectations not met: %v", err)
	}
}

func TestProcessMessageManualReplayEndToEnd(t *testing.T) {
	targetReceivedReplayHeader := ""
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetReceivedReplayHeader = r.Header.Get("X-HookGuard-Replay")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer target.Close()

	mockDB, mock, err := sqlmock.New()
	if err != nil {
		t.Fatalf("sqlmock.New: %v", err)
	}
	defer mockDB.Close()

	_, redis, cleanupRedis := setupTestRedis(t)
	defer cleanupRedis()

	ctx := t.Context()
	if err := redis.XGroupCreateMkStream(ctx, streamName, forwarderGroup, "0").Err(); err != nil {
		t.Fatalf("create stream group: %v", err)
	}

	origDB := db
	origRedis := redisClient
	origHTTP := httpClient
	origPartitions := payloadPartitionsEnabled
	origEndpointRPS := endpointRPSLimit
	origEndpointInflight := endpointInflightLimit
	origEndpointGlobal := endpointGlobalInflight
	origEncryptionKey := encryptionKey
	origJitter := retryJitterPercent
	db = mockDB
	redisClient = redis
	httpClient = &http.Client{Timeout: 3 * time.Second}
	payloadPartitionsEnabled = false
	endpointRPSLimit = 0
	endpointInflightLimit = 0
	endpointGlobalInflight = 0
	encryptionKey = nil
	retryJitterPercent = 0
	defer func() {
		db = origDB
		redisClient = origRedis
		httpClient = origHTTP
		payloadPartitionsEnabled = origPartitions
		endpointRPSLimit = origEndpointRPS
		endpointInflightLimit = origEndpointInflight
		endpointGlobalInflight = origEndpointGlobal
		encryptionKey = origEncryptionKey
		retryJitterPercent = origJitter
	}()

	deliveryID := "99999999-9999-9999-9999-999999999999"
	eventID := deliveryID
	leaseID := "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
	receivedAt := time.Now().UTC()

	event := EventPayload{
		DeliveryID:  deliveryID,
		Slug:        "manual-replay-slug",
		HTTPMethod:  http.MethodPost,
		IsManual:    true,
		Headers:     map[string][]string{"Content-Type": {"application/json"}},
		QueryParams: url.Values{"foo": {"bar"}},
		Payload:     []byte(`{"k":"v"}`),
		PayloadSize: int64(len(`{"k":"v"}`)),
		ReceivedAt:  receivedAt,
	}
	payloadJSON, err := json.Marshal(event)
	if err != nil {
		t.Fatalf("marshal event: %v", err)
	}

	mock.ExpectQuery("SELECT id,\\s+target_url,\\s+is_active,\\s+COALESCE\\(delivery_circuit_breaker_threshold, \\$2\\),\\s+COALESCE\\(delivery_circuit_breaker_open_seconds, \\$3\\)\\s+FROM endpoints\\s+WHERE slug = \\$1").
		WithArgs(event.Slug, deliveryCircuitBreakerThresholdDefault, deliveryCircuitBreakerOpenSecondsDefault).
		WillReturnRows(sqlmock.NewRows([]string{"id", "target_url", "is_active", "delivery_circuit_breaker_threshold", "delivery_circuit_breaker_open_seconds"}).
			AddRow("bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb", target.URL, true, 0, 60))

	mock.ExpectQuery("WITH inserted AS \\(\\s*INSERT INTO events").
		WithArgs(
			eventID,
			"bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
			event.HTTPMethod,
			sqlmock.AnyArg(),
			sqlmock.AnyArg(),
			sqlmock.AnyArg(),
			sqlmock.AnyArg(),
			sqlmock.AnyArg(),
			event.PayloadSize,
			receivedAt,
		).
		WillReturnRows(sqlmock.NewRows([]string{"created_at"}).AddRow(receivedAt))

	mock.ExpectBegin()
	mock.ExpectExec("INSERT INTO deliveries").
		WithArgs(deliveryID, eventID, true).
		WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectQuery("UPDATE deliveries\\s+SET status = 'RETRY_IN_PROGRESS'").
		WithArgs(deliveryID, eventID, sqlmock.AnyArg(), sqlmock.AnyArg()).
		WillReturnRows(sqlmock.NewRows([]string{"retry_lease_id"}).AddRow(leaseID))
	mock.ExpectCommit()

	mock.ExpectExec("UPDATE deliveries\\s+SET status = 'SUCCESS'").
		WithArgs(sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(), deliveryID, leaseID).
		WillReturnResult(sqlmock.NewResult(0, 1))

	msg := redisPkgXMessageForTest("1-0", string(payloadJSON))
	if err := processMessage(ctx, msg); err != nil {
		t.Fatalf("processMessage returned error: %v", err)
	}

	if targetReceivedReplayHeader != "true" {
		t.Fatalf("expected X-HookGuard-Replay header to be true, got %q", targetReceivedReplayHeader)
	}

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("sql expectations not met: %v", err)
	}
}

func TestProcessMessageUsesStoredEventReference(t *testing.T) {
	targetBody := ""
	targetReplayHeader := ""
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		targetBody = string(body)
		targetReplayHeader = r.Header.Get("X-HookGuard-Replay")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer target.Close()

	mockDB, mock, err := sqlmock.New()
	if err != nil {
		t.Fatalf("sqlmock.New: %v", err)
	}
	defer mockDB.Close()

	_, redis, cleanupRedis := setupTestRedis(t)
	defer cleanupRedis()

	ctx := t.Context()
	if err := redis.XGroupCreateMkStream(ctx, streamName, forwarderGroup, "0").Err(); err != nil {
		t.Fatalf("create stream group: %v", err)
	}

	origDB := db
	origRedis := redisClient
	origHTTP := httpClient
	origPartitions := payloadPartitionsEnabled
	origEndpointRPS := endpointRPSLimit
	origEndpointInflight := endpointInflightLimit
	origEndpointGlobal := endpointGlobalInflight
	origEncryptionKey := encryptionKey
	origJitter := retryJitterPercent
	db = mockDB
	redisClient = redis
	httpClient = &http.Client{Timeout: 3 * time.Second}
	payloadPartitionsEnabled = false
	endpointRPSLimit = 0
	endpointInflightLimit = 0
	endpointGlobalInflight = 0
	encryptionKey = nil
	retryJitterPercent = 0
	defer func() {
		db = origDB
		redisClient = origRedis
		httpClient = origHTTP
		payloadPartitionsEnabled = origPartitions
		endpointRPSLimit = origEndpointRPS
		endpointInflightLimit = origEndpointInflight
		endpointGlobalInflight = origEndpointGlobal
		encryptionKey = origEncryptionKey
		retryJitterPercent = origJitter
	}()

	eventID := "11111111-1111-1111-1111-111111111111"
	deliveryID := "22222222-2222-2222-2222-222222222222"
	endpointID := "33333333-3333-3333-3333-333333333333"
	leaseID := "44444444-4444-4444-4444-444444444444"
	receivedAt := time.Now().UTC()

	mock.ExpectQuery("SELECT e.id::text,\\s+e.http_method,\\s+e.headers,\\s+e.query_params,\\s+e.payload,\\s+e.payload_nonce,\\s+e.encryption_version,\\s+e.payload_size_bytes,\\s+e.created_at,\\s+COALESCE\\(ep.slug, ''\\),\\s+COALESCE\\(ep.id::text, ''\\),\\s+COALESCE\\(ep.target_url, ''\\),\\s+COALESCE\\(ep.delivery_circuit_breaker_threshold, \\$2\\),\\s+COALESCE\\(ep.delivery_circuit_breaker_open_seconds, \\$3\\),\\s+COALESCE\\(ep.is_active, false\\),\\s+ep.id IS NOT NULL\\s+FROM events e\\s+LEFT JOIN endpoints ep ON ep.id = e.endpoint_id\\s+WHERE e.id = \\$1").
		WithArgs(eventID, deliveryCircuitBreakerThresholdDefault, deliveryCircuitBreakerOpenSecondsDefault).
		WillReturnRows(sqlmock.NewRows([]string{
			"id",
			"http_method",
			"headers",
			"query_params",
			"payload",
			"payload_nonce",
			"encryption_version",
			"payload_size_bytes",
			"created_at",
			"slug",
			"endpoint_id",
			"target_url",
			"delivery_circuit_breaker_threshold",
			"delivery_circuit_breaker_open_seconds",
			"endpoint_active",
			"endpoint_found",
		}).AddRow(
			eventID,
			http.MethodPost,
			[]byte(`{"Content-Type":["application/json"]}`),
			[]byte(`{"source":["stored-ref"]}`),
			[]byte(`{"stored":true}`),
			nil,
			nil,
			int64(len(`{"stored":true}`)),
			receivedAt,
			"stored-ref-slug",
			endpointID,
			target.URL,
			0,
			60,
			true,
			true,
		))

	mock.ExpectBegin()
	mock.ExpectExec("INSERT INTO deliveries").
		WithArgs(deliveryID, eventID, true).
		WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectQuery("UPDATE deliveries\\s+SET status = 'RETRY_IN_PROGRESS'").
		WithArgs(deliveryID, eventID, sqlmock.AnyArg(), sqlmock.AnyArg()).
		WillReturnRows(sqlmock.NewRows([]string{"retry_lease_id"}).AddRow(leaseID))
	mock.ExpectCommit()

	mock.ExpectExec("UPDATE deliveries\\s+SET status = 'SUCCESS'").
		WithArgs(sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(), deliveryID, leaseID).
		WillReturnResult(sqlmock.NewResult(0, 1))

	queueEnvelope := EventPayload{
		DeliveryID: deliveryID,
		EventID:    eventID,
		Slug:       "ignored-by-reference-path",
		IsManual:   true,
		ReceivedAt: receivedAt,
	}
	payloadJSON, err := json.Marshal(queueEnvelope)
	if err != nil {
		t.Fatalf("marshal queue envelope: %v", err)
	}

	msg := redisPkgXMessageForTest("1-0", string(payloadJSON))
	if err := processMessage(ctx, msg); err != nil {
		t.Fatalf("processMessage returned error: %v", err)
	}

	if targetBody != `{"stored":true}` {
		t.Fatalf("expected stored payload to be forwarded, got %q", targetBody)
	}
	if targetReplayHeader != "true" {
		t.Fatalf("expected replay header for manual reference delivery, got %q", targetReplayHeader)
	}

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("sql expectations not met: %v", err)
	}
}

func TestProcessMessageDefersOnEndpointThrottleTimeout(t *testing.T) {
	targetHits := 0
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		targetHits++
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer target.Close()

	mockDB, mock, err := sqlmock.New()
	if err != nil {
		t.Fatalf("sqlmock.New: %v", err)
	}
	defer mockDB.Close()

	_, redis, cleanupRedis := setupTestRedis(t)
	defer cleanupRedis()

	ctx := t.Context()
	if err := redis.XGroupCreateMkStream(ctx, streamName, forwarderGroup, "0").Err(); err != nil {
		t.Fatalf("create stream group: %v", err)
	}

	origDB := db
	origRedis := redisClient
	origHTTP := httpClient
	origPartitions := payloadPartitionsEnabled
	origEndpointRPS := endpointRPSLimit
	origEndpointInflight := endpointInflightLimit
	origEndpointGlobal := endpointGlobalInflight
	origEncryptionKey := encryptionKey
	origJitter := retryJitterPercent
	origAcquireTO := streamEndpointAcquireTO
	origBackpressureDelay := streamBackpressureDelay
	db = mockDB
	redisClient = redis
	httpClient = &http.Client{Timeout: 3 * time.Second}
	payloadPartitionsEnabled = false
	endpointRPSLimit = 1
	endpointInflightLimit = 0
	endpointGlobalInflight = 0
	encryptionKey = nil
	retryJitterPercent = 0
	streamEndpointAcquireTO = 20 * time.Millisecond
	streamBackpressureDelay = 2 * time.Second
	defer func() {
		db = origDB
		redisClient = origRedis
		httpClient = origHTTP
		payloadPartitionsEnabled = origPartitions
		endpointRPSLimit = origEndpointRPS
		endpointInflightLimit = origEndpointInflight
		endpointGlobalInflight = origEndpointGlobal
		encryptionKey = origEncryptionKey
		retryJitterPercent = origJitter
		streamEndpointAcquireTO = origAcquireTO
		streamBackpressureDelay = origBackpressureDelay
	}()

	deliveryID := "abababab-abab-abab-abab-abababababab"
	eventID := deliveryID
	leaseID := "cdcdcdcd-cdcd-cdcd-cdcd-cdcdcdcdcdcd"
	endpointID := "efefefef-efef-efef-efef-efefefefefef"
	receivedAt := time.Now().UTC()

	// Exhaust endpoint token bucket so waitForEndpointRateLimit cannot acquire
	// token within streamEndpointAcquireTO and message gets deferred to retry.
	tokenBucketKey := "frl:tb:" + endpointID
	if err := redis.HSet(ctx, tokenBucketKey, "tokens", "0", "last_ms", fmt.Sprintf("%d", time.Now().UTC().UnixMilli())).Err(); err != nil {
		t.Fatalf("seed token bucket state: %v", err)
	}
	if err := redis.PExpire(ctx, tokenBucketKey, time.Second).Err(); err != nil {
		t.Fatalf("set token bucket ttl: %v", err)
	}

	event := EventPayload{
		DeliveryID:  deliveryID,
		Slug:        "throttle-deferral-slug",
		HTTPMethod:  http.MethodPost,
		Headers:     map[string][]string{"Content-Type": {"application/json"}},
		QueryParams: url.Values{"foo": {"bar"}},
		Payload:     []byte(`{"k":"v"}`),
		PayloadSize: int64(len(`{"k":"v"}`)),
		ReceivedAt:  receivedAt,
	}
	payloadJSON, err := json.Marshal(event)
	if err != nil {
		t.Fatalf("marshal event: %v", err)
	}

	mock.ExpectQuery("SELECT id,\\s+target_url,\\s+is_active,\\s+COALESCE\\(delivery_circuit_breaker_threshold, \\$2\\),\\s+COALESCE\\(delivery_circuit_breaker_open_seconds, \\$3\\)\\s+FROM endpoints\\s+WHERE slug = \\$1").
		WithArgs(event.Slug, deliveryCircuitBreakerThresholdDefault, deliveryCircuitBreakerOpenSecondsDefault).
		WillReturnRows(sqlmock.NewRows([]string{"id", "target_url", "is_active", "delivery_circuit_breaker_threshold", "delivery_circuit_breaker_open_seconds"}).
			AddRow(endpointID, target.URL, true, 0, 60))

	mock.ExpectQuery("WITH inserted AS \\(\\s*INSERT INTO events").
		WithArgs(
			eventID,
			endpointID,
			event.HTTPMethod,
			sqlmock.AnyArg(),
			sqlmock.AnyArg(),
			sqlmock.AnyArg(),
			sqlmock.AnyArg(),
			sqlmock.AnyArg(),
			event.PayloadSize,
			receivedAt,
		).
		WillReturnRows(sqlmock.NewRows([]string{"created_at"}).AddRow(receivedAt))

	mock.ExpectBegin()
	mock.ExpectExec("INSERT INTO deliveries").
		WithArgs(deliveryID, eventID, false).
		WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectQuery("UPDATE deliveries\\s+SET status = 'RETRY_IN_PROGRESS'").
		WithArgs(deliveryID, eventID, sqlmock.AnyArg(), sqlmock.AnyArg()).
		WillReturnRows(sqlmock.NewRows([]string{"retry_lease_id"}).AddRow(leaseID))
	mock.ExpectCommit()

	mock.ExpectExec("UPDATE deliveries\\s+SET status = 'PENDING_RETRY'").
		WithArgs(deliveryID, sqlmock.AnyArg(), leaseID).
		WillReturnResult(sqlmock.NewResult(0, 1))

	msg := redisPkgXMessageForTest("1-0", string(payloadJSON))
	if err := processMessage(ctx, msg); err != nil {
		t.Fatalf("processMessage returned error: %v", err)
	}

	if targetHits != 0 {
		t.Fatalf("expected no outbound request when message is deferred, got %d hits", targetHits)
	}

	retries, err := redis.ZRange(ctx, retryZSetName, 0, -1).Result()
	if err != nil {
		t.Fatalf("read retry zset: %v", err)
	}
	if len(retries) != 1 || retries[0] != deliveryID {
		t.Fatalf("expected deferred delivery in retry zset, got %v", retries)
	}

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("sql expectations not met: %v", err)
	}
}

func TestProcessSingleRetryPreservesManualReplayHeader(t *testing.T) {
	targetReceivedReplayHeader := ""
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetReceivedReplayHeader = r.Header.Get("X-HookGuard-Replay")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer target.Close()

	mockDB, mock, err := sqlmock.New()
	if err != nil {
		t.Fatalf("sqlmock.New: %v", err)
	}
	defer mockDB.Close()

	origDB := db
	origHTTP := httpClient
	origEndpointRPS := endpointRPSLimit
	origEndpointInflight := endpointInflightLimit
	origEndpointGlobal := endpointGlobalInflight
	origEncryptionKey := encryptionKey
	db = mockDB
	httpClient = &http.Client{Timeout: 3 * time.Second}
	endpointRPSLimit = 0
	endpointInflightLimit = 0
	endpointGlobalInflight = 0
	encryptionKey = nil
	defer func() {
		db = origDB
		httpClient = origHTTP
		endpointRPSLimit = origEndpointRPS
		endpointInflightLimit = origEndpointInflight
		endpointGlobalInflight = origEndpointGlobal
		encryptionKey = origEncryptionKey
	}()

	headersJSON, err := json.Marshal(map[string][]string{
		"Content-Type": {"application/json"},
	})
	if err != nil {
		t.Fatalf("marshal headers: %v", err)
	}

	row := retryDeliveryRow{
		DeliveryID:        "12121212-1212-1212-1212-121212121212",
		RetryCount:        1,
		RetryLeaseID:      "34343434-3434-3434-3434-343434343434",
		IsManual:          true,
		HTTPMethod:        http.MethodPost,
		HeadersJSON:       headersJSON,
		Payload:           []byte(`{"retry":true}`),
		PayloadNonce:      nil,
		EncryptionVersion: sql.NullString{},
		QueryParamsJSON:   []byte(`{"source":["retry"]}`),
		ReceivedAt:        time.Now().UTC(),
		Slug:              "manual-retry-slug",
		TargetURL:         target.URL,
		EndpointID:        "56565656-5656-5656-5656-565656565656",
	}

	mock.ExpectExec("UPDATE deliveries\\s+SET status = 'SUCCESS'").
		WithArgs(sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(), row.DeliveryID, row.RetryLeaseID).
		WillReturnResult(sqlmock.NewResult(0, 1))

	processSingleRetry(t.Context(), row)

	if targetReceivedReplayHeader != "true" {
		t.Fatalf("expected X-HookGuard-Replay=true for manual retry, got %q", targetReceivedReplayHeader)
	}

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("sql expectations not met: %v", err)
	}
}

func TestProcessSingleRetryLoadsPayloadLazily(t *testing.T) {
	targetBody := ""
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		payload, _ := io.ReadAll(r.Body)
		targetBody = string(payload)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer target.Close()

	mockDB, mock, err := sqlmock.New()
	if err != nil {
		t.Fatalf("sqlmock.New: %v", err)
	}
	defer mockDB.Close()

	origDB := db
	origHTTP := httpClient
	origEndpointRPS := endpointRPSLimit
	origEndpointInflight := endpointInflightLimit
	origEndpointGlobal := endpointGlobalInflight
	origEncryptionKey := encryptionKey
	origPartitions := payloadPartitionsEnabled
	db = mockDB
	httpClient = &http.Client{Timeout: 3 * time.Second}
	endpointRPSLimit = 0
	endpointInflightLimit = 0
	endpointGlobalInflight = 0
	encryptionKey = nil
	payloadPartitionsEnabled = false
	defer func() {
		db = origDB
		httpClient = origHTTP
		endpointRPSLimit = origEndpointRPS
		endpointInflightLimit = origEndpointInflight
		endpointGlobalInflight = origEndpointGlobal
		encryptionKey = origEncryptionKey
		payloadPartitionsEnabled = origPartitions
	}()

	eventID := "90909090-9090-9090-9090-909090909090"
	row := retryDeliveryRow{
		DeliveryID:        "80808080-8080-8080-8080-808080808080",
		EventID:           eventID,
		RetryCount:        1,
		RetryLeaseID:      "81818181-8181-8181-8181-818181818181",
		IsManual:          false,
		HTTPMethod:        http.MethodPost,
		HeadersJSON:       nil,
		Payload:           nil,
		PayloadNonce:      nil,
		EncryptionVersion: sql.NullString{},
		QueryParamsJSON:   []byte(`{"source":["lazy-load"]}`),
		ReceivedAt:        time.Now().UTC(),
		Slug:              "lazy-load-slug",
		TargetURL:         target.URL,
		EndpointID:        "82828282-8282-8282-8282-828282828282",
	}

	mock.ExpectQuery("SELECT headers, payload, payload_nonce, encryption_version\\s+FROM events\\s+WHERE id = \\$1").
		WithArgs(eventID).
		WillReturnRows(sqlmock.NewRows([]string{"headers", "payload", "payload_nonce", "encryption_version"}).
			AddRow([]byte(`{"Content-Type":["application/json"]}`), []byte(`{"lazy":"payload"}`), nil, nil))

	mock.ExpectExec("UPDATE deliveries\\s+SET status = 'SUCCESS'").
		WithArgs(sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(), row.DeliveryID, row.RetryLeaseID).
		WillReturnResult(sqlmock.NewResult(0, 1))

	processSingleRetry(t.Context(), row)

	if targetBody != `{"lazy":"payload"}` {
		t.Fatalf("expected lazily loaded payload to be forwarded, got %q", targetBody)
	}

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("sql expectations not met: %v", err)
	}
}

func TestProcessSingleRetryDefersOnEndpointThrottleTimeout(t *testing.T) {
	targetHits := 0
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		targetHits++
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer target.Close()

	mockDB, mock, err := sqlmock.New()
	if err != nil {
		t.Fatalf("sqlmock.New: %v", err)
	}
	defer mockDB.Close()

	_, redis, cleanupRedis := setupTestRedis(t)
	defer cleanupRedis()

	origDB := db
	origRedis := redisClient
	origHTTP := httpClient
	origEndpointRPS := endpointRPSLimit
	origEndpointInflight := endpointInflightLimit
	origEndpointGlobal := endpointGlobalInflight
	origEncryptionKey := encryptionKey
	origAcquireTO := streamEndpointAcquireTO
	db = mockDB
	redisClient = redis
	httpClient = &http.Client{Timeout: 3 * time.Second}
	endpointRPSLimit = 1
	endpointInflightLimit = 0
	endpointGlobalInflight = 0
	encryptionKey = nil
	streamEndpointAcquireTO = 20 * time.Millisecond
	defer func() {
		db = origDB
		redisClient = origRedis
		httpClient = origHTTP
		endpointRPSLimit = origEndpointRPS
		endpointInflightLimit = origEndpointInflight
		endpointGlobalInflight = origEndpointGlobal
		encryptionKey = origEncryptionKey
		streamEndpointAcquireTO = origAcquireTO
	}()

	headersJSON, err := json.Marshal(map[string][]string{
		"Content-Type": {"application/json"},
	})
	if err != nil {
		t.Fatalf("marshal headers: %v", err)
	}

	row := retryDeliveryRow{
		DeliveryID:        "78787878-7878-7878-7878-787878787878",
		RetryCount:        1,
		RetryLeaseID:      "79797979-7979-7979-7979-797979797979",
		IsManual:          false,
		HTTPMethod:        http.MethodPost,
		HeadersJSON:       headersJSON,
		Payload:           []byte(`{"retry":"timeout"}`),
		PayloadNonce:      nil,
		EncryptionVersion: sql.NullString{},
		QueryParamsJSON:   []byte(`{"source":["retry-timeout"]}`),
		ReceivedAt:        time.Now().UTC(),
		Slug:              "retry-timeout-slug",
		TargetURL:         target.URL,
		EndpointID:        "7a7a7a7a-7a7a-7a7a-7a7a-7a7a7a7a7a7a",
	}

	// Exhaust endpoint token bucket so waitForEndpointRateLimit cannot acquire
	// token within streamEndpointAcquireTO and retry gets deferred.
	tokenBucketKey := "frl:tb:" + row.EndpointID
	if err := redis.HSet(t.Context(), tokenBucketKey, "tokens", "0", "last_ms", fmt.Sprintf("%d", time.Now().UTC().UnixMilli())).Err(); err != nil {
		t.Fatalf("seed token bucket state: %v", err)
	}
	if err := redis.PExpire(t.Context(), tokenBucketKey, time.Second).Err(); err != nil {
		t.Fatalf("set token bucket ttl: %v", err)
	}

	mock.ExpectExec("UPDATE deliveries\\s+SET status = 'PENDING_RETRY'").
		WithArgs(row.DeliveryID, sqlmock.AnyArg(), row.RetryLeaseID).
		WillReturnResult(sqlmock.NewResult(0, 1))

	processSingleRetry(t.Context(), row)

	if targetHits != 0 {
		t.Fatalf("expected no outbound request for deferred retry, got %d hits", targetHits)
	}

	retries, err := redis.ZRange(t.Context(), retryZSetName, 0, -1).Result()
	if err != nil {
		t.Fatalf("read retry zset: %v", err)
	}
	if len(retries) != 1 || retries[0] != row.DeliveryID {
		t.Fatalf("expected deferred retry delivery in zset, got %v", retries)
	}

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("sql expectations not met: %v", err)
	}
}

func TestProcessSingleRetryCorruptedQueryParamsMarksFailed(t *testing.T) {
	targetHits := 0
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		targetHits++
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer target.Close()

	mockDB, mock, err := sqlmock.New()
	if err != nil {
		t.Fatalf("sqlmock.New: %v", err)
	}
	defer mockDB.Close()

	origDB := db
	origHTTP := httpClient
	origEndpointRPS := endpointRPSLimit
	origEndpointInflight := endpointInflightLimit
	origEndpointGlobal := endpointGlobalInflight
	origEncryptionKey := encryptionKey
	db = mockDB
	httpClient = &http.Client{Timeout: 3 * time.Second}
	endpointRPSLimit = 0
	endpointInflightLimit = 0
	endpointGlobalInflight = 0
	encryptionKey = nil
	defer func() {
		db = origDB
		httpClient = origHTTP
		endpointRPSLimit = origEndpointRPS
		endpointInflightLimit = origEndpointInflight
		endpointGlobalInflight = origEndpointGlobal
		encryptionKey = origEncryptionKey
	}()

	headersJSON, err := json.Marshal(map[string][]string{
		"Content-Type": {"application/json"},
	})
	if err != nil {
		t.Fatalf("marshal headers: %v", err)
	}

	row := retryDeliveryRow{
		DeliveryID:        "91919191-9191-9191-9191-919191919191",
		EventID:           "a1a1a1a1-a1a1-a1a1-a1a1-a1a1a1a1a1a1",
		RetryCount:        1,
		RetryLeaseID:      "92929292-9292-9292-9292-929292929292",
		IsManual:          false,
		HTTPMethod:        http.MethodPost,
		HeadersJSON:       headersJSON,
		Payload:           []byte(`{"ok":true}`),
		PayloadNonce:      nil,
		EncryptionVersion: sql.NullString{},
		QueryParamsJSON:   []byte(`{"broken"`), // invalid JSON
		ReceivedAt:        time.Now().UTC(),
		Slug:              "retry-corrupted-query-slug",
		TargetURL:         target.URL,
		EndpointID:        "93939393-9393-9393-9393-939393939393",
	}

	mock.ExpectExec("UPDATE deliveries\\s+SET status = 'FAILED', response_body = \\$1, next_retry_at = NULL, retry_lease_id = NULL\\s+WHERE id = \\$2 AND status = 'RETRY_IN_PROGRESS' AND retry_lease_id = \\$3").
		WithArgs(sqlmock.AnyArg(), row.DeliveryID, row.RetryLeaseID).
		WillReturnResult(sqlmock.NewResult(0, 1))

	processSingleRetry(t.Context(), row)

	if targetHits != 0 {
		t.Fatalf("expected no outbound request for corrupted query params, got %d hits", targetHits)
	}

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("sql expectations not met: %v", err)
	}
}

func redisPkgXMessageForTest(id string, payload string) redis.XMessage {
	return redis.XMessage{
		ID: id,
		Values: map[string]interface{}{
			"payload": payload,
		},
	}
}
