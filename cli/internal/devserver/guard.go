package devserver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"
)

// --- 12 ns Zero-Allocation net/netip SSRF Guard ---

var ipv6PrivatePrefixes = [...]netip.Prefix{
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
}

func isPrivateNetip(addr netip.Addr) bool {
	if !addr.IsValid() {
		return true
	}
	if addr.Is4In6() {
		addr = addr.Unmap()
	}
	if addr.Is4() {
		b := addr.As4()
		switch b[0] {
		case 0, 10, 127:
			return true
		case 172:
			return b[1] >= 16 && b[1] <= 31
		case 192:
			return b[1] == 168
		case 169:
			return b[1] == 254
		case 100:
			return b[1] >= 64 && b[1] <= 127
		case 198:
			return b[1] == 18 || b[1] == 19
		default:
			return false
		}
	}
	for i := range ipv6PrivatePrefixes {
		if ipv6PrivatePrefixes[i].Contains(addr) {
			return true
		}
	}
	return false
}

// ValidateOutboundURL enforces SSRF defense-in-depth before any outbound HTTP
// request. When allowLocalhost is true (local dev or --allow-localhost), private
// and loopback destinations are permitted.
func ValidateOutboundURL(rawURL string, allowLocalhost bool) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return fmt.Errorf("invalid target URL: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("blocked URL scheme %q (only http/https allowed)", u.Scheme)
	}
	host := strings.TrimSpace(u.Hostname())
	if host == "" {
		return errors.New("target URL missing hostname")
	}
	if allowLocalhost {
		return nil
	}
	lower := strings.ToLower(host)
	if lower == "localhost" || strings.HasSuffix(lower, ".localhost") ||
		strings.HasSuffix(lower, ".internal") || strings.HasSuffix(lower, ".local") ||
		lower == "metadata.google.internal" {
		return fmt.Errorf("ssrf blocked: private/internal host %q", host)
	}
	if addr, pErr := netip.ParseAddr(host); pErr == nil {
		if isPrivateNetip(addr) {
			return fmt.Errorf("ssrf blocked: private IP %q", host)
		}
	}
	return nil
}

// NewSSRFProtectedDialer returns a DialContext function that verifies every
// DNS-resolved IP against isPrivateNetip BEFORE opening a TCP connection,
// blocking DNS rebinding attacks.
func NewSSRFProtectedDialer(allowLocalhost bool) func(ctx context.Context, network, addr string) (net.Conn, error) {
	dialer := &net.Dialer{
		Timeout:   5 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	if allowLocalhost {
		return dialer.DialContext
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("ssrf dial: invalid address %q: %w", addr, err)
		}
		if ip, pErr := netip.ParseAddr(host); pErr == nil {
			if isPrivateNetip(ip) {
				return nil, fmt.Errorf("ssrf blocked: private destination IP %s", ip)
			}
			return dialer.DialContext(ctx, network, addr)
		}
		ips, rErr := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if rErr != nil {
			return nil, rErr
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("ssrf dial: no IP resolved for %s", host)
		}
		for _, ip := range ips {
			if isPrivateNetip(ip) {
				return nil, fmt.Errorf("ssrf blocked: host %s resolved to private IP %s", host, ip)
			}
		}
		return dialer.DialContext(ctx, network, net.JoinHostPort(ips[0].String(), port))
	}
}

// --- Per-Endpoint Circuit Breaker ---

type CircuitSnapshot struct {
	State               string `json:"state"`
	ConsecutiveFailures int    `json:"consecutive_failures"`
	TotalTrips          int64  `json:"total_trips"`
	OpenUntil           string `json:"open_until,omitempty"`
}

type CircuitBreaker struct {
	mu                  sync.Mutex
	threshold           int
	cooldown            time.Duration
	consecutiveFailures int
	totalTrips          int64
	openUntil           time.Time
}

func NewCircuitBreaker(threshold int, cooldown time.Duration) *CircuitBreaker {
	if threshold <= 0 {
		threshold = 5
	}
	if cooldown <= 0 {
		cooldown = 30 * time.Second
	}
	return &CircuitBreaker{
		threshold: threshold,
		cooldown:  cooldown,
	}
}

// Allow reports whether a delivery attempt should proceed.
func (cb *CircuitBreaker) Allow(now time.Time) bool {
	if cb == nil {
		return true
	}
	cb.mu.Lock()
	defer cb.mu.Unlock()
	if !cb.openUntil.IsZero() && now.Before(cb.openUntil) {
		return false
	}
	return true
}

// RecordSuccess closes the circuit and resets consecutive failures.
func (cb *CircuitBreaker) RecordSuccess() {
	if cb == nil {
		return
	}
	cb.mu.Lock()
	cb.consecutiveFailures = 0
	cb.openUntil = time.Time{}
	cb.mu.Unlock()
}

// RecordFailure increments consecutive failures and returns true when the
// circuit transitions from CLOSED to OPEN on this failure.
func (cb *CircuitBreaker) RecordFailure(now time.Time) (tripped bool) {
	if cb == nil {
		return false
	}
	cb.mu.Lock()
	defer cb.mu.Unlock()
	cb.consecutiveFailures++
	if cb.consecutiveFailures >= cb.threshold && (cb.openUntil.IsZero() || !now.Before(cb.openUntil)) {
		cb.openUntil = now.Add(cb.cooldown)
		cb.totalTrips++
		return true
	}
	return false
}

func (cb *CircuitBreaker) Snapshot(now time.Time) CircuitSnapshot {
	if cb == nil {
		return CircuitSnapshot{State: "CLOSED"}
	}
	cb.mu.Lock()
	defer cb.mu.Unlock()
	snap := CircuitSnapshot{
		State:               "CLOSED",
		ConsecutiveFailures: cb.consecutiveFailures,
		TotalTrips:          cb.totalTrips,
	}
	if !cb.openUntil.IsZero() {
		if now.Before(cb.openUntil) {
			snap.State = "OPEN"
			snap.OpenUntil = cb.openUntil.UTC().Format(time.RFC3339)
		} else if cb.consecutiveFailures >= cb.threshold {
			snap.State = "HALF_OPEN"
		}
	}
	return snap
}

// --- Per-Endpoint Token-Bucket Rate Limiter ---

type TokenBucket struct {
	mu         sync.Mutex
	rate       float64
	burst      float64
	tokens     float64
	lastRefill time.Time
}

func NewTokenBucket(ratePerSec float64, burst int) *TokenBucket {
	if ratePerSec <= 0 {
		return nil
	}
	if burst <= 0 {
		burst = int(ratePerSec)
		if burst < 1 {
			burst = 1
		}
	}
	return &TokenBucket{
		rate:       ratePerSec,
		burst:      float64(burst),
		tokens:     float64(burst),
		lastRefill: time.Now(),
	}
}

func (tb *TokenBucket) Allow(now time.Time) bool {
	if tb == nil {
		return true
	}
	tb.mu.Lock()
	defer tb.mu.Unlock()
	elapsed := now.Sub(tb.lastRefill).Seconds()
	if elapsed > 0 {
		tb.tokens += elapsed * tb.rate
		if tb.tokens > tb.burst {
			tb.tokens = tb.burst
		}
		tb.lastRefill = now
	}
	if tb.tokens >= 1.0 {
		tb.tokens -= 1.0
		return true
	}
	return false
}

// --- SSRF-Safe Ops Alert Sink (Slack / Discord / PagerDuty / Generic) ---

type AlertSender struct {
	webhookURL     string
	allowLocalhost bool
	client         *http.Client
	mu             sync.Mutex
	lastSentByKey  map[string]time.Time
	cooldown       time.Duration
}

func NewAlertSender(webhookURL string, allowLocalhost bool) *AlertSender {
	u := strings.TrimSpace(webhookURL)
	if u == "" {
		return nil
	}
	return &AlertSender{
		webhookURL:     u,
		allowLocalhost: allowLocalhost,
		client: &http.Client{
			Timeout: 5 * time.Second,
			Transport: &http.Transport{
				DialContext: NewSSRFProtectedDialer(allowLocalhost),
			},
		},
		lastSentByKey: make(map[string]time.Time),
		cooldown:      60 * time.Second,
	}
}

func (a *AlertSender) NotifyAsync(key, title, detail string) {
	if a == nil || a.webhookURL == "" {
		return
	}
	now := time.Now()
	a.mu.Lock()
	if last, ok := a.lastSentByKey[key]; ok && now.Sub(last) < a.cooldown {
		a.mu.Unlock()
		return
	}
	a.lastSentByKey[key] = now
	a.mu.Unlock()

	go func() {
		if err := ValidateOutboundURL(a.webhookURL, a.allowLocalhost); err != nil {
			return
		}
		lower := strings.ToLower(a.webhookURL)
		var body []byte
		switch {
		case strings.Contains(lower, "discord.com/api/webhooks"):
			body, _ = json.Marshal(map[string]any{
				"content": fmt.Sprintf("**[HookGuard Alert]** %s — %s", title, detail),
			})
		case strings.Contains(lower, "events.pagerduty.com"):
			body, _ = json.Marshal(map[string]any{
				"event_action": "trigger",
				"payload": map[string]any{
					"summary":  title + ": " + detail,
					"source":   "hookguard-serve",
					"severity": "error",
				},
			})
		default:
			body, _ = json.Marshal(map[string]any{
				"text":   fmt.Sprintf("*[HookGuard Alert]* %s\n%s", title, detail),
				"title":  title,
				"detail": detail,
				"at":     now.UTC().Format(time.RFC3339),
			})
		}
		req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, a.webhookURL, bytes.NewReader(body))
		if err != nil {
			return
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := a.client.Do(req)
		if err != nil {
			return
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}()
}

// --- Zero-Key Local SRE Root-Cause Diagnostician ---

type DLQDiagnosis struct {
	EventID         string   `json:"event_id"`
	Slug            string   `json:"slug"`
	Category        string   `json:"category"`
	Severity        string   `json:"severity"`
	Confidence      int      `json:"confidence"`
	Summary         string   `json:"summary"`
	LikelyCause     string   `json:"likely_cause"`
	Remediation     []string `json:"remediation"`
	LastStatusCode  int      `json:"last_status_code,omitempty"`
	LastError       string   `json:"last_error,omitempty"`
	TotalAttempts   int      `json:"total_attempts"`
	SafeToReplayNow bool     `json:"safe_to_replay_now"`
}

// DiagnoseDLQEvent applies deterministic SRE heuristics (zero external LLM calls
// or API keys) to classify why a webhook failed and recommend concrete fixes.
func DiagnoseDLQEvent(ev *CapturedEvent) DLQDiagnosis {
	diag := DLQDiagnosis{
		EventID:       ev.ID,
		Slug:          ev.Slug,
		Category:      "unknown_failure",
		Severity:      "medium",
		Confidence:    70,
		Summary:       "Webhook delivery exhausted retries and entered the Dead Letter Queue.",
		LikelyCause:   "Downstream target returned a non-2xx status or failed to respond.",
		Remediation:   []string{"Inspect the response body and target logs.", "Verify the target endpoint is reachable, then replay from the DLQ Inbox."},
		TotalAttempts: len(ev.Attempts),
	}
	if len(ev.Attempts) == 0 {
		return diag
	}
	last := ev.Attempts[len(ev.Attempts)-1]
	diag.LastStatusCode = last.StatusCode
	diag.LastError = last.Error
	errLow := strings.ToLower(last.Error)
	bodyLow := strings.ToLower(last.ResponseBody)

	switch {
	case strings.Contains(errLow, "ssrf blocked"):
		diag.Category = "ssrf_blocked"
		diag.Severity = "high"
		diag.Confidence = 99
		diag.Summary = "Outbound delivery was blocked by HookGuard's SSRF guard."
		diag.LikelyCause = "Target resolved to a private/loopback/cloud-metadata IP address while SSRF protection is enabled."
		diag.Remediation = []string{
			"Verify the route's target_url points to a public hostname or approved internal service.",
			"For local development/testing only, restart with --allow-localhost.",
		}
		diag.SafeToReplayNow = false

	case strings.Contains(errLow, "circuit breaker open"):
		diag.Category = "circuit_open"
		diag.Severity = "high"
		diag.Confidence = 98
		diag.Summary = "Delivery short-circuited because the endpoint circuit breaker is OPEN."
		diag.LikelyCause = "Consecutive downstream failures tripped the circuit breaker to protect the target from retry storms."
		diag.Remediation = []string{
			"Restore downstream target health first.",
			"Wait for the circuit cooldown to expire (HALF_OPEN), then bulk-replay DLQ events.",
		}
		diag.SafeToReplayNow = false

	case strings.Contains(errLow, "connection refused"):
		diag.Category = "connection_refused"
		diag.Severity = "critical"
		diag.Confidence = 96
		diag.Summary = "Downstream service refused the TCP connection."
		diag.LikelyCause = "Target server process is down, restarting, or listening on a different port/interface."
		diag.Remediation = []string{
			"Confirm the downstream service is running and listening on " + last.TargetURL + ".",
			"Once the process is back up, click Safe Replay to deliver the persisted payload.",
		}
		diag.SafeToReplayNow = true

	case strings.Contains(errLow, "deadline exceeded") || strings.Contains(errLow, "timeout"):
		diag.Category = "downstream_timeout"
		diag.Severity = "high"
		diag.Confidence = 94
		diag.Summary = "Downstream endpoint timed out before returning a response."
		diag.LikelyCause = "Target handler is performing synchronous heavy work (DB locks, external API calls) exceeding delivery_timeout_ms."
		diag.Remediation = []string{
			"Acknowledge webhooks asynchronously in the target handler (return 200/202 immediately and process in a background job).",
			"Optionally raise delivery_timeout_ms in hookguard.json and hot-reload.",
		}
		diag.SafeToReplayNow = true

	case strings.Contains(errLow, "x509:") || strings.Contains(errLow, "tls:"):
		diag.Category = "tls_certificate_error"
		diag.Severity = "critical"
		diag.Confidence = 97
		diag.Summary = "TLS handshake or certificate validation failed."
		diag.LikelyCause = "Expired TLS certificate, hostname mismatch, or untrusted self-signed CA on the target."
		diag.Remediation = []string{
			"Renew or fix the TLS certificate chain on the target host.",
			"Verify with `curl -vI " + last.TargetURL + "` before replaying.",
		}
		diag.SafeToReplayNow = false

	case last.StatusCode == 401 || last.StatusCode == 403:
		diag.Category = "auth_or_signature_mismatch"
		diag.Severity = "high"
		diag.Confidence = 93
		diag.Summary = fmt.Sprintf("Target rejected the webhook with HTTP %d.", last.StatusCode)
		if strings.Contains(bodyLow, "signature") || strings.Contains(bodyLow, "hmac") {
			diag.LikelyCause = "Downstream Standard Webhooks signature verification failed (secret rotation mismatch or wrong verifier key)."
		} else {
			diag.LikelyCause = "Missing or rotated auth header / outbound signing secret mismatch between HookGuard and target."
		}
		diag.Remediation = []string{
			"Verify outbound_signing_secret matches the secret configured in your receiver's Standard Webhooks verifier.",
			"Check custom_headers / Authorization credentials and hot-reload configuration before replaying.",
		}
		diag.SafeToReplayNow = false

	case last.StatusCode == 404 || last.StatusCode == 405:
		diag.Category = "route_mismatch"
		diag.Severity = "high"
		diag.Confidence = 95
		diag.Summary = fmt.Sprintf("Target returned HTTP %d (route or HTTP method mismatch).", last.StatusCode)
		diag.LikelyCause = "The configured target_url path does not exist or does not accept " + ev.Method + " requests."
		diag.Remediation = []string{
			"Check target_url path spelling and HTTP method in hookguard.json.",
			"Use Edit & Replay to test a corrected target URL before updating the manifest.",
		}
		diag.SafeToReplayNow = false

	case last.StatusCode == 422 || last.StatusCode == 400:
		diag.Category = "payload_schema_rejected"
		diag.Severity = "medium"
		diag.Confidence = 88
		diag.Summary = fmt.Sprintf("Target rejected the payload with HTTP %d.", last.StatusCode)
		diag.LikelyCause = "Schema drift, missing required JSON field, or strict validation error in downstream consumer."
		diag.Remediation = []string{
			"Inspect the target response body to identify the rejected field.",
			"Patch the consumer schema or test an edited payload via Edit & Replay.",
		}
		diag.SafeToReplayNow = false

	case last.StatusCode == 429:
		diag.Category = "downstream_rate_limited"
		diag.Severity = "medium"
		diag.Confidence = 96
		diag.Summary = "Downstream receiver rate-limited delivery with HTTP 429."
		diag.LikelyCause = "Burst webhook traffic exceeded downstream API or WAF rate limits."
		diag.Remediation = []string{
			"Configure rate_limit_per_sec / burst or concurrency limits for this route.",
			"Safe to replay once the downstream rate-limit window resets.",
		}
		diag.SafeToReplayNow = true

	case last.StatusCode >= 500 && last.StatusCode <= 599:
		diag.Category = "upstream_5xx_error"
		diag.Severity = "high"
		diag.Confidence = 92
		diag.Summary = fmt.Sprintf("Downstream service failed with HTTP %d.", last.StatusCode)
		diag.LikelyCause = "Unhandled exception, database saturation, or bad gateway behind the target load balancer."
		diag.Remediation = []string{
			"Check downstream application error logs around " + last.At.Format(time.RFC3339) + " using X-Hookguard-Event=" + ev.ID + ".",
			"Once the bug or outage is resolved, trigger Safe Replay from the DLQ Inbox.",
		}
		diag.SafeToReplayNow = true
	}

	return diag
}
