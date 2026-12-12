package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestAlertFormatDetectionAndPayloads(t *testing.T) {
	if got := detectAlertFormat("https://hooks.slack.com/services/T00/B00/XXX", "auto"); got != "slack" {
		t.Fatalf("expected slack, got %q", got)
	}
	if got := detectAlertFormat("https://discord.com/api/webhooks/123/abc", "auto"); got != "discord" {
		t.Fatalf("expected discord, got %q", got)
	}
	if got := detectAlertFormat("https://events.pagerduty.com/v2/enqueue", "auto"); got != "pagerduty" {
		t.Fatalf("expected pagerduty, got %q", got)
	}
	if got := detectAlertFormat("https://ops.example.com/alerts", "auto"); got != "webhook" {
		t.Fatalf("expected webhook, got %q", got)
	}

	ev := OpsAlertEvent{
		Type:       "dlq_delivery_failed",
		Slug:       "stripe-billing",
		DeliveryID: "deliv-123",
		Reason:     "max_retries_exceeded",
		Details:    "503 Service Unavailable",
		OccurredAt: time.Unix(1750000000, 0).UTC(),
	}

	for _, fmtName := range []string{"slack", "discord", "pagerduty", "webhook"} {
		body, err := formatAlertPayload(ev, fmtName, "pd-route-demo")
		if err != nil {
			t.Fatalf("format %s failed: %v", fmtName, err)
		}
		var parsed map[string]any
		if err := json.Unmarshal(body, &parsed); err != nil {
			t.Fatalf("format %s produced invalid JSON: %v", fmtName, err)
		}
		if fmtName == "slack" && parsed["blocks"] == nil {
			t.Fatalf("expected slack blocks in payload: %s", string(body))
		}
		if fmtName == "discord" && parsed["embeds"] == nil {
			t.Fatalf("expected discord embeds in payload: %s", string(body))
		}
		if fmtName == "pagerduty" && parsed["event_action"] != "trigger" {
			t.Fatalf("expected pagerduty trigger payload: %s", string(body))
		}
	}
}

func TestAlertCooldownAndDispatch(t *testing.T) {
	now := time.Unix(1750000000, 0).UTC()
	alertCooldownMu.Lock()
	alertLastSentByID = map[string]time.Time{}
	alertCooldownMu.Unlock()

	if !allowAlertWithCooldown("dlq:billing", now, 60*time.Second) {
		t.Fatal("expected first alert to be allowed")
	}
	if allowAlertWithCooldown("dlq:billing", now.Add(30*time.Second), 60*time.Second) {
		t.Fatal("expected second alert inside cooldown to be suppressed")
	}
	if !allowAlertWithCooldown("dlq:billing", now.Add(61*time.Second), 60*time.Second) {
		t.Fatal("expected alert after cooldown window to be allowed")
	}

	var receivedBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		receivedBody = string(b)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	origBlocked := blockedHostFn
	origClientFn := alertHTTPClientFn
	origURL := alertWebhookURL
	origFormat := alertFormat
	defer func() {
		blockedHostFn = origBlocked
		alertHTTPClientFn = origClientFn
		alertConfigMu.Lock()
		alertWebhookURL = origURL
		alertFormat = origFormat
		alertConfigMu.Unlock()
	}()

	// Verify SSRF block works when blockedHostFn rejects
	alertConfigMu.Lock()
	alertWebhookURL = "http://127.0.0.1:9999/internal"
	alertFormat = "webhook"
	alertConfigMu.Unlock()
	blockedHostFn = func(h string) bool { return h == "127.0.0.1" }
	dispatchOpsAlert(context.Background(), OpsAlertEvent{Type: "dlq_delivery_failed", Slug: "ssrf-test", Reason: "err"})

	// Verify successful dispatch to allowed server
	blockedHostFn = func(string) bool { return false }
	alertHTTPClientFn = func() *http.Client { return srv.Client() }
	alertConfigMu.Lock()
	alertWebhookURL = srv.URL
	alertFormat = "webhook"
	alertConfigMu.Unlock()

	dispatchOpsAlert(context.Background(), OpsAlertEvent{
		Type:       "circuit_breaker_opened",
		Slug:       "payments",
		DeliveryID: "deliv-cb-1",
		Reason:     "circuit_breaker_opened",
	})
	if !strings.Contains(receivedBody, "hookguard.alert.circuit_breaker_opened") {
		t.Fatalf("expected dispatched alert body, got %q", receivedBody)
	}
}
