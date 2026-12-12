package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

const (
	defaultAlertCooldownSec = 60
	alertQueueCapacity      = 64
	alertHTTPTimeout        = 5 * time.Second
)

type OpsAlertEvent struct {
	Type       string    `json:"type"`
	Slug       string    `json:"slug"`
	EndpointID string    `json:"endpoint_id,omitempty"`
	DeliveryID string    `json:"delivery_id,omitempty"`
	EventID    string    `json:"event_id,omitempty"`
	TargetURL  string    `json:"target_url,omitempty"`
	Reason     string    `json:"reason"`
	Details    string    `json:"details,omitempty"`
	OccurredAt time.Time `json:"occurred_at"`
}

var (
	forwarderAlertsTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "hookguard_forwarder_alerts_total",
			Help: "Total operational alert notifications processed by forwarder, labeled by type and outcome.",
		},
		[]string{"type", "outcome"},
	)

	alertConfigMu         sync.RWMutex
	alertWebhookURL       string
	alertFormat           = "auto"
	alertCooldownDuration = time.Duration(defaultAlertCooldownSec) * time.Second
	alertPagerDutyKey     string

	alertCooldownMu   sync.Mutex
	alertLastSentByID = map[string]time.Time{}

	alertDispatchCh   chan OpsAlertEvent
	alertWorkerOnce   sync.Once
	alertHTTPClientFn = func() *http.Client { return httpClient }
)

func initAlertNotifier(ctx context.Context) {
	urlVal := strings.TrimSpace(os.Getenv("HOOKGUARD_ALERT_WEBHOOK_URL"))
	fmtVal := strings.ToLower(strings.TrimSpace(os.Getenv("HOOKGUARD_ALERT_FORMAT")))
	if fmtVal == "" {
		fmtVal = "auto"
	}
	cooldownSec := parsePositiveIntEnv("HOOKGUARD_ALERT_COOLDOWN_SEC", defaultAlertCooldownSec)
	pdKey := strings.TrimSpace(os.Getenv("HOOKGUARD_PAGERDUTY_ROUTING_KEY"))

	alertConfigMu.Lock()
	alertWebhookURL = urlVal
	alertFormat = fmtVal
	alertCooldownDuration = time.Duration(cooldownSec) * time.Second
	alertPagerDutyKey = pdKey
	alertConfigMu.Unlock()

	if urlVal == "" {
		return
	}
	slog.Info("Operational alert sink configured", "format", fmtVal, "cooldown_sec", cooldownSec)
	ensureAlertWorkerStarted(ctx)
}

func ensureAlertWorkerStarted(ctx context.Context) {
	alertWorkerOnce.Do(func() {
		alertDispatchCh = make(chan OpsAlertEvent, alertQueueCapacity)
		go func() {
			for {
				select {
				case <-ctx.Done():
					return
				case ev := <-alertDispatchCh:
					dispatchOpsAlert(ctx, ev)
				}
			}
		}()
	})
}

func detectAlertFormat(targetURL string, configured string) string {
	norm := strings.ToLower(strings.TrimSpace(configured))
	if norm != "" && norm != "auto" {
		return norm
	}
	lower := strings.ToLower(targetURL)
	switch {
	case strings.Contains(lower, "hooks.slack.com"):
		return "slack"
	case strings.Contains(lower, "discord.com/api/webhooks") || strings.Contains(lower, "discordapp.com/api/webhooks"):
		return "discord"
	case strings.Contains(lower, "events.pagerduty.com"):
		return "pagerduty"
	default:
		return "webhook"
	}
}

func formatAlertPayload(ev OpsAlertEvent, format string, pagerDutyKey string) ([]byte, error) {
	if ev.OccurredAt.IsZero() {
		ev.OccurredAt = time.Now().UTC()
	}
	title := "HookGuard Delivery Alert"
	color := 15158332 // red
	if ev.Type == "circuit_breaker_opened" {
		title = "HookGuard Circuit Breaker Opened"
		color = 15105570 // orange
	} else if ev.Type == "dlq_delivery_failed" {
		title = "HookGuard Delivery Sent to DLQ"
	}

	summary := fmt.Sprintf("[%s] slug=%s reason=%s", title, ev.Slug, ev.Reason)
	if ev.DeliveryID != "" {
		summary += fmt.Sprintf(" delivery_id=%s", ev.DeliveryID)
	}

	switch format {
	case "slack":
		body := map[string]any{
			"text": summary,
			"blocks": []map[string]any{
				{
					"type": "header",
					"text": map[string]string{
						"type": "plain_text",
						"text": title,
					},
				},
				{
					"type": "section",
					"fields": []map[string]string{
						{"type": "mrkdwn", "text": "*Endpoint:*\n`" + ev.Slug + "`"},
						{"type": "mrkdwn", "text": "*Reason:*\n`" + ev.Reason + "`"},
						{"type": "mrkdwn", "text": "*Delivery ID:*\n`" + ev.DeliveryID + "`"},
						{"type": "mrkdwn", "text": "*Occurred:*\n" + ev.OccurredAt.Format(time.RFC3339)},
					},
				},
			},
		}
		return json.Marshal(body)
	case "discord":
		body := map[string]any{
			"content": summary,
			"embeds": []map[string]any{
				{
					"title":       title,
					"description": ev.Details,
					"color":       color,
					"timestamp":   ev.OccurredAt.Format(time.RFC3339),
					"fields": []map[string]any{
						{"name": "Endpoint", "value": "`" + ev.Slug + "`", "inline": true},
						{"name": "Reason", "value": "`" + ev.Reason + "`", "inline": true},
						{"name": "Delivery ID", "value": "`" + ev.DeliveryID + "`", "inline": false},
					},
				},
			},
		}
		return json.Marshal(body)
	case "pagerduty":
		body := map[string]any{
			"routing_key":  pagerDutyKey,
			"event_action": "trigger",
			"dedup_key":    fmt.Sprintf("hookguard:%s:%s", ev.Type, ev.Slug),
			"payload": map[string]any{
				"summary":   summary,
				"source":    "hookguard-forwarder",
				"severity":  "error",
				"timestamp": ev.OccurredAt.Format(time.RFC3339),
				"custom_details": map[string]any{
					"slug":        ev.Slug,
					"endpoint_id": ev.EndpointID,
					"delivery_id": ev.DeliveryID,
					"event_id":    ev.EventID,
					"reason":      ev.Reason,
					"details":     ev.Details,
				},
			},
		}
		return json.Marshal(body)
	default:
		body := map[string]any{
			"event":       "hookguard.alert." + ev.Type,
			"title":       title,
			"slug":        ev.Slug,
			"endpoint_id": ev.EndpointID,
			"delivery_id": ev.DeliveryID,
			"event_id":    ev.EventID,
			"target_url":  ev.TargetURL,
			"reason":      ev.Reason,
			"details":     ev.Details,
			"occurred_at": ev.OccurredAt.Format(time.RFC3339Nano),
		}
		return json.Marshal(body)
	}
}

func allowAlertWithCooldown(alertKey string, now time.Time, cooldown time.Duration) bool {
	if cooldown <= 0 {
		return true
	}
	alertCooldownMu.Lock()
	defer alertCooldownMu.Unlock()

	if last, ok := alertLastSentByID[alertKey]; ok && now.Sub(last) < cooldown {
		return false
	}
	if len(alertLastSentByID) > 10000 {
		for k, ts := range alertLastSentByID {
			if now.Sub(ts) >= cooldown {
				delete(alertLastSentByID, k)
			}
		}
	}
	alertLastSentByID[alertKey] = now
	return true
}

func notifyOpsAlertAsync(ev OpsAlertEvent) {
	alertConfigMu.RLock()
	targetURL := alertWebhookURL
	cooldown := alertCooldownDuration
	alertConfigMu.RUnlock()

	if targetURL == "" {
		return
	}
	if ev.OccurredAt.IsZero() {
		ev.OccurredAt = time.Now().UTC()
	}
	dedupeKey := ev.Type + ":" + ev.Slug
	if !allowAlertWithCooldown(dedupeKey, ev.OccurredAt, cooldown) {
		forwarderAlertsTotal.WithLabelValues(ev.Type, "suppressed_cooldown").Inc()
		return
	}
	if alertDispatchCh == nil {
		return
	}
	select {
	case alertDispatchCh <- ev:
	default:
		forwarderAlertsTotal.WithLabelValues(ev.Type, "dropped_queue_full").Inc()
	}
}

func dispatchOpsAlert(parentCtx context.Context, ev OpsAlertEvent) {
	alertConfigMu.RLock()
	targetURL := alertWebhookURL
	configuredFormat := alertFormat
	pdKey := alertPagerDutyKey
	alertConfigMu.RUnlock()

	if targetURL == "" {
		return
	}

	parsed, err := url.Parse(targetURL)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		forwarderAlertsTotal.WithLabelValues(ev.Type, "invalid_url").Inc()
		return
	}
	hostname := parsed.Hostname()
	if blockedHostFn(hostname) {
		forwarderAlertsTotal.WithLabelValues(ev.Type, "ssrf_blocked").Inc()
		slog.Warn("Blocked operational alert webhook targeting private host", "type", ev.Type, "host", hostname)
		return
	}
	if dnsErr := validateTargetHostnameDNS(hostname, ev.DeliveryID); dnsErr != nil {
		forwarderAlertsTotal.WithLabelValues(ev.Type, "ssrf_blocked").Inc()
		slog.Warn("Blocked operational alert webhook after DNS validation", "type", ev.Type, "host", hostname, "error", dnsErr)
		return
	}

	format := detectAlertFormat(targetURL, configuredFormat)
	payload, err := formatAlertPayload(ev, format, pdKey)
	if err != nil {
		forwarderAlertsTotal.WithLabelValues(ev.Type, "marshal_error").Inc()
		return
	}

	reqCtx, cancel := context.WithTimeout(parentCtx, alertHTTPTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, targetURL, bytes.NewReader(payload))
	if err != nil {
		forwarderAlertsTotal.WithLabelValues(ev.Type, "request_error").Inc()
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "HookGuard-AlertNotifier/0.3.0")

	client := alertHTTPClientFn()
	if client == nil {
		client = &http.Client{Timeout: alertHTTPTimeout}
	}
	resp, err := client.Do(req)
	if err != nil {
		forwarderAlertsTotal.WithLabelValues(ev.Type, "send_error").Inc()
		slog.Warn("Operational alert webhook failed", "type", ev.Type, "slug", ev.Slug, "error", err)
		return
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		forwarderAlertsTotal.WithLabelValues(ev.Type, "sent").Inc()
	} else {
		forwarderAlertsTotal.WithLabelValues(ev.Type, "http_error").Inc()
		slog.Warn("Operational alert webhook returned non-2xx", "type", ev.Type, "slug", ev.Slug, "status", resp.StatusCode)
	}
}
