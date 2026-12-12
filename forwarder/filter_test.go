package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestExtractWebhookEventType(t *testing.T) {
	t.Run("prefers provider event headers", func(t *testing.T) {
		headers := map[string][]string{"X-GitHub-Event": {"pull_request"}}
		if got := extractWebhookEventType(headers, []byte(`{"type":"ignored"}`)); got != "pull_request" {
			t.Fatalf("expected pull_request, got %q", got)
		}
	})

	t.Run("extracts stripe json type and nested slack event.type", func(t *testing.T) {
		if got := extractWebhookEventType(nil, []byte(`{"id":"evt_1","type":"payment_intent.succeeded"}`)); got != "payment_intent.succeeded" {
			t.Fatalf("expected payment_intent.succeeded, got %q", got)
		}
		if got := extractWebhookEventType(nil, []byte(`{"event":{"type":"app_mention"}}`)); got != "app_mention" {
			t.Fatalf("expected app_mention, got %q", got)
		}
	})
}

func TestEvaluateFilterRules(t *testing.T) {
	payload := []byte(`{"id":"evt_1","type":"payment_intent.succeeded","data":{"object":{"currency":"usd","amount":4900,"metadata":{"tier":"pro"},"tags":["vip","annual"]}}}`)

	t.Run("nil or empty rules always match", func(t *testing.T) {
		if ok, _ := evaluateFilterRules(nil, nil, payload); !ok {
			t.Fatal("expected nil rules to match")
		}
		if ok, _ := evaluateFilterRules(&EndpointFilterRules{}, nil, payload); !ok {
			t.Fatal("expected empty rules to match")
		}
	})

	t.Run("wildcard event_types and AND json path conditions", func(t *testing.T) {
		rules := &EndpointFilterRules{
			EventTypes: []string{"payment_intent.*", "invoice.paid"},
			Conditions: []EndpointFilterCondition{
				{Path: "data.object.currency", Op: "eq", Value: "usd"},
				{Path: "data.object.amount", Op: "gte", Value: 1000},
				{Path: "data.object.metadata.tier", Op: "in", Value: []any{"pro", "enterprise"}},
				{Path: "data.object.tags", Op: "contains", Value: "vip"},
			},
		}
		if ok, reason := evaluateFilterRules(rules, nil, payload); !ok {
			t.Fatalf("expected filter match, got false (%s)", reason)
		}
	})

	t.Run("rejects non-matching event type", func(t *testing.T) {
		rules := &EndpointFilterRules{
			EventTypes: []string{"customer.subscription.*"},
		}
		ok, reason := evaluateFilterRules(rules, nil, payload)
		if ok || reason == "" {
			t.Fatalf("expected event_type rejection, got ok=%v reason=%q", ok, reason)
		}
	})

	t.Run("match_mode any passes if at least one condition matches", func(t *testing.T) {
		rules := &EndpointFilterRules{
			MatchMode: "any",
			Conditions: []EndpointFilterCondition{
				{Path: "data.object.currency", Op: "eq", Value: "eur"},
				{Path: "data.object.amount", Op: "gt", Value: 4000},
			},
		}
		if ok, reason := evaluateFilterRules(rules, nil, payload); !ok {
			t.Fatalf("expected match_mode=any to pass, got %s", reason)
		}
	})

	t.Run("exists and not_exists operators", func(t *testing.T) {
		rules := &EndpointFilterRules{
			Conditions: []EndpointFilterCondition{
				{Path: "data.object.metadata.tier", Op: "exists"},
				{Path: "data.object.metadata.canceled_at", Op: "not_exists"},
			},
		}
		if ok, reason := evaluateFilterRules(rules, nil, payload); !ok {
			t.Fatalf("expected exists/not_exists match, got %s", reason)
		}
	})
}

func TestForwardRequest_AppliesCustomHeadersAndTimeout(t *testing.T) {
	origBlocked := blockedHostFn
	origClient := httpClient
	blockedHostFn = func(string) bool { return false }
	defer func() {
		blockedHostFn = origBlocked
		httpClient = origClient
	}()

	var gotSourceHeader string
	var gotDeliveryHeader string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotSourceHeader = r.Header.Get("X-Internal-Source")
		gotDeliveryHeader = r.Header.Get("X-HookGuard-Delivery")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	httpClient = srv.Client()

	status, code, _, _ := forwardRequest(context.Background(), srv.URL, "deliv-custom-1", EventPayload{
		DeliveryID:        "deliv-custom-1",
		EventID:           "evt-custom-1",
		HTTPMethod:        http.MethodPost,
		Payload:           []byte(`{"hello":"world"}`),
		CustomHeaders:     map[string]string{"X-Internal-Source": "hookguard-edge", "Host": "ignored.evil"},
		DeliveryTimeoutMs: 2500,
	})
	if status != "SUCCESS" || code == nil || *code != 200 {
		t.Fatalf("expected SUCCESS 200, got status=%s code=%v", status, code)
	}
	if gotSourceHeader != "hookguard-edge" {
		t.Fatalf("expected custom header X-Internal-Source=hookguard-edge, got %q", gotSourceHeader)
	}
	if gotDeliveryHeader != "deliv-custom-1" {
		t.Fatalf("expected X-HookGuard-Delivery=deliv-custom-1, got %q", gotDeliveryHeader)
	}

	// Verify per-endpoint timeout aborts slow target
	slowSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(800 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	}))
	defer slowSrv.Close()

	httpClient = slowSrv.Client()
	status, code, _, body := forwardRequest(context.Background(), slowSrv.URL, "deliv-timeout-1", EventPayload{
		DeliveryID:        "deliv-timeout-1",
		HTTPMethod:        http.MethodPost,
		Payload:           []byte(`{}`),
		DeliveryTimeoutMs: 500,
	})
	if status != "FAILED" || code != nil {
		t.Fatalf("expected FAILED timeout, got status=%s code=%v body=%v", status, code, body)
	}
}
