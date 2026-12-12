package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestExtractIdempotencyKey(t *testing.T) {
	t.Run("explicit Idempotency-Key overrides provider headers", func(t *testing.T) {
		h := http.Header{}
		h.Set("Idempotency-Key", "idem_custom_123")
		h.Set("X-GitHub-Delivery", "gh-delivery-999")
		got := extractIdempotencyKey(providerGitHub, h, []byte(`{"id":"evt_json"}`))
		if got != "idem_custom_123" {
			t.Fatalf("expected idem_custom_123, got %q", got)
		}
	})

	t.Run("provider specific delivery headers", func(t *testing.T) {
		cases := []struct {
			provider string
			header   string
			val      string
		}{
			{providerStandardWebhooks, "webhook-id", "msg_std_01"},
			{providerGitHub, "X-GitHub-Delivery", "gh-uuid-01"},
			{providerShopify, "X-Shopify-Webhook-Id", "shop-id-01"},
			{providerLinear, "Linear-Delivery", "lin-del-01"},
			{providerTwitch, "Twitch-Eventsub-Message-Id", "tw-msg-01"},
			{providerGitLab, "X-Gitlab-Event-UUID", "gl-uuid-01"},
		}
		for _, tc := range cases {
			h := http.Header{}
			h.Set(tc.header, tc.val)
			got := extractIdempotencyKey(tc.provider, h, []byte(`{}`))
			if got != tc.val {
				t.Fatalf("provider %s: expected %q, got %q", tc.provider, tc.val, got)
			}
		}
	})

	t.Run("stripe json id extraction", func(t *testing.T) {
		got := extractIdempotencyKey(providerStripe, http.Header{}, []byte(`{"id":"evt_stripe_99","type":"invoice.paid"}`))
		if got != "evt_stripe_99" {
			t.Fatalf("expected evt_stripe_99, got %q", got)
		}
	})

	t.Run("sha256 fallback for plain payload", func(t *testing.T) {
		got1 := extractIdempotencyKey(providerGeneric, http.Header{}, []byte(`plain-body`))
		got2 := extractIdempotencyKey(providerGeneric, http.Header{}, []byte(`plain-body`))
		if !strings.HasPrefix(got1, "sha256:") || got1 != got2 {
			t.Fatalf("expected deterministic sha256 fallback, got %q vs %q", got1, got2)
		}
	})
}

func TestHandleIngress_EdgeDeduplication(t *testing.T) {
	origResolve := resolveIngressPolicyFn
	origFind := findDeduplicatedEventIDFn
	origEnqueue := enqueueEventFn
	defer func() {
		resolveIngressPolicyFn = origResolve
		findDeduplicatedEventIDFn = origFind
		enqueueEventFn = origEnqueue
	}()

	endpointID := "00000000-0000-0000-0000-000000000099"
	existingID := "11111111-1111-1111-1111-111111111111"
	resolveIngressPolicyFn = func(_ context.Context, _ string) (ingressEndpointPolicy, bool, error) {
		return ingressEndpointPolicy{
			endpointActive:  true,
			endpointID:      endpointID,
			provider:        providerStripe,
			dedupeWindowSec: 3600,
		}, true, nil
	}

	var capturedKey string
	findDeduplicatedEventIDFn = func(_ context.Context, epID, key string, _ time.Time) (string, bool, error) {
		capturedKey = key
		if epID == endpointID && key == "evt_dup_42" {
			return existingID, true, nil
		}
		return "", false, nil
	}

	enqueued := 0
	enqueueEventFn = func(_ context.Context, _ []byte) error {
		enqueued++
		return nil
	}

	req := httptest.NewRequest(http.MethodPost, "/i/billing", bytes.NewReader([]byte(`{"id":"evt_dup_42","type":"invoice.paid"}`)))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	handleIngress(rec, req)

	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202 Accepted for deduplicated event, got %d (%s)", rec.Code, rec.Body.String())
	}
	if enqueued != 0 {
		t.Fatalf("expected deduplicated request NOT to enqueue, got %d enqueues", enqueued)
	}
	if capturedKey != "evt_dup_42" {
		t.Fatalf("expected extracted key evt_dup_42, got %q", capturedKey)
	}
	var resp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("failed decoding JSON response: %v", err)
	}
	if resp["delivery_id"] != existingID || resp["deduplicated"] != true {
		t.Fatalf("unexpected dedupe response: %+v", resp)
	}
}
