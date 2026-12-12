package main

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func BenchmarkSignStandardWebhookOutbound(b *testing.B) {
	rawKey := []byte("0123456789abcdef0123456789abcdef")
	secret := "whsec_" + base64.StdEncoding.EncodeToString(rawKey)
	payload := []byte(`{"id":"evt_bench","type":"invoice.paid","amount":4900,"currency":"usd"}`)
	now := time.Unix(1750000123, 0).UTC()

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, _, err := signStandardWebhook(secret, "msg_bench_1", now.Unix(), payload); err != nil {
			b.Fatalf("sign failed: %v", err)
		}
	}
}

func BenchmarkApplyOutboundSigningHeaders(b *testing.B) {
	rawKey := []byte("0123456789abcdef0123456789abcdef")
	secret := "whsec_" + base64.StdEncoding.EncodeToString(rawKey)
	payload := []byte(`{"id":"evt_bench","type":"invoice.paid","amount":4900}`)
	now := time.Unix(1750000123, 0).UTC()

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		req := httptest.NewRequest(http.MethodPost, "https://receiver.example.com/webhooks", nil)
		applyOutboundSigningHeaders(req, "deliv-bench", "evt-bench", payload, secret, now)
	}
}

func BenchmarkSSRFHostCheckPublic(b *testing.B) {
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if isBlockedHost("webhooks.stripe-receiver.example.com") {
			b.Fatal("public host unexpectedly blocked")
		}
	}
}

func BenchmarkEvaluateFilterRules(b *testing.B) {
	rules := &EndpointFilterRules{
		EventTypes: []string{"payment_intent.*", "invoice.paid"},
		Conditions: []EndpointFilterCondition{
			{Path: "data.object.currency", Op: "eq", Value: "usd"},
			{Path: "data.object.amount", Op: "gte", Value: 1000},
		},
	}
	headers := map[string][]string{"Stripe-Event-Type": {"payment_intent.succeeded"}}
	payload := []byte(`{"id":"evt_bench","type":"payment_intent.succeeded","data":{"object":{"amount":4900,"currency":"usd","status":"succeeded"}}}`)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if ok, reason := evaluateFilterRules(rules, headers, payload); !ok {
			b.Fatalf("expected filter match: %s", reason)
		}
	}
}
