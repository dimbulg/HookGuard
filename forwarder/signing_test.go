package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestApplyOutboundSigningHeaders_StandardWebhooksV1(t *testing.T) {
	rawKey := []byte("0123456789abcdef0123456789abcdef")
	secret := "whsec_" + base64.StdEncoding.EncodeToString(rawKey)
	payload := []byte(`{"event":"invoice.paid","amount":1999}`)
	deliveryID := "d1111111-1111-4111-8111-111111111111"
	eventID := "e2222222-2222-4222-8222-222222222222"
	now := time.Unix(1750000123, 0).UTC()

	req := httptest.NewRequest(http.MethodPost, "https://example.com/webhooks", nil)
	applyOutboundSigningHeaders(req, deliveryID, eventID, payload, secret, now)

	if got := req.Header.Get("X-HookGuard-Event"); got != eventID {
		t.Fatalf("expected X-HookGuard-Event=%q, got %q", eventID, got)
	}
	msgID := req.Header.Get("webhook-id")
	if msgID != "msg_"+deliveryID {
		t.Fatalf("expected webhook-id=%q, got %q", "msg_"+deliveryID, msgID)
	}
	ts := req.Header.Get("webhook-timestamp")
	if ts != "1750000123" {
		t.Fatalf("expected webhook-timestamp=1750000123, got %q", ts)
	}

	// Verify Standard Webhooks v1 signature
	sigHeader := req.Header.Get("webhook-signature")
	if !strings.HasPrefix(sigHeader, "v1,") {
		t.Fatalf("expected v1, prefix in webhook-signature, got %q", sigHeader)
	}
	expectedMac := hmac.New(sha256.New, rawKey)
	expectedMac.Write([]byte(msgID + "." + ts + "." + string(payload)))
	expectedSig := "v1," + base64.StdEncoding.EncodeToString(expectedMac.Sum(nil))
	if sigHeader != expectedSig {
		t.Fatalf("webhook-signature mismatch: got %q, want %q", sigHeader, expectedSig)
	}

	// Verify convenience hex header
	rawMac := hmac.New(sha256.New, rawKey)
	rawMac.Write(payload)
	expectedHex := "sha256=" + hex.EncodeToString(rawMac.Sum(nil))
	if got := req.Header.Get("X-HookGuard-Signature-256"); got != expectedHex {
		t.Fatalf("X-HookGuard-Signature-256 mismatch: got %q, want %q", got, expectedHex)
	}
}

func TestApplyOutboundSigningHeaders_UnsignedWhenSecretEmpty(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "https://example.com/webhooks", nil)
	applyOutboundSigningHeaders(req, "deliv-1", "evt-1", []byte(`{}`), "", time.Now())

	if got := req.Header.Get("webhook-signature"); got != "" {
		t.Fatalf("expected empty webhook-signature when secret is empty, got %q", got)
	}
	if got := req.Header.Get("X-HookGuard-Event"); got != "evt-1" {
		t.Fatalf("expected X-HookGuard-Event=evt-1, got %q", got)
	}
	tp := req.Header.Get("Traceparent")
	if !strings.HasPrefix(tp, "00-") || len(tp) != 55 {
		t.Fatalf("expected generated W3C traceparent, got %q", tp)
	}

	// Preserves incoming trace ID while rotating span ID
	req2 := httptest.NewRequest(http.MethodPost, "https://example.com/webhooks", nil)
	req2.Header.Set("Traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
	applyOutboundSigningHeaders(req2, "deliv-2", "evt-2", []byte(`{}`), "", time.Now())
	tp2 := req2.Header.Get("Traceparent")
	if !strings.HasPrefix(tp2, "00-4bf92f3577b34da6a3ce929d0e0e4736-") || tp2 == "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01" {
		t.Fatalf("expected child span preserving trace ID, got %q", tp2)
	}
}
