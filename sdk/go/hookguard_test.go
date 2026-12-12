package hookguard

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestVerifyStandardWebhookAndMiddleware(t *testing.T) {
	rawKey := []byte("0123456789abcdef0123456789abcdef")
	secret := "whsec_" + base64.StdEncoding.EncodeToString(rawKey)
	payload := []byte(`{"event":"invoice.paid","amount":4900}`)
	now := time.Now().UTC()

	headers, err := SignStandardWebhook(payload, secret, "msg_go_sdk_1", now)
	if err != nil {
		t.Fatalf("SignStandardWebhook failed: %v", err)
	}

	verified, err := VerifyStandardWebhook(payload, headers, []string{"whsec_old", secret}, now, 5*time.Minute)
	if err != nil {
		t.Fatalf("VerifyStandardWebhook failed: %v", err)
	}
	if verified.WebhookID != "msg_go_sdk_1" {
		t.Fatalf("unexpected webhook ID: %s", verified.WebhookID)
	}

	// Test HTTP middleware preserves body
	var seenBody string
	handler := VerifyMiddleware([]string{secret}, 5*time.Minute, 1<<20)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		seenBody = string(b)
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodPost, "/webhooks", bytes.NewReader(payload))
	req.Header = headers
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || seenBody != string(payload) {
		t.Fatalf("middleware expected 200 with intact body, got %d body=%q", rec.Code, seenBody)
	}

	// Tampered body must be rejected with 401
	badReq := httptest.NewRequest(http.MethodPost, "/webhooks", bytes.NewReader([]byte(`{"tampered":true}`)))
	badReq.Header = headers
	badRec := httptest.NewRecorder()
	handler.ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for tampered payload, got %d", badRec.Code)
	}
}

func TestClientEndpointsCRUD(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-key" {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/endpoints":
			_ = json.NewEncoder(w).Encode([]Endpoint{{ID: "ep-1", Slug: "stripe-live", IsActive: true, IngressProvider: "stripe"}})
		case r.Method == http.MethodPatch && r.URL.Path == "/api/endpoints/ep-1":
			_ = json.NewEncoder(w).Encode(Endpoint{ID: "ep-1", Slug: "stripe-live", IsActive: false, IngressProvider: "stripe"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client := NewClient(srv.URL, "test-key")
	eps, err := client.ListEndpoints(context.Background())
	if err != nil || len(eps) != 1 || eps[0].Slug != "stripe-live" {
		t.Fatalf("ListEndpoints failed: eps=%+v err=%v", eps, err)
	}
	paused := false
	updated, err := client.UpdateEndpoint(context.Background(), "ep-1", UpdateEndpointRequest{IsActive: &paused})
	if err != nil || updated.IsActive {
		t.Fatalf("UpdateEndpoint failed: updated=%+v err=%v", updated, err)
	}
}
