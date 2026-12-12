package main

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"strconv"
	"testing"
	"time"
)

func BenchmarkVerifyStripeSignature(b *testing.B) {
	now := time.Unix(1750000000, 0).UTC()
	ts := strconv.FormatInt(now.Unix(), 10)
	secret := "whsec_benchmark_stripe_secret_key"
	payload := []byte(`{"id":"evt_bench","type":"payment_intent.succeeded","data":{"object":{"amount":9900,"currency":"usd"}}}`)

	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(ts + "." + string(payload)))
	headers := http.Header{}
	headers.Set("Stripe-Signature", fmt.Sprintf("t=%s,v1=%s", ts, hex.EncodeToString(mac.Sum(nil))))
	policy := ingressEndpointPolicy{
		provider:              providerStripe,
		hmacSecrets:           []string{secret},
		timestampToleranceSec: 300,
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if res := verifyProviderRequestSignature(policy, headers, payload, now); !res.Valid {
			b.Fatalf("unexpected verification failure: %+v", res)
		}
	}
}

func BenchmarkVerifyStandardWebhooksSignature(b *testing.B) {
	now := time.Unix(1750000000, 0).UTC()
	ts := strconv.FormatInt(now.Unix(), 10)
	rawKey := []byte("0123456789abcdef0123456789abcdef")
	secret := "whsec_" + base64.StdEncoding.EncodeToString(rawKey)
	msgID := "msg_bench_0001"
	payload := []byte(`{"id":"evt_bench","type":"order.completed","amount":4200}`)

	mac := hmac.New(sha256.New, rawKey)
	mac.Write([]byte(msgID + "." + ts + "." + string(payload)))
	headers := http.Header{}
	headers.Set("webhook-id", msgID)
	headers.Set("webhook-timestamp", ts)
	headers.Set("webhook-signature", "v1,"+base64.StdEncoding.EncodeToString(mac.Sum(nil)))
	policy := ingressEndpointPolicy{
		provider:              providerStandardWebhooks,
		hmacSecrets:           []string{secret},
		timestampToleranceSec: 300,
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if res := verifyProviderRequestSignature(policy, headers, payload, now); !res.Valid {
			b.Fatalf("unexpected verification failure: %+v", res)
		}
	}
}

func BenchmarkEncryptPayloadAES256GCM_4KB(b *testing.B) {
	prevKey := encryptionKey
	encryptionKey = []byte("0123456789abcdef0123456789abcdef")
	defer func() { encryptionKey = prevKey }()

	payload := make([]byte, 4096)
	for i := range payload {
		payload[i] = byte('a' + (i % 26))
	}

	b.ReportAllocs()
	b.SetBytes(int64(len(payload)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := encryptToBlob(payload); err != nil {
			b.Fatalf("encrypt failed: %v", err)
		}
	}
}

func BenchmarkLocalRateLimiterAllow(b *testing.B) {
	now := time.Now().UTC().Unix()
	prevSlug := perSlugRateLimit
	prevIP := perIPRateLimit
	perSlugRateLimit = 1_000_000_000
	perIPRateLimit = 1_000_000_000
	defer func() {
		perSlugRateLimit = prevSlug
		perIPRateLimit = prevIP
	}()

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if !allowLocalRateLimit("payments-prod", "203.0.113.10", now) {
			b.Fatal("expected rate limiter allow")
		}
	}
}

func BenchmarkVerifyDiscordEd25519(b *testing.B) {
	now := time.Unix(1750000000, 0).UTC()
	ts := strconv.FormatInt(now.Unix(), 10)
	seed := sha256.Sum256([]byte("bench-discord-seed"))
	priv := ed25519.NewKeyFromSeed(seed[:])
	pubHex := hex.EncodeToString(priv.Public().(ed25519.PublicKey))
	payload := []byte(`{"id":"1234567890","type":2,"data":{"name":"status"}}`)
	sig := ed25519.Sign(priv, append([]byte(ts), payload...))

	headers := http.Header{}
	headers.Set("X-Signature-Timestamp", ts)
	headers.Set("X-Signature-Ed25519", hex.EncodeToString(sig))
	policy := ingressEndpointPolicy{
		provider:              providerDiscord,
		hmacSecrets:           []string{pubHex},
		timestampToleranceSec: 300,
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if res := verifyProviderRequestSignature(policy, headers, payload, now); !res.Valid {
			b.Fatalf("unexpected Ed25519 failure: %+v", res)
		}
	}
}

func BenchmarkVerifyPaddleSignature(b *testing.B) {
	now := time.Unix(1750000000, 0).UTC()
	ts := strconv.FormatInt(now.Unix(), 10)
	key := "pdl_bench_key"
	payload := []byte(`{"event_id":"evt_pdl_01","event_type":"transaction.completed"}`)
	mac := hmac.New(sha256.New, []byte(key))
	mac.Write([]byte(ts + ":" + string(payload)))
	headers := http.Header{}
	headers.Set("Paddle-Signature", fmt.Sprintf("ts=%s;h1=%s", ts, hex.EncodeToString(mac.Sum(nil))))
	policy := ingressEndpointPolicy{
		provider:              providerPaddle,
		hmacSecrets:           []string{key},
		timestampToleranceSec: 300,
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if res := verifyProviderRequestSignature(policy, headers, payload, now); !res.Valid {
			b.Fatalf("unexpected Paddle failure: %+v", res)
		}
	}
}

func BenchmarkExtractIdempotencyKey(b *testing.B) {
	headers := http.Header{}
	payload := []byte(`{"id":"evt_3QxDemo9912","type":"payment_intent.succeeded","data":{"object":{"amount":4900}}}`)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if key := extractIdempotencyKey(providerStripe, headers, payload); key == "" {
			b.Fatal("expected non-empty idempotency key")
		}
	}
}
