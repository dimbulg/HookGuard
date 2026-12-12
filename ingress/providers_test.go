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

func TestVerifyProviderRequestSignature_AllProviders(t *testing.T) {
	now := time.Unix(1750000000, 0).UTC()
	payload := []byte(`{"id":"evt_123","type":"payment_intent.succeeded","amount":4200}`)
	secret := "super-secret-signing-key"
	prevSecret := "previous-rotated-key"

	t.Run("stripe valid, rotation grace window, expired, invalid", func(t *testing.T) {
		ts := strconv.FormatInt(now.Unix(), 10)
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write([]byte(ts + "." + string(payload)))
		validSig := fmt.Sprintf("t=%s,v1=%s", ts, hex.EncodeToString(mac.Sum(nil)))

		policy := ingressEndpointPolicy{
			provider:              providerStripe,
			hmacSecrets:           []string{secret, prevSecret},
			timestampToleranceSec: 300,
		}

		h := http.Header{}
		h.Set("Stripe-Signature", validSig)
		if res := verifyProviderRequestSignature(policy, h, payload, now); !res.Valid {
			t.Fatalf("expected valid Stripe signature, got %+v", res)
		}

		// Key rotation: signed with previous secret should still pass
		prevMac := hmac.New(sha256.New, []byte(prevSecret))
		prevMac.Write([]byte(ts + "." + string(payload)))
		h.Set("Stripe-Signature", fmt.Sprintf("t=%s,v1=%s", ts, hex.EncodeToString(prevMac.Sum(nil))))
		if res := verifyProviderRequestSignature(policy, h, payload, now); !res.Valid {
			t.Fatalf("expected previous rotated Stripe secret to pass, got %+v", res)
		}

		// Expired timestamp (older than tolerance window)
		expiredTS := strconv.FormatInt(now.Unix()-600, 10)
		expMac := hmac.New(sha256.New, []byte(secret))
		expMac.Write([]byte(expiredTS + "." + string(payload)))
		h.Set("Stripe-Signature", fmt.Sprintf("t=%s,v1=%s", expiredTS, hex.EncodeToString(expMac.Sum(nil))))
		res := verifyProviderRequestSignature(policy, h, payload, now)
		if res.Valid || res.Reason != "signature_timestamp_expired" {
			t.Fatalf("expected expired Stripe timestamp rejection, got %+v", res)
		}

		// Tampered payload
		h.Set("Stripe-Signature", validSig)
		res = verifyProviderRequestSignature(policy, h, []byte(`{"tampered":true}`), now)
		if res.Valid || res.Reason != "signature_invalid" {
			t.Fatalf("expected invalid Stripe signature, got %+v", res)
		}
	})

	t.Run("github sha256 hex", func(t *testing.T) {
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write(payload)
		policy := ingressEndpointPolicy{
			provider:    providerGitHub,
			hmacSecrets: []string{secret},
		}
		h := http.Header{}
		h.Set("X-Hub-Signature-256", "sha256="+hex.EncodeToString(mac.Sum(nil)))
		if res := verifyProviderRequestSignature(policy, h, payload, now); !res.Valid {
			t.Fatalf("expected valid GitHub signature, got %+v", res)
		}
	})

	t.Run("shopify base64 hmac", func(t *testing.T) {
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write(payload)
		policy := ingressEndpointPolicy{
			provider:    providerShopify,
			hmacSecrets: []string{secret},
		}
		h := http.Header{}
		h.Set("X-Shopify-Hmac-Sha256", base64.StdEncoding.EncodeToString(mac.Sum(nil)))
		if res := verifyProviderRequestSignature(policy, h, payload, now); !res.Valid {
			t.Fatalf("expected valid Shopify base64 signature, got %+v", res)
		}

		// Hex should fail strict Shopify base64 verifier
		h.Set("X-Shopify-Hmac-Sha256", hex.EncodeToString(mac.Sum(nil)))
		if res := verifyProviderRequestSignature(policy, h, payload, now); res.Valid {
			t.Fatalf("expected hex string to fail Shopify base64 verifier")
		}
	})

	t.Run("slack v0 signature and replay protection", func(t *testing.T) {
		ts := strconv.FormatInt(now.Unix(), 10)
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write([]byte("v0:" + ts + ":" + string(payload)))
		policy := ingressEndpointPolicy{
			provider:              providerSlack,
			hmacSecrets:           []string{secret},
			timestampToleranceSec: 300,
		}
		h := http.Header{}
		h.Set("X-Slack-Request-Timestamp", ts)
		h.Set("X-Slack-Signature", "v0="+hex.EncodeToString(mac.Sum(nil)))
		if res := verifyProviderRequestSignature(policy, h, payload, now); !res.Valid {
			t.Fatalf("expected valid Slack signature, got %+v", res)
		}

		// Missing timestamp header
		h.Del("X-Slack-Request-Timestamp")
		if res := verifyProviderRequestSignature(policy, h, payload, now); res.Valid || res.Reason != "signature_missing" {
			t.Fatalf("expected missing Slack timestamp rejection, got %+v", res)
		}
	})

	t.Run("standard webhooks whsec_ base64 key and multi-signature header", func(t *testing.T) {
		rawKey := []byte("0123456789abcdef0123456789abcdef")
		whsec := "whsec_" + base64.StdEncoding.EncodeToString(rawKey)
		msgID := "msg_2KWPQ0p7B6vN"
		ts := strconv.FormatInt(now.Unix(), 10)

		mac := hmac.New(sha256.New, rawKey)
		mac.Write([]byte(msgID + "." + ts + "." + string(payload)))
		sig := "v1," + base64.StdEncoding.EncodeToString(mac.Sum(nil))

		policy := ingressEndpointPolicy{
			provider:              providerStandardWebhooks,
			hmacSecrets:           []string{whsec},
			timestampToleranceSec: 300,
		}

		h := http.Header{}
		h.Set("webhook-id", msgID)
		h.Set("webhook-timestamp", ts)
		h.Set("webhook-signature", "v1,AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA= "+sig)
		if res := verifyProviderRequestSignature(policy, h, payload, now); !res.Valid {
			t.Fatalf("expected valid Standard Webhooks signature, got %+v", res)
		}

		// Expired timestamp
		oldTS := strconv.FormatInt(now.Unix()-900, 10)
		h.Set("webhook-timestamp", oldTS)
		if res := verifyProviderRequestSignature(policy, h, payload, now); res.Valid || res.Reason != "signature_timestamp_expired" {
			t.Fatalf("expected expired Standard Webhooks timestamp rejection, got %+v", res)
		}
	})

	t.Run("linear hex signature", func(t *testing.T) {
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write(payload)
		policy := ingressEndpointPolicy{
			provider:    providerLinear,
			hmacSecrets: []string{secret},
		}
		h := http.Header{}
		h.Set("Linear-Signature", hex.EncodeToString(mac.Sum(nil)))
		if res := verifyProviderRequestSignature(policy, h, payload, now); !res.Valid {
			t.Fatalf("expected valid Linear signature, got %+v", res)
		}
	})

	t.Run("discord ed25519 asymmetric signature, rotation & replay window", func(t *testing.T) {
		seed1 := sha256.Sum256([]byte("discord-test-seed-1"))
		priv1 := ed25519.NewKeyFromSeed(seed1[:])
		pub1Hex := hex.EncodeToString(priv1.Public().(ed25519.PublicKey))

		seed2 := sha256.Sum256([]byte("discord-test-seed-2"))
		priv2 := ed25519.NewKeyFromSeed(seed2[:])
		pub2Hex := hex.EncodeToString(priv2.Public().(ed25519.PublicKey))

		ts := strconv.FormatInt(now.Unix(), 10)
		sig1 := ed25519.Sign(priv1, append([]byte(ts), payload...))
		sig2 := ed25519.Sign(priv2, append([]byte(ts), payload...))

		policy := ingressEndpointPolicy{
			provider:              providerDiscord,
			hmacSecrets:           []string{pub1Hex, pub2Hex},
			timestampToleranceSec: 300,
		}

		h := http.Header{}
		h.Set("X-Signature-Timestamp", ts)
		h.Set("X-Signature-Ed25519", hex.EncodeToString(sig1))
		if res := verifyProviderRequestSignature(policy, h, payload, now); !res.Valid {
			t.Fatalf("expected valid Discord Ed25519 signature, got %+v", res)
		}

		// Previous rotated key should pass
		h.Set("X-Signature-Ed25519", hex.EncodeToString(sig2))
		if res := verifyProviderRequestSignature(policy, h, payload, now); !res.Valid {
			t.Fatalf("expected rotated Discord Ed25519 key to pass, got %+v", res)
		}

		// Tampered body should fail
		if res := verifyProviderRequestSignature(policy, h, []byte(`{"tampered":true}`), now); res.Valid || res.Reason != "signature_invalid" {
			t.Fatalf("expected invalid Discord signature on tampered payload, got %+v", res)
		}

		// Expired timestamp should fail
		oldTS := strconv.FormatInt(now.Unix()-900, 10)
		oldSig := ed25519.Sign(priv1, append([]byte(oldTS), payload...))
		h.Set("X-Signature-Timestamp", oldTS)
		h.Set("X-Signature-Ed25519", hex.EncodeToString(oldSig))
		if res := verifyProviderRequestSignature(policy, h, payload, now); res.Valid || res.Reason != "signature_timestamp_expired" {
			t.Fatalf("expected expired Discord timestamp rejection, got %+v", res)
		}

		// Missing header
		h.Del("X-Signature-Timestamp")
		if res := verifyProviderRequestSignature(policy, h, payload, now); res.Valid || res.Reason != "signature_missing" {
			t.Fatalf("expected missing Discord header rejection, got %+v", res)
		}
	})

	t.Run("paddle ts;h1 signature and replay protection", func(t *testing.T) {
		ts := strconv.FormatInt(now.Unix(), 10)
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write([]byte(ts + ":" + string(payload)))
		sig := fmt.Sprintf("ts=%s;h1=%s", ts, hex.EncodeToString(mac.Sum(nil)))

		policy := ingressEndpointPolicy{
			provider:              providerPaddle,
			hmacSecrets:           []string{secret, prevSecret},
			timestampToleranceSec: 300,
		}
		h := http.Header{}
		h.Set("Paddle-Signature", sig)
		if res := verifyProviderRequestSignature(policy, h, payload, now); !res.Valid {
			t.Fatalf("expected valid Paddle signature, got %+v", res)
		}

		// Rotation grace window
		prevMac := hmac.New(sha256.New, []byte(prevSecret))
		prevMac.Write([]byte(ts + ":" + string(payload)))
		h.Set("Paddle-Signature", fmt.Sprintf("ts=%s;h1=%s", ts, hex.EncodeToString(prevMac.Sum(nil))))
		if res := verifyProviderRequestSignature(policy, h, payload, now); !res.Valid {
			t.Fatalf("expected rotated Paddle key to pass, got %+v", res)
		}

		// Expired timestamp
		oldTS := strconv.FormatInt(now.Unix()-600, 10)
		oldMac := hmac.New(sha256.New, []byte(secret))
		oldMac.Write([]byte(oldTS + ":" + string(payload)))
		h.Set("Paddle-Signature", fmt.Sprintf("ts=%s;h1=%s", oldTS, hex.EncodeToString(oldMac.Sum(nil))))
		if res := verifyProviderRequestSignature(policy, h, payload, now); res.Valid || res.Reason != "signature_timestamp_expired" {
			t.Fatalf("expected expired Paddle timestamp rejection, got %+v", res)
		}
	})

	t.Run("twitch eventsub sha256 signature and RFC3339 replay protection", func(t *testing.T) {
		msgID := "e76c6bd4-55c9-4987-8304-da1588d8988b"
		tsRFC3339 := now.Format(time.RFC3339Nano)
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write([]byte(msgID + tsRFC3339 + string(payload)))

		policy := ingressEndpointPolicy{
			provider:              providerTwitch,
			hmacSecrets:           []string{secret},
			timestampToleranceSec: 300,
		}
		h := http.Header{}
		h.Set("Twitch-Eventsub-Message-Id", msgID)
		h.Set("Twitch-Eventsub-Message-Timestamp", tsRFC3339)
		h.Set("Twitch-Eventsub-Message-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
		if res := verifyProviderRequestSignature(policy, h, payload, now); !res.Valid {
			t.Fatalf("expected valid Twitch EventSub signature, got %+v", res)
		}

		// Expired RFC3339 timestamp
		oldTS := now.Add(-15 * time.Minute).Format(time.RFC3339)
		h.Set("Twitch-Eventsub-Message-Timestamp", oldTS)
		if res := verifyProviderRequestSignature(policy, h, payload, now); res.Valid || res.Reason != "signature_timestamp_expired" {
			t.Fatalf("expected expired Twitch timestamp rejection, got %+v", res)
		}
	})

	t.Run("gitlab constant-time token verification", func(t *testing.T) {
		policy := ingressEndpointPolicy{
			provider:    providerGitLab,
			hmacSecrets: []string{secret, prevSecret},
		}
		h := http.Header{}
		h.Set("X-Gitlab-Token", secret)
		if res := verifyProviderRequestSignature(policy, h, payload, now); !res.Valid {
			t.Fatalf("expected valid GitLab token, got %+v", res)
		}
		h.Set("X-Gitlab-Token", prevSecret)
		if res := verifyProviderRequestSignature(policy, h, payload, now); !res.Valid {
			t.Fatalf("expected previous GitLab token to pass, got %+v", res)
		}
		h.Set("X-Gitlab-Token", "wrong-token")
		if res := verifyProviderRequestSignature(policy, h, payload, now); res.Valid || res.Reason != "signature_invalid" {
			t.Fatalf("expected invalid GitLab token rejection, got %+v", res)
		}
	})

	t.Run("sentry hmac-sha256 signature", func(t *testing.T) {
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write(payload)
		policy := ingressEndpointPolicy{
			provider:    providerSentry,
			hmacSecrets: []string{secret},
		}
		h := http.Header{}
		h.Set("Sentry-Hook-Signature", hex.EncodeToString(mac.Sum(nil)))
		if res := verifyProviderRequestSignature(policy, h, payload, now); !res.Valid {
			t.Fatalf("expected valid Sentry signature, got %+v", res)
		}
	})
}
