package hookguard

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

var (
	ErrMissingHeaders    = errors.New("hookguard: missing Standard Webhooks headers (webhook-id, webhook-timestamp, webhook-signature)")
	ErrInvalidTimestamp  = errors.New("hookguard: invalid webhook-timestamp header")
	ErrTimestampExpired  = errors.New("hookguard: webhook timestamp outside tolerance window")
	ErrInvalidSignature  = errors.New("hookguard: webhook signature verification failed")
	ErrInvalidSecret     = errors.New("hookguard: invalid signing secret")
)

const DefaultTolerance = 5 * time.Minute

type VerifiedWebhook struct {
	WebhookID string
	Timestamp time.Time
}

func decodeSecret(secret string) ([]byte, error) {
	trimmed := strings.TrimSpace(secret)
	if trimmed == "" {
		return nil, ErrInvalidSecret
	}
	if strings.HasPrefix(trimmed, "whsec_") {
		encoded := strings.TrimPrefix(trimmed, "whsec_")
		raw, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil {
			raw, err = base64.RawStdEncoding.DecodeString(encoded)
			if err != nil {
				return nil, fmt.Errorf("%w: %v", ErrInvalidSecret, err)
			}
		}
		if len(raw) == 0 {
			return nil, ErrInvalidSecret
		}
		return raw, nil
	}
	return []byte(trimmed), nil
}

// SignStandardWebhook generates Standard Webhooks v1.0 headers for payload.
func SignStandardWebhook(payload []byte, secret string, webhookID string, now time.Time) (http.Header, error) {
	key, err := decodeSecret(secret)
	if err != nil {
		return nil, err
	}
	ts := strconv.FormatInt(now.UTC().Unix(), 10)
	signed := make([]byte, 0, len(webhookID)+1+len(ts)+1+len(payload))
	signed = append(signed, webhookID...)
	signed = append(signed, '.')
	signed = append(signed, ts...)
	signed = append(signed, '.')
	signed = append(signed, payload...)

	mac := hmac.New(sha256.New, key)
	mac.Write(signed)
	sig := "v1," + base64.StdEncoding.EncodeToString(mac.Sum(nil))

	h := http.Header{}
	h.Set("webhook-id", webhookID)
	h.Set("webhook-timestamp", ts)
	h.Set("webhook-signature", sig)
	return h, nil
}

// VerifyStandardWebhook verifies HookGuard outbound Standard Webhooks v1.0 headers
// against one or more secrets (enabling zero-downtime key rotation).
func VerifyStandardWebhook(payload []byte, headers http.Header, secrets []string, now time.Time, tolerance time.Duration) (VerifiedWebhook, error) {
	webhookID := strings.TrimSpace(headers.Get("webhook-id"))
	tsRaw := strings.TrimSpace(headers.Get("webhook-timestamp"))
	sigHeader := strings.TrimSpace(headers.Get("webhook-signature"))
	if webhookID == "" || tsRaw == "" || sigHeader == "" {
		return VerifiedWebhook{}, ErrMissingHeaders
	}

	tsUnix, err := strconv.ParseInt(tsRaw, 10, 64)
	if err != nil || tsUnix <= 0 {
		return VerifiedWebhook{}, ErrInvalidTimestamp
	}
	if tolerance <= 0 {
		tolerance = DefaultTolerance
	}
	tsTime := time.Unix(tsUnix, 0).UTC()
	diff := now.UTC().Sub(tsTime)
	if diff < 0 {
		diff = -diff
	}
	if diff > tolerance {
		return VerifiedWebhook{}, ErrTimestampExpired
	}

	var candidates [][]byte
	for _, tok := range strings.Fields(sigHeader) {
		parts := strings.SplitN(tok, ",", 2)
		if len(parts) != 2 || parts[0] != "v1" {
			continue
		}
		decoded, decErr := base64.StdEncoding.DecodeString(parts[1])
		if decErr != nil {
			decoded, decErr = base64.RawStdEncoding.DecodeString(parts[1])
		}
		if decErr == nil && len(decoded) == sha256.Size {
			candidates = append(candidates, decoded)
		}
	}
	if len(candidates) == 0 {
		return VerifiedWebhook{}, ErrInvalidSignature
	}

	signed := make([]byte, 0, len(webhookID)+1+len(tsRaw)+1+len(payload))
	signed = append(signed, webhookID...)
	signed = append(signed, '.')
	signed = append(signed, tsRaw...)
	signed = append(signed, '.')
	signed = append(signed, payload...)

	for _, sec := range secrets {
		key, keyErr := decodeSecret(sec)
		if keyErr != nil {
			continue
		}
		mac := hmac.New(sha256.New, key)
		mac.Write(signed)
		expected := mac.Sum(nil)
		for _, candidate := range candidates {
			if hmac.Equal(candidate, expected) {
				return VerifiedWebhook{WebhookID: webhookID, Timestamp: tsTime}, nil
			}
		}
	}
	return VerifiedWebhook{}, ErrInvalidSignature
}

// VerifyMiddleware returns an http.Handler middleware that validates HookGuard
// Standard Webhooks signatures and restores r.Body for downstream handlers.
func VerifyMiddleware(secrets []string, tolerance time.Duration, maxBodyBytes int64) func(http.Handler) http.Handler {
	if maxBodyBytes <= 0 {
		maxBodyBytes = 2 * 1024 * 1024
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, err := io.ReadAll(io.LimitReader(r.Body, maxBodyBytes+1))
			if err != nil {
				http.Error(w, "failed to read body", http.StatusBadRequest)
				return
			}
			if int64(len(body)) > maxBodyBytes {
				http.Error(w, "payload too large", http.StatusRequestEntityTooLarge)
				return
			}
			if _, err := VerifyStandardWebhook(body, r.Header, secrets, time.Now().UTC(), tolerance); err != nil {
				http.Error(w, err.Error(), http.StatusUnauthorized)
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
			next.ServeHTTP(w, r)
		})
	}
}
