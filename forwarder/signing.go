package main

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

type outboundSigningCacheEntry struct {
	secret    string
	expiresAt time.Time
}

var (
	outboundSigningCacheMu     sync.RWMutex
	outboundSigningCache       = map[string]outboundSigningCacheEntry{}
	outboundSigningCacheLastGC time.Time
)

func decodeStandardWebhookSigningKey(secret string) ([]byte, error) {
	trimmed := trimASCIISpaceFwd(secret)
	if trimmed == "" {
		return nil, errors.New("empty outbound signing secret")
	}
	if strings.HasPrefix(trimmed, "whsec_") {
		encoded := trimmed[len("whsec_"):]
		decoded, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil {
			decoded, err = base64.RawStdEncoding.DecodeString(encoded)
			if err != nil {
				return nil, fmt.Errorf("invalid base64 whsec_ outbound secret: %w", err)
			}
		}
		if len(decoded) == 0 {
			return nil, errors.New("empty decoded outbound signing secret")
		}
		return decoded, nil
	}
	return []byte(trimmed), nil
}

func decryptOutboundSigningSecret(ciphertextWithTag []byte, nonce []byte, version string) (string, error) {
	if len(ciphertextWithTag) == 0 && len(nonce) == 0 {
		return "", nil
	}
	if len(encryptionKey) == 0 {
		return "", errEncryptionKeyMissing
	}
	if version != "" && version != encryptionVersion {
		return "", fmt.Errorf("unsupported outbound signing secret encryption version: %s", version)
	}
	if len(nonce) != aesGCMNonceSize {
		return "", fmt.Errorf("invalid outbound secret nonce length: %d", len(nonce))
	}
	if len(ciphertextWithTag) < aesGCMTagSize {
		return "", errors.New("invalid outbound secret ciphertext length")
	}
	gcm, err := getForwarderAESGCM()
	if err != nil {
		return "", err
	}
	plaintext, err := gcm.Open(nil, nonce, ciphertextWithTag, nil)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(plaintext)), nil
}

func loadOutboundSigningKey(ctx context.Context, endpointID string) string {
	id := strings.TrimSpace(endpointID)
	if id == "" || db == nil {
		return ""
	}

	now := time.Now().UTC()
	if endpointCacheTTL > 0 && endpointCacheMaxEntries > 0 {
		outboundSigningCacheMu.RLock()
		cached, ok := outboundSigningCache[id]
		outboundSigningCacheMu.RUnlock()
		if ok && now.Before(cached.expiresAt) {
			return cached.secret
		}
	}

	var encrypted []byte
	var nonce []byte
	var version string
	err := db.QueryRowContext(ctx, `
		SELECT
			outbound_signing_secret_encrypted,
			outbound_signing_secret_nonce,
			COALESCE(outbound_signing_secret_encryption_version, '')
		FROM endpoints
		WHERE id = $1::uuid
	`, id).Scan(&encrypted, &nonce, &version)
	if err != nil {
		if !errors.Is(err, sql.ErrNoRows) {
			slog.Warn("Failed to load outbound signing secret; delivering unsigned", "endpoint_id", id, "error", err)
		}
		return ""
	}

	secret, decErr := decryptOutboundSigningSecret(encrypted, nonce, version)
	if decErr != nil {
		slog.Warn("Failed to decrypt outbound signing secret; delivering unsigned", "endpoint_id", id, "error", decErr)
		return ""
	}

	if endpointCacheTTL > 0 && endpointCacheMaxEntries > 0 {
		outboundSigningCacheMu.Lock()
		if now.Sub(outboundSigningCacheLastGC) >= time.Minute || len(outboundSigningCache) >= endpointCacheMaxEntries {
			for key, entry := range outboundSigningCache {
				if now.After(entry.expiresAt) {
					delete(outboundSigningCache, key)
				}
			}
			outboundSigningCacheLastGC = now
		}
		if len(outboundSigningCache) < endpointCacheMaxEntries {
			outboundSigningCache[id] = outboundSigningCacheEntry{
				secret:    secret,
				expiresAt: now.Add(endpointCacheTTL),
			}
		}
		outboundSigningCacheMu.Unlock()
	}

	return secret
}

// signStandardWebhook produces the Standard Webhooks v1.0 signature value
// (`v1,<base64(HMAC-SHA256(key, "<id>.<timestamp>.<payload>"))>`) and a
// convenience hex SHA-256 HMAC over the raw payload.
func signStandardWebhook(secret string, webhookID string, timestampUnix int64, payload []byte) (standardSig string, hexSig string, err error) {
	var tsBuf [24]byte
	tsStr := string(strconv.AppendInt(tsBuf[:0], timestampUnix, 10))
	return signStandardWebhookFast(secret, webhookID, tsStr, payload)
}

// ensureW3CTraceparent preserves an existing valid W3C traceparent header
// (generating a fresh child span ID) or creates a new 00-<trace>-<span>-01 trace.
func ensureW3CTraceparent(req *http.Request) {
	if req == nil {
		return
	}
	existing := strings.TrimSpace(req.Header.Get("Traceparent"))
	var spanBytes [8]byte
	_, _ = rand.Read(spanBytes[:])
	spanHex := hex.EncodeToString(spanBytes[:])

	if parts := strings.Split(existing, "-"); len(parts) == 4 && len(parts[1]) == 32 && len(parts[2]) == 16 {
		flags := parts[3]
		if len(flags) != 2 {
			flags = "01"
		}
		req.Header["Traceparent"] = []string{"00-" + strings.ToLower(parts[1]) + "-" + spanHex + "-" + strings.ToLower(flags)}
		return
	}
	var traceBytes [16]byte
	_, _ = rand.Read(traceBytes[:])
	req.Header["Traceparent"] = []string{"00-" + hex.EncodeToString(traceBytes[:]) + "-" + spanHex + "-01"}
}

// applyOutboundSigningHeaders attaches Standard Webhooks v1.0 headers
// (webhook-id, webhook-timestamp, webhook-signature), W3C traceparent,
// and X-HookGuard-Signature-256 onto outbound requests.
func applyOutboundSigningHeaders(req *http.Request, deliveryID string, eventID string, payload []byte, secret string, now time.Time) {
	ensureW3CTraceparent(req)
	if trimmedEventID := trimASCIISpaceFwd(eventID); trimmedEventID != "" {
		req.Header["X-Hookguard-Event"] = []string{trimmedEventID}
	}
	trimmedSecret := trimASCIISpaceFwd(secret)
	if trimmedSecret == "" {
		return
	}

	msgID := "msg_" + trimASCIISpaceFwd(deliveryID)
	ts := now.UTC().Unix()
	tsStr := strconv.FormatInt(ts, 10)
	standardSig, hexSig, err := signStandardWebhookFast(trimmedSecret, msgID, tsStr, payload)
	if err != nil {
		slog.Warn("Skipping outbound Standard Webhooks signature due to invalid key", "delivery_id", deliveryID, "error", err)
		return
	}

	req.Header["Webhook-Id"] = []string{msgID}
	req.Header["Webhook-Timestamp"] = []string{tsStr}
	req.Header["Webhook-Signature"] = []string{standardSig}
	req.Header["X-Hookguard-Signature-256"] = []string{hexSig}
}
