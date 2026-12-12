package main

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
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
	outboundSigningCacheMu     sync.Mutex
	outboundSigningCache       = map[string]outboundSigningCacheEntry{}
	outboundSigningCacheLastGC time.Time
)

func decodeStandardWebhookSigningKey(secret string) ([]byte, error) {
	trimmed := strings.TrimSpace(secret)
	if trimmed == "" {
		return nil, errors.New("empty outbound signing secret")
	}
	if strings.HasPrefix(trimmed, "whsec_") {
		encoded := strings.TrimPrefix(trimmed, "whsec_")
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
	block, err := aes.NewCipher(encryptionKey)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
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
		outboundSigningCacheMu.Lock()
		if cached, ok := outboundSigningCache[id]; ok {
			if now.Before(cached.expiresAt) {
				outboundSigningCacheMu.Unlock()
				return cached.secret
			}
			delete(outboundSigningCache, id)
		}
		outboundSigningCacheMu.Unlock()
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
	key, err := decodeStandardWebhookSigningKey(secret)
	if err != nil {
		return "", "", err
	}
	tsStr := strconv.FormatInt(timestampUnix, 10)
	signedContent := make([]byte, 0, len(webhookID)+1+len(tsStr)+1+len(payload))
	signedContent = append(signedContent, webhookID...)
	signedContent = append(signedContent, '.')
	signedContent = append(signedContent, tsStr...)
	signedContent = append(signedContent, '.')
	signedContent = append(signedContent, payload...)

	mac := hmac.New(sha256.New, key)
	mac.Write(signedContent)
	standardSig = "v1," + base64.StdEncoding.EncodeToString(mac.Sum(nil))

	rawMac := hmac.New(sha256.New, key)
	rawMac.Write(payload)
	hexSig = "sha256=" + hex.EncodeToString(rawMac.Sum(nil))

	return standardSig, hexSig, nil
}

// applyOutboundSigningHeaders attaches Standard Webhooks v1.0 headers
// (webhook-id, webhook-timestamp, webhook-signature) and X-HookGuard-Signature-256
// onto outbound requests when an endpoint signing secret is configured.
func applyOutboundSigningHeaders(req *http.Request, deliveryID string, eventID string, payload []byte, secret string, now time.Time) {
	if strings.TrimSpace(eventID) != "" {
		req.Header.Set("X-HookGuard-Event", eventID)
	}
	trimmedSecret := strings.TrimSpace(secret)
	if trimmedSecret == "" {
		return
	}

	msgID := "msg_" + strings.TrimSpace(deliveryID)
	ts := now.UTC().Unix()
	standardSig, hexSig, err := signStandardWebhook(trimmedSecret, msgID, ts, payload)
	if err != nil {
		slog.Warn("Skipping outbound Standard Webhooks signature due to invalid key", "delivery_id", deliveryID, "error", err)
		return
	}

	req.Header.Set("webhook-id", msgID)
	req.Header.Set("webhook-timestamp", strconv.FormatInt(ts, 10))
	req.Header.Set("webhook-signature", standardSig)
	req.Header.Set("X-HookGuard-Signature-256", hexSig)
}
