package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	maxIdempotencyKeyLen       = 128
	maxJSONIdempotencyScanSize = 256 * 1024
	maxDedupeWindowSec         = 86400
	dedupeCacheMaxEntries      = 100000
)

type dedupeCacheEntry struct {
	eventID   string
	createdAt time.Time
}

var (
	dedupeCacheMu     sync.Mutex
	dedupeCache       = map[string]dedupeCacheEntry{}
	dedupeCacheLastGC time.Time
)

var findDeduplicatedEventIDFn = findDeduplicatedEventID

func sanitizeIdempotencyKey(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(trimmed))
	for i := 0; i < len(trimmed) && b.Len() < maxIdempotencyKeyLen; i++ {
		ch := trimmed[i]
		if ch >= 0x21 && ch <= 0x7E {
			b.WriteByte(ch)
		}
	}
	return b.String()
}

func extractJSONTopLevelID(body []byte) string {
	if len(body) == 0 || len(body) > maxJSONIdempotencyScanSize {
		return ""
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return ""
	}
	var envelope struct {
		ID      any `json:"id"`
		EventID any `json:"event_id"`
	}
	if err := json.Unmarshal(trimmed, &envelope); err != nil {
		return ""
	}
	for _, candidate := range []any{envelope.EventID, envelope.ID} {
		switch v := candidate.(type) {
		case string:
			if clean := sanitizeIdempotencyKey(v); clean != "" {
				return clean
			}
		case float64:
			if v != 0 {
				if clean := sanitizeIdempotencyKey(fmt.Sprintf("%.0f", v)); clean != "" {
					return clean
				}
			}
		}
	}
	return ""
}

// extractIdempotencyKey derives a deterministic deduplication key for an
// inbound webhook using explicit idempotency headers, provider delivery IDs,
// JSON envelope IDs, or a truncated SHA-256 payload hash fallback.
func extractIdempotencyKey(provider string, headers http.Header, body []byte) string {
	if key := sanitizeIdempotencyKey(headers.Get("Idempotency-Key")); key != "" {
		return key
	}
	if key := sanitizeIdempotencyKey(headers.Get("X-HookGuard-Idempotency-Key")); key != "" {
		return key
	}

	switch normalizeIngressProvider(provider) {
	case providerStandardWebhooks:
		if key := sanitizeIdempotencyKey(headers.Get("webhook-id")); key != "" {
			return key
		}
	case providerGitHub:
		if key := sanitizeIdempotencyKey(headers.Get("X-GitHub-Delivery")); key != "" {
			return key
		}
	case providerShopify:
		if key := sanitizeIdempotencyKey(headers.Get("X-Shopify-Webhook-Id")); key != "" {
			return key
		}
	case providerLinear:
		if key := sanitizeIdempotencyKey(headers.Get("Linear-Delivery")); key != "" {
			return key
		}
	case providerTwitch:
		if key := sanitizeIdempotencyKey(headers.Get("Twitch-Eventsub-Message-Id")); key != "" {
			return key
		}
	case providerGitLab:
		if key := sanitizeIdempotencyKey(headers.Get("X-Gitlab-Event-UUID")); key != "" {
			return key
		}
	case providerSentry:
		if key := sanitizeIdempotencyKey(headers.Get("Request-ID")); key != "" {
			return key
		}
	}

	if jsonID := extractJSONTopLevelID(body); jsonID != "" {
		return jsonID
	}

	sum := sha256.Sum256(body)
	return "sha256:" + hex.EncodeToString(sum[:16])
}

func dedupeCacheKey(endpointID string, idempotencyKey string) string {
	return endpointID + "\x00" + idempotencyKey
}

func recordDeduplicatedEventCache(endpointID string, idempotencyKey string, eventID string, createdAt time.Time) {
	if endpointID == "" || idempotencyKey == "" || eventID == "" {
		return
	}
	now := time.Now().UTC()
	if createdAt.IsZero() {
		createdAt = now
	}
	dedupeCacheMu.Lock()
	defer dedupeCacheMu.Unlock()

	if now.Sub(dedupeCacheLastGC) >= time.Minute || len(dedupeCache) >= dedupeCacheMaxEntries {
		cutoff := now.Add(-time.Duration(maxDedupeWindowSec) * time.Second)
		for k, entry := range dedupeCache {
			if entry.createdAt.Before(cutoff) {
				delete(dedupeCache, k)
			}
		}
		if len(dedupeCache) >= dedupeCacheMaxEntries {
			dedupeCache = make(map[string]dedupeCacheEntry, dedupeCacheMaxEntries/4)
		}
		dedupeCacheLastGC = now
	}
	dedupeCache[dedupeCacheKey(endpointID, idempotencyKey)] = dedupeCacheEntry{
		eventID:   eventID,
		createdAt: createdAt.UTC(),
	}
}

func findDeduplicatedEventID(ctx context.Context, endpointID string, idempotencyKey string, since time.Time) (string, bool, error) {
	endpointID = strings.TrimSpace(endpointID)
	idempotencyKey = sanitizeIdempotencyKey(idempotencyKey)
	if endpointID == "" || idempotencyKey == "" {
		return "", false, nil
	}

	cacheKey := dedupeCacheKey(endpointID, idempotencyKey)
	dedupeCacheMu.Lock()
	if entry, ok := dedupeCache[cacheKey]; ok {
		if !entry.createdAt.Before(since) && entry.eventID != "" {
			dedupeCacheMu.Unlock()
			return entry.eventID, true, nil
		}
	}
	dedupeCacheMu.Unlock()

	if dbClient == nil {
		return "", false, nil
	}

	lookupTimeout := endpointLookupTimeout
	if lookupTimeout < 50*time.Millisecond {
		lookupTimeout = 50 * time.Millisecond
	}
	lookupCtx, cancel := context.WithTimeout(ctx, lookupTimeout)
	defer cancel()

	var existingID string
	var createdAt time.Time
	err := dbClient.QueryRowContext(lookupCtx, `
		SELECT id::text, created_at
		FROM events
		WHERE endpoint_id = $1::uuid
		  AND idempotency_key = $2
		  AND created_at >= $3
		ORDER BY created_at DESC
		LIMIT 1
	`, endpointID, idempotencyKey, since.UTC()).Scan(&existingID, &createdAt)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", false, nil
		}
		return "", false, err
	}

	recordDeduplicatedEventCache(endpointID, idempotencyKey, existingID, createdAt)
	return existingID, true, nil
}
