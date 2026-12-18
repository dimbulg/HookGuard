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
	"sync"
	"time"
)

const (
	maxIdempotencyKeyLen       = 128
	maxJSONIdempotencyScanSize = 256 * 1024
	maxDedupeWindowSec         = 86400
	dedupeCacheMaxEntries      = 100000
	dedupeCacheShards          = 64
	dedupeCacheShardMask       = dedupeCacheShards - 1
)

type dedupeCacheEntry struct {
	eventID   string
	createdAt time.Time
}

type dedupeCacheShard struct {
	mu     sync.RWMutex
	items  map[string]dedupeCacheEntry
	lastGC time.Time
}

var dedupeShards [dedupeCacheShards]dedupeCacheShard

func init() {
	for i := range dedupeShards {
		dedupeShards[i].items = make(map[string]dedupeCacheEntry, 64)
	}
}

var findDeduplicatedEventIDFn = findDeduplicatedEventID

func sanitizeIdempotencyKey(raw string) string {
	trimmed := trimASCIISpace(raw)
	if trimmed == "" {
		return ""
	}
	// Fast path: return trimmed directly with 0 allocations when clean ASCII.
	limit := len(trimmed)
	if limit > maxIdempotencyKeyLen {
		limit = maxIdempotencyKeyLen
	}
	clean := true
	for i := 0; i < limit; i++ {
		ch := trimmed[i]
		if ch < 0x21 || ch > 0x7E {
			clean = false
			break
		}
	}
	if clean {
		return trimmed[:limit]
	}

	var buf [maxIdempotencyKeyLen]byte
	n := 0
	for i := 0; i < len(trimmed) && n < maxIdempotencyKeyLen; i++ {
		ch := trimmed[i]
		if ch >= 0x21 && ch <= 0x7E {
			buf[n] = ch
			n++
		}
	}
	if n == 0 {
		return ""
	}
	return string(buf[:n])
}

func skipJSONWhitespace(b []byte, i int) int {
	for i < len(b) {
		switch b[i] {
		case ' ', '\t', '\r', '\n':
			i++
		default:
			return i
		}
	}
	return i
}

func scanJSONStringToken(b []byte, i int) (start, end, next int, hasEscape bool, ok bool) {
	if i >= len(b) || b[i] != '"' {
		return 0, 0, i, false, false
	}
	i++
	start = i
	for i < len(b) {
		ch := b[i]
		if ch == '"' {
			return start, i, i + 1, hasEscape, true
		}
		if ch == '\\' {
			hasEscape = true
			i += 2
			continue
		}
		if ch < 0x20 {
			return 0, 0, i, false, false
		}
		i++
	}
	return 0, 0, i, false, false
}

func skipJSONValueToken(b []byte, i int) (int, bool) {
	i = skipJSONWhitespace(b, i)
	if i >= len(b) {
		return i, false
	}
	switch b[i] {
	case '"':
		_, _, next, _, ok := scanJSONStringToken(b, i)
		return next, ok
	case '{', '[':
		depth := 0
		inString := false
		for i < len(b) {
			ch := b[i]
			if inString {
				if ch == '\\' {
					i += 2
					continue
				}
				if ch == '"' {
					inString = false
				}
				i++
				continue
			}
			switch ch {
			case '"':
				inString = true
			case '{', '[':
				depth++
			case '}', ']':
				depth--
				if depth == 0 {
					return i + 1, true
				}
			}
			i++
		}
		return i, false
	default:
		for i < len(b) {
			switch b[i] {
			case ',', '}', ']', ' ', '\t', '\r', '\n':
				return i, true
			}
			i++
		}
		return i, true
	}
}

// extractJSONTopLevelID extracts top-level "event_id" (preferred) or "id"
// using a single-pass byte-level JSON scanner without reflection or map allocs.
// Falls back to encoding/json only when a matched string contains escape sequences.
func extractJSONTopLevelID(body []byte) string {
	if len(body) == 0 || len(body) > maxJSONIdempotencyScanSize {
		return ""
	}
	i := skipJSONWhitespace(body, 0)
	if i >= len(body) || body[i] != '{' {
		return ""
	}
	i++

	var idFallback []byte
	var idFallbackNeedsUnescape bool

	for {
		i = skipJSONWhitespace(body, i)
		if i >= len(body) {
			return ""
		}
		if body[i] == '}' {
			break
		}
		kStart, kEnd, next, kEsc, ok := scanJSONStringToken(body, i)
		if !ok {
			return extractJSONTopLevelIDSlow(body)
		}
		i = skipJSONWhitespace(body, next)
		if i >= len(body) || body[i] != ':' {
			return extractJSONTopLevelIDSlow(body)
		}
		i = skipJSONWhitespace(body, i+1)
		if i >= len(body) {
			return ""
		}

		isEventID := !kEsc && kEnd-kStart == 8 && string(body[kStart:kEnd]) == "event_id"
		isID := !kEsc && kEnd-kStart == 2 && body[kStart] == 'i' && body[kStart+1] == 'd'

		if isEventID || isID {
			if body[i] == '"' {
				vStart, vEnd, vNext, vEsc, vOK := scanJSONStringToken(body, i)
				if !vOK {
					return extractJSONTopLevelIDSlow(body)
				}
				i = vNext
				if vEnd > vStart {
					if isEventID {
						if vEsc {
							return extractJSONTopLevelIDSlow(body)
						}
						if clean := sanitizeIdempotencyKeyBytes(body[vStart:vEnd]); clean != "" {
							return clean
						}
					} else if len(idFallback) == 0 {
						idFallback = body[vStart:vEnd]
						idFallbackNeedsUnescape = vEsc
					}
				}
			} else if (body[i] >= '0' && body[i] <= '9') || body[i] == '-' {
				vStart := i
				for i < len(body) && ((body[i] >= '0' && body[i] <= '9') || body[i] == '-' || body[i] == '+' || body[i] == '.' || body[i] == 'e' || body[i] == 'E') {
					i++
				}
				numSlice := body[vStart:i]
				if len(numSlice) > 0 && !(len(numSlice) == 1 && numSlice[0] == '0') {
					if isEventID {
						if clean := sanitizeIdempotencyKeyBytes(numSlice); clean != "" {
							return clean
						}
					} else if len(idFallback) == 0 {
						idFallback = numSlice
					}
				}
			} else {
				vNext, vOK := skipJSONValueToken(body, i)
				if !vOK {
					return ""
				}
				i = vNext
			}
		} else {
			vNext, vOK := skipJSONValueToken(body, i)
			if !vOK {
				return ""
			}
			i = vNext
		}

		i = skipJSONWhitespace(body, i)
		if i >= len(body) {
			break
		}
		if body[i] == ',' {
			i++
			continue
		}
		if body[i] == '}' {
			break
		}
		return extractJSONTopLevelIDSlow(body)
	}

	if len(idFallback) > 0 {
		if idFallbackNeedsUnescape {
			return extractJSONTopLevelIDSlow(body)
		}
		return sanitizeIdempotencyKeyBytes(idFallback)
	}
	return ""
}

func sanitizeIdempotencyKeyBytes(raw []byte) string {
	start := 0
	for start < len(raw) && (raw[start] == ' ' || raw[start] == '\t' || raw[start] == '\r' || raw[start] == '\n') {
		start++
	}
	end := len(raw)
	for end > start && (raw[end-1] == ' ' || raw[end-1] == '\t' || raw[end-1] == '\r' || raw[end-1] == '\n') {
		end--
	}
	trimmed := raw[start:end]
	if len(trimmed) == 0 {
		return ""
	}
	limit := len(trimmed)
	if limit > maxIdempotencyKeyLen {
		limit = maxIdempotencyKeyLen
	}
	clean := true
	for i := 0; i < limit; i++ {
		ch := trimmed[i]
		if ch < 0x21 || ch > 0x7E {
			clean = false
			break
		}
	}
	if clean {
		return string(trimmed[:limit])
	}
	var buf [maxIdempotencyKeyLen]byte
	n := 0
	for i := 0; i < len(trimmed) && n < maxIdempotencyKeyLen; i++ {
		ch := trimmed[i]
		if ch >= 0x21 && ch <= 0x7E {
			buf[n] = ch
			n++
		}
	}
	if n == 0 {
		return ""
	}
	return string(buf[:n])
}

func extractJSONTopLevelIDSlow(body []byte) string {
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
	if len(headers) > 0 {
		if key := sanitizeIdempotencyKey(getHeaderCanonical(headers, "Idempotency-Key")); key != "" {
			return key
		}
		if key := sanitizeIdempotencyKey(getHeaderCanonical(headers, "X-Hookguard-Idempotency-Key")); key != "" {
			return key
		}

		switch normalizeIngressProvider(provider) {
		case providerStandardWebhooks:
			if key := sanitizeIdempotencyKey(getHeaderCanonical(headers, "Webhook-Id")); key != "" {
				return key
			}
		case providerGitHub:
			if key := sanitizeIdempotencyKey(getHeaderCanonical(headers, "X-Github-Delivery")); key != "" {
				return key
			}
		case providerShopify:
			if key := sanitizeIdempotencyKey(getHeaderCanonical(headers, "X-Shopify-Webhook-Id")); key != "" {
				return key
			}
		case providerLinear:
			if key := sanitizeIdempotencyKey(getHeaderCanonical(headers, "Linear-Delivery")); key != "" {
				return key
			}
		case providerTwitch:
			if key := sanitizeIdempotencyKey(getHeaderCanonical(headers, "Twitch-Eventsub-Message-Id")); key != "" {
				return key
			}
		case providerGitLab:
			if key := sanitizeIdempotencyKey(getHeaderCanonical(headers, "X-Gitlab-Event-Uuid")); key != "" {
				return key
			}
		case providerSentry:
			if key := sanitizeIdempotencyKey(getHeaderCanonical(headers, "Request-Id")); key != "" {
				return key
			}
		}
	}

	if jsonID := extractJSONTopLevelID(body); jsonID != "" {
		return jsonID
	}

	sum := sha256.Sum256(body)
	var out [7 + 32]byte
	copy(out[:7], "sha256:")
	hex.Encode(out[7:], sum[:16])
	return string(out[:])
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
	cacheKey := dedupeCacheKey(endpointID, idempotencyKey)
	shard := &dedupeShards[fnv1aShardIndex(cacheKey, dedupeCacheShardMask)]
	perShardMax := dedupeCacheMaxEntries / dedupeCacheShards

	shard.mu.Lock()
	if now.Sub(shard.lastGC) >= time.Minute || len(shard.items) >= perShardMax {
		cutoff := now.Add(-time.Duration(maxDedupeWindowSec) * time.Second)
		for k, entry := range shard.items {
			if entry.createdAt.Before(cutoff) {
				delete(shard.items, k)
			}
		}
		if len(shard.items) >= perShardMax {
			shard.items = make(map[string]dedupeCacheEntry, perShardMax/4)
		}
		shard.lastGC = now
	}
	shard.items[cacheKey] = dedupeCacheEntry{
		eventID:   eventID,
		createdAt: createdAt.UTC(),
	}
	shard.mu.Unlock()
}

func findDeduplicatedEventID(ctx context.Context, endpointID string, idempotencyKey string, since time.Time) (string, bool, error) {
	endpointID = trimASCIISpace(endpointID)
	idempotencyKey = sanitizeIdempotencyKey(idempotencyKey)
	if endpointID == "" || idempotencyKey == "" {
		return "", false, nil
	}

	cacheKey := dedupeCacheKey(endpointID, idempotencyKey)
	shard := &dedupeShards[fnv1aShardIndex(cacheKey, dedupeCacheShardMask)]

	shard.mu.RLock()
	if entry, ok := shard.items[cacheKey]; ok {
		if !entry.createdAt.Before(since) && entry.eventID != "" {
			shard.mu.RUnlock()
			return entry.eventID, true, nil
		}
	}
	shard.mu.RUnlock()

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
