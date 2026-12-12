package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	maxFilterJSONPayloadBytes = 512 * 1024
	minDeliveryTimeoutMs      = 500
	maxDeliveryTimeoutMs      = 30000
)

type EndpointFilterCondition struct {
	Path  string `json:"path"`
	Op    string `json:"op"`
	Value any    `json:"value,omitempty"`
}

type EndpointFilterRules struct {
	MatchMode  string                    `json:"match_mode,omitempty"`
	EventTypes []string                  `json:"event_types,omitempty"`
	Conditions []EndpointFilterCondition `json:"conditions,omitempty"`
}

type endpointDeliveryPolicy struct {
	FilterRules       *EndpointFilterRules
	DeliveryTimeoutMs int
	CustomHeaders     map[string]string
}

type deliveryPolicyCacheEntry struct {
	policy    endpointDeliveryPolicy
	expiresAt time.Time
}

var (
	deliveryPolicyCacheMu     sync.Mutex
	deliveryPolicyCache       = map[string]deliveryPolicyCacheEntry{}
	deliveryPolicyCacheLastGC time.Time
)

func matchWildcardFold(pattern, value string) bool {
	p := strings.ToLower(strings.TrimSpace(pattern))
	v := strings.ToLower(strings.TrimSpace(value))
	if p == "*" {
		return true
	}
	pi, vi := 0, 0
	starIdx, matchIdx := -1, 0
	for vi < len(v) {
		if pi < len(p) && p[pi] == v[vi] {
			pi++
			vi++
		} else if pi < len(p) && p[pi] == '*' {
			starIdx = pi
			matchIdx = vi
			pi++
		} else if starIdx != -1 {
			pi = starIdx + 1
			matchIdx++
			vi = matchIdx
		} else {
			return false
		}
	}
	for pi < len(p) && p[pi] == '*' {
		pi++
	}
	return pi == len(p)
}

func headerValueCaseInsensitive(headers map[string][]string, name string) string {
	if len(headers) == 0 {
		return ""
	}
	if vals, ok := headers[name]; ok && len(vals) > 0 {
		if trimmed := strings.TrimSpace(vals[0]); trimmed != "" {
			return trimmed
		}
	}
	for k, vals := range headers {
		if strings.EqualFold(k, name) && len(vals) > 0 {
			if trimmed := strings.TrimSpace(vals[0]); trimmed != "" {
				return trimmed
			}
		}
	}
	return ""
}

func extractWebhookEventType(headers map[string][]string, payload []byte) string {
	eventHeaders := []string{
		"X-HookGuard-Event",
		"X-GitHub-Event",
		"X-Shopify-Topic",
		"Linear-Event",
		"Twitch-Eventsub-Subscription-Type",
		"X-Gitlab-Event",
		"Sentry-Hook-Resource",
		"Stripe-Event-Type",
	}
	for _, h := range eventHeaders {
		if val := headerValueCaseInsensitive(headers, h); val != "" {
			return val
		}
	}

	if len(payload) == 0 || len(payload) > maxFilterJSONPayloadBytes {
		return ""
	}
	trimmed := bytes.TrimSpace(payload)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return ""
	}

	var doc map[string]any
	if err := json.Unmarshal(trimmed, &doc); err != nil {
		return ""
	}
	if v, ok := doc["type"].(string); ok && strings.TrimSpace(v) != "" {
		return strings.TrimSpace(v)
	}
	if v, ok := doc["event_type"].(string); ok && strings.TrimSpace(v) != "" {
		return strings.TrimSpace(v)
	}
	if ev, ok := doc["event"].(map[string]any); ok {
		if v, ok := ev["type"].(string); ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func lookupJSONDotPath(root any, dotPath string) (any, bool) {
	trimmed := strings.TrimSpace(dotPath)
	if trimmed == "" || root == nil {
		return nil, false
	}
	current := root
	for _, segment := range strings.Split(trimmed, ".") {
		if segment == "" {
			return nil, false
		}
		switch node := current.(type) {
		case map[string]any:
			next, exists := node[segment]
			if !exists {
				return nil, false
			}
			current = next
		case []any:
			idx, err := strconv.Atoi(segment)
			if err != nil || idx < 0 || idx >= len(node) {
				return nil, false
			}
			current = node[idx]
		default:
			return nil, false
		}
	}
	return current, true
}

func toFloat64Value(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case json.Number:
		f, err := n.Float64()
		return f, err == nil
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(n), 64)
		return f, err == nil
	default:
		return 0, false
	}
}

func valuesEqualNormalized(actual any, expected any) bool {
	if actual == nil && expected == nil {
		return true
	}
	if actual == nil || expected == nil {
		return false
	}
	if af, aok := toFloat64Value(actual); aok {
		if ef, eok := toFloat64Value(expected); eok {
			return af == ef
		}
	}
	if ab, aok := actual.(bool); aok {
		if eb, eok := expected.(bool); eok {
			return ab == eb
		}
	}
	return fmt.Sprintf("%v", actual) == fmt.Sprintf("%v", expected)
}

func evaluateCondition(doc any, cond EndpointFilterCondition) bool {
	val, exists := lookupJSONDotPath(doc, cond.Path)
	op := strings.ToLower(strings.TrimSpace(cond.Op))

	switch op {
	case "exists":
		return exists && val != nil
	case "not_exists":
		return !exists || val == nil
	case "eq":
		return exists && valuesEqualNormalized(val, cond.Value)
	case "neq":
		return !exists || !valuesEqualNormalized(val, cond.Value)
	case "prefix":
		if !exists || val == nil {
			return false
		}
		return strings.HasPrefix(fmt.Sprintf("%v", val), fmt.Sprintf("%v", cond.Value))
	case "contains":
		if !exists || val == nil {
			return false
		}
		if arr, ok := val.([]any); ok {
			for _, item := range arr {
				if valuesEqualNormalized(item, cond.Value) {
					return true
				}
			}
			return false
		}
		return strings.Contains(strings.ToLower(fmt.Sprintf("%v", val)), strings.ToLower(fmt.Sprintf("%v", cond.Value)))
	case "in":
		if !exists {
			return false
		}
		if list, ok := cond.Value.([]any); ok {
			for _, candidate := range list {
				if valuesEqualNormalized(val, candidate) {
					return true
				}
			}
		}
		return false
	case "gt", "gte", "lt", "lte":
		if !exists {
			return false
		}
		af, aok := toFloat64Value(val)
		ef, eok := toFloat64Value(cond.Value)
		if !aok || !eok {
			return false
		}
		switch op {
		case "gt":
			return af > ef
		case "gte":
			return af >= ef
		case "lt":
			return af < ef
		case "lte":
			return af <= ef
		}
	}
	return false
}

// evaluateFilterRules evaluates declarative event-type and JSON-path filter
// rules against an inbound webhook. When matched is false, forwarder marks the
// delivery as FILTERED instead of delivering or pushing to DLQ.
func evaluateFilterRules(rules *EndpointFilterRules, headers map[string][]string, payload []byte) (bool, string) {
	if rules == nil || (len(rules.EventTypes) == 0 && len(rules.Conditions) == 0) {
		return true, ""
	}

	if len(rules.EventTypes) > 0 {
		eventType := extractWebhookEventType(headers, payload)
		matchedType := false
		for _, pattern := range rules.EventTypes {
			if strings.TrimSpace(pattern) == "" {
				continue
			}
			if eventType != "" && matchWildcardFold(pattern, eventType) {
				matchedType = true
				break
			}
		}
		if !matchedType {
			if eventType == "" {
				return false, "event_type missing and did not match allowed event_types"
			}
			return false, fmt.Sprintf("event_type %q did not match allowed event_types", eventType)
		}
	}

	if len(rules.Conditions) == 0 {
		return true, ""
	}

	var doc any
	if len(payload) > 0 && len(payload) <= maxFilterJSONPayloadBytes {
		_ = json.Unmarshal(bytes.TrimSpace(payload), &doc)
	}

	matchAny := strings.EqualFold(strings.TrimSpace(rules.MatchMode), "any")
	if matchAny {
		for _, cond := range rules.Conditions {
			if evaluateCondition(doc, cond) {
				return true, ""
			}
		}
		return false, "no filter condition matched (match_mode=any)"
	}

	for _, cond := range rules.Conditions {
		if !evaluateCondition(doc, cond) {
			return false, fmt.Sprintf("condition failed (%s %s)", cond.Path, cond.Op)
		}
	}
	return true, ""
}

func sanitizeOutboundCustomHeaders(raw map[string]string) map[string]string {
	if len(raw) == 0 {
		return nil
	}
	out := make(map[string]string, len(raw))
	for k, v := range raw {
		name := http.CanonicalHeaderKey(strings.TrimSpace(k))
		if name == "" || hopByHopHeaders[name] || strings.EqualFold(name, "Content-Length") {
			continue
		}
		out[name] = strings.TrimSpace(v)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func loadEndpointDeliveryPolicy(ctx context.Context, endpointID string) endpointDeliveryPolicy {
	id := strings.TrimSpace(endpointID)
	if id == "" || db == nil {
		return endpointDeliveryPolicy{}
	}

	now := time.Now().UTC()
	if endpointCacheTTL > 0 && endpointCacheMaxEntries > 0 {
		deliveryPolicyCacheMu.Lock()
		if cached, ok := deliveryPolicyCache[id]; ok {
			if now.Before(cached.expiresAt) {
				deliveryPolicyCacheMu.Unlock()
				return cached.policy
			}
			delete(deliveryPolicyCache, id)
		}
		deliveryPolicyCacheMu.Unlock()
	}

	var filterRulesRaw []byte
	var timeoutMs int
	var headersCiphertext []byte
	var headersNonce []byte
	var headersEncVersion string

	err := db.QueryRowContext(ctx, `
		SELECT
			delivery_filter_rules,
			COALESCE(delivery_timeout_ms, 0),
			outbound_custom_headers_encrypted,
			outbound_custom_headers_nonce,
			COALESCE(outbound_custom_headers_encryption_version, '')
		FROM endpoints
		WHERE id = $1::uuid
	`, id).Scan(
		&filterRulesRaw,
		&timeoutMs,
		&headersCiphertext,
		&headersNonce,
		&headersEncVersion,
	)
	if err != nil {
		if !errors.Is(err, sql.ErrNoRows) {
			slog.Warn("Failed to load endpoint delivery policy; continuing with defaults", "endpoint_id", id, "error", err)
		}
		return endpointDeliveryPolicy{}
	}

	policy := endpointDeliveryPolicy{
		DeliveryTimeoutMs: timeoutMs,
	}
	if len(bytes.TrimSpace(filterRulesRaw)) > 0 {
		var parsed EndpointFilterRules
		if unmarshalErr := json.Unmarshal(filterRulesRaw, &parsed); unmarshalErr != nil {
			slog.Warn("Failed to parse endpoint delivery_filter_rules", "endpoint_id", id, "error", unmarshalErr)
		} else if len(parsed.EventTypes) > 0 || len(parsed.Conditions) > 0 {
			policy.FilterRules = &parsed
		}
	}

	if len(headersCiphertext) > 0 {
		plainJSON, decErr := decryptOutboundSigningSecret(headersCiphertext, headersNonce, headersEncVersion)
		if decErr != nil {
			slog.Warn("Failed to decrypt endpoint outbound custom headers", "endpoint_id", id, "error", decErr)
		} else if plainJSON != "" {
			var parsedHeaders map[string]string
			if jsonErr := json.Unmarshal([]byte(plainJSON), &parsedHeaders); jsonErr != nil {
				slog.Warn("Failed to decode endpoint outbound custom headers JSON", "endpoint_id", id, "error", jsonErr)
			} else {
				policy.CustomHeaders = sanitizeOutboundCustomHeaders(parsedHeaders)
			}
		}
	}

	if endpointCacheTTL > 0 && endpointCacheMaxEntries > 0 {
		deliveryPolicyCacheMu.Lock()
		if now.Sub(deliveryPolicyCacheLastGC) >= time.Minute || len(deliveryPolicyCache) >= endpointCacheMaxEntries {
			for key, entry := range deliveryPolicyCache {
				if now.After(entry.expiresAt) {
					delete(deliveryPolicyCache, key)
				}
			}
			deliveryPolicyCacheLastGC = now
		}
		if len(deliveryPolicyCache) < endpointCacheMaxEntries {
			deliveryPolicyCache[id] = deliveryPolicyCacheEntry{
				policy:    policy,
				expiresAt: now.Add(endpointCacheTTL),
			}
		}
		deliveryPolicyCacheMu.Unlock()
	}

	return policy
}
