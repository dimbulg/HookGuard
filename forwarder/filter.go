package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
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

	compiled atomic.Pointer[compiledFilterRules]
}

type filterOpCode uint8

const (
	opUnknown filterOpCode = iota
	opExists
	opNotExists
	opEq
	opNeq
	opPrefix
	opContains
	opIn
	opGt
	opGte
	opLt
	opLte
)

type compiledCondition struct {
	rawPath      string
	rawOp        string
	segments     []string
	op           filterOpCode
	hasFloat     bool
	expectedF    float64
	hasBool      bool
	expectedB    bool
	expectedNil  bool
	expectedStr  string
	expectedLow  string
	inList       []compiledScalar
	rawValue     any
}

type compiledScalar struct {
	isNil  bool
	hasF   bool
	f      float64
	hasB   bool
	b      bool
	str    string
}

type compiledFilterRules struct {
	matchAny   bool
	eventTypes []string // pre-trimmed & pre-lowercased
	conditions []compiledCondition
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
	deliveryPolicyCacheMu     sync.RWMutex
	deliveryPolicyCache       = map[string]deliveryPolicyCacheEntry{}
	deliveryPolicyCacheLastGC time.Time
)

func compileScalar(v any) compiledScalar {
	if v == nil {
		return compiledScalar{isNil: true}
	}
	sc := compiledScalar{}
	if f, ok := toFloat64Value(v); ok {
		sc.hasF = true
		sc.f = f
	}
	if b, ok := v.(bool); ok {
		sc.hasB = true
		sc.b = b
	}
	if s, ok := v.(string); ok {
		sc.str = s
	} else {
		sc.str = fmt.Sprintf("%v", v)
	}
	return sc
}

func (r *EndpointFilterRules) getCompiled() *compiledFilterRules {
	if c := r.compiled.Load(); c != nil {
		return c
	}
	c := compileFilterRules(r)
	r.compiled.Store(c)
	return c
}

func compileFilterRules(rules *EndpointFilterRules) *compiledFilterRules {
	c := &compiledFilterRules{
		matchAny: strings.EqualFold(trimASCIISpaceFwd(rules.MatchMode), "any"),
	}
	if len(rules.EventTypes) > 0 {
		c.eventTypes = make([]string, 0, len(rules.EventTypes))
		for _, p := range rules.EventTypes {
			trimmed := strings.ToLower(trimASCIISpaceFwd(p))
			if trimmed != "" {
				c.eventTypes = append(c.eventTypes, trimmed)
			}
		}
	}
	if len(rules.Conditions) > 0 {
		c.conditions = make([]compiledCondition, len(rules.Conditions))
		for i, cond := range rules.Conditions {
			cc := compiledCondition{
				rawPath:  cond.Path,
				rawOp:    cond.Op,
				rawValue: cond.Value,
			}
			trimmedPath := trimASCIISpaceFwd(cond.Path)
			if trimmedPath != "" {
				cc.segments = strings.Split(trimmedPath, ".")
			}
			switch strings.ToLower(trimASCIISpaceFwd(cond.Op)) {
			case "exists":
				cc.op = opExists
			case "not_exists":
				cc.op = opNotExists
			case "eq":
				cc.op = opEq
			case "neq":
				cc.op = opNeq
			case "prefix":
				cc.op = opPrefix
			case "contains":
				cc.op = opContains
			case "in":
				cc.op = opIn
			case "gt":
				cc.op = opGt
			case "gte":
				cc.op = opGte
			case "lt":
				cc.op = opLt
			case "lte":
				cc.op = opLte
			}
			sc := compileScalar(cond.Value)
			cc.expectedNil = sc.isNil
			cc.hasFloat = sc.hasF
			cc.expectedF = sc.f
			cc.hasBool = sc.hasB
			cc.expectedB = sc.b
			cc.expectedStr = sc.str
			cc.expectedLow = strings.ToLower(sc.str)
			if list, ok := cond.Value.([]any); ok {
				cc.inList = make([]compiledScalar, len(list))
				for j, item := range list {
					cc.inList[j] = compileScalar(item)
				}
			}
			c.conditions[i] = cc
		}
	}
	return c
}

func matchWildcardFold(pattern, value string) bool {
	p := trimASCIISpaceFwd(pattern)
	v := trimASCIISpaceFwd(value)
	if p == "*" {
		return true
	}
	pi, vi := 0, 0
	starIdx, matchIdx := -1, 0
	for vi < len(v) {
		if pi < len(p) && asciiLowerByte(p[pi]) == asciiLowerByte(v[vi]) {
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

func asciiLowerByte(b byte) byte {
	if b >= 'A' && b <= 'Z' {
		return b + ('a' - 'A')
	}
	return b
}

var eventTypeHeaderNames = [...]string{
	"X-HookGuard-Event",
	"X-GitHub-Event",
	"X-Shopify-Topic",
	"Linear-Event",
	"Twitch-Eventsub-Subscription-Type",
	"X-Gitlab-Event",
	"Sentry-Hook-Resource",
	"Stripe-Event-Type",
}

func headerValueCaseInsensitive(headers map[string][]string, name string) string {
	if len(headers) == 0 {
		return ""
	}
	if vals, ok := headers[name]; ok && len(vals) > 0 {
		if trimmed := trimASCIISpaceFwd(vals[0]); trimmed != "" {
			return trimmed
		}
	}
	for k, vals := range headers {
		if strings.EqualFold(k, name) && len(vals) > 0 {
			if trimmed := trimASCIISpaceFwd(vals[0]); trimmed != "" {
				return trimmed
			}
		}
	}
	return ""
}

// --- Zero-Allocation Byte-Level JSON Path Scanner ---

type rawJSONKind uint8

const (
	jsonMissing rawJSONKind = iota
	jsonNull
	jsonBool
	jsonNumber
	jsonString
	jsonArray
	jsonObject
)

type rawJSONValue struct {
	kind       rawJSONKind
	raw        []byte // inner bytes for string (unquoted), raw bytes for number/bool/array/object
	hasEscape  bool
	boolVal    bool
}

func skipJSONWS(b []byte, i int) int {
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

func scanJSONStr(b []byte, i int) (start, end, next int, hasEsc, ok bool) {
	if i >= len(b) || b[i] != '"' {
		return 0, 0, i, false, false
	}
	i++
	start = i
	for i < len(b) {
		ch := b[i]
		if ch == '"' {
			return start, i, i + 1, hasEsc, true
		}
		if ch == '\\' {
			hasEsc = true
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

func scanJSONValueSpan(b []byte, i int) (val rawJSONValue, next int, ok bool) {
	i = skipJSONWS(b, i)
	if i >= len(b) {
		return rawJSONValue{}, i, false
	}
	switch b[i] {
	case '"':
		s, e, n, esc, valid := scanJSONStr(b, i)
		if !valid {
			return rawJSONValue{}, i, false
		}
		return rawJSONValue{kind: jsonString, raw: b[s:e], hasEscape: esc}, n, true
	case '{', '[':
		start := i
		kind := jsonObject
		if b[i] == '[' {
			kind = jsonArray
		}
		depth := 0
		inStr := false
		for i < len(b) {
			ch := b[i]
			if inStr {
				if ch == '\\' {
					i += 2
					continue
				}
				if ch == '"' {
					inStr = false
				}
				i++
				continue
			}
			switch ch {
			case '"':
				inStr = true
			case '{', '[':
				depth++
			case '}', ']':
				depth--
				if depth == 0 {
					return rawJSONValue{kind: kind, raw: b[start : i+1]}, i + 1, true
				}
			}
			i++
		}
		return rawJSONValue{}, i, false
	case 't':
		if i+4 <= len(b) && b[i+1] == 'r' && b[i+2] == 'u' && b[i+3] == 'e' {
			return rawJSONValue{kind: jsonBool, raw: b[i : i+4], boolVal: true}, i + 4, true
		}
		return rawJSONValue{}, i, false
	case 'f':
		if i+5 <= len(b) && b[i+1] == 'a' && b[i+2] == 'l' && b[i+3] == 's' && b[i+4] == 'e' {
			return rawJSONValue{kind: jsonBool, raw: b[i : i+5], boolVal: false}, i + 5, true
		}
		return rawJSONValue{}, i, false
	case 'n':
		if i+4 <= len(b) && b[i+1] == 'u' && b[i+2] == 'l' && b[i+3] == 'l' {
			return rawJSONValue{kind: jsonNull, raw: b[i : i+4]}, i + 4, true
		}
		return rawJSONValue{}, i, false
	default:
		if (b[i] >= '0' && b[i] <= '9') || b[i] == '-' {
			start := i
			for i < len(b) {
				ch := b[i]
				if (ch >= '0' && ch <= '9') || ch == '-' || ch == '+' || ch == '.' || ch == 'e' || ch == 'E' {
					i++
					continue
				}
				break
			}
			return rawJSONValue{kind: jsonNumber, raw: b[start:i]}, i, true
		}
		return rawJSONValue{}, i, false
	}
}

func bytesEqualStr(b []byte, s string) bool {
	if len(b) != len(s) {
		return false
	}
	for i := 0; i < len(b); i++ {
		if b[i] != s[i] {
			return false
		}
	}
	return true
}

// lookupRawJSONField finds a single object key inside an object JSON slice.
func lookupRawJSONField(obj []byte, key string) (rawJSONValue, bool) {
	i := skipJSONWS(obj, 0)
	if i >= len(obj) || obj[i] != '{' {
		return rawJSONValue{}, false
	}
	i++
	for {
		i = skipJSONWS(obj, i)
		if i >= len(obj) || obj[i] == '}' {
			return rawJSONValue{}, false
		}
		ks, ke, next, kEsc, ok := scanJSONStr(obj, i)
		if !ok {
			return rawJSONValue{}, false
		}
		i = skipJSONWS(obj, next)
		if i >= len(obj) || obj[i] != ':' {
			return rawJSONValue{}, false
		}
		val, vNext, vOK := scanJSONValueSpan(obj, i+1)
		if !vOK {
			return rawJSONValue{}, false
		}
		if !kEsc && bytesEqualStr(obj[ks:ke], key) {
			return val, true
		}
		i = skipJSONWS(obj, vNext)
		if i >= len(obj) {
			return rawJSONValue{}, false
		}
		if obj[i] == ',' {
			i++
			continue
		}
		return rawJSONValue{}, false
	}
}

func lookupRawJSONIndex(arr []byte, idx int) (rawJSONValue, bool) {
	if idx < 0 {
		return rawJSONValue{}, false
	}
	i := skipJSONWS(arr, 0)
	if i >= len(arr) || arr[i] != '[' {
		return rawJSONValue{}, false
	}
	i++
	cur := 0
	for {
		i = skipJSONWS(arr, i)
		if i >= len(arr) || arr[i] == ']' {
			return rawJSONValue{}, false
		}
		val, vNext, ok := scanJSONValueSpan(arr, i)
		if !ok {
			return rawJSONValue{}, false
		}
		if cur == idx {
			return val, true
		}
		cur++
		i = skipJSONWS(arr, vNext)
		if i >= len(arr) || arr[i] != ',' {
			return rawJSONValue{}, false
		}
		i++
	}
}

// lookupRawJSONPath walks dot-path segments directly on raw JSON bytes with
// zero heap allocations.
func lookupRawJSONPath(payload []byte, segments []string) (rawJSONValue, bool) {
	if len(payload) == 0 || len(segments) == 0 {
		return rawJSONValue{}, false
	}
	cur := payload
	var val rawJSONValue
	for si, seg := range segments {
		if seg == "" {
			return rawJSONValue{}, false
		}
		first := skipJSONWS(cur, 0)
		if first >= len(cur) {
			return rawJSONValue{}, false
		}
		var ok bool
		switch cur[first] {
		case '{':
			val, ok = lookupRawJSONField(cur[first:], seg)
		case '[':
			idx, err := parseNonNegASCIIInt(seg)
			if err != nil {
				return rawJSONValue{}, false
			}
			val, ok = lookupRawJSONIndex(cur[first:], idx)
		default:
			return rawJSONValue{}, false
		}
		if !ok {
			return rawJSONValue{}, false
		}
		if si < len(segments)-1 {
			if val.kind != jsonObject && val.kind != jsonArray {
				return rawJSONValue{}, false
			}
			cur = val.raw
		}
	}
	return val, true
}

func parseNonNegASCIIInt(s string) (int, error) {
	if len(s) == 0 {
		return 0, errors.New("empty")
	}
	n := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < '0' || c > '9' {
			return 0, errors.New("not int")
		}
		n = n*10 + int(c-'0')
	}
	return n, nil
}

// parseFloatBytesFast parses common JSON numbers (integers and simple decimals)
// without string allocation, falling back to strconv.ParseFloat for exponents.
func parseFloatBytesFast(raw []byte) (float64, bool) {
	start := 0
	for start < len(raw) && (raw[start] == ' ' || raw[start] == '\t') {
		start++
	}
	end := len(raw)
	for end > start && (raw[end-1] == ' ' || raw[end-1] == '\t') {
		end--
	}
	b := raw[start:end]
	if len(b) == 0 {
		return 0, false
	}
	neg := false
	i := 0
	if b[0] == '-' {
		neg = true
		i = 1
	} else if b[0] == '+' {
		i = 1
	}
	if i >= len(b) {
		return 0, false
	}

	var intPart uint64
	digits := 0
	for i < len(b) && b[i] >= '0' && b[i] <= '9' {
		if digits < 18 {
			intPart = intPart*10 + uint64(b[i]-'0')
			digits++
		} else {
			f, err := strconv.ParseFloat(string(b), 64)
			return f, err == nil
		}
		i++
	}
	if i == len(b) && digits > 0 {
		f := float64(intPart)
		if neg {
			f = -f
		}
		return f, true
	}
	if i < len(b) && b[i] == '.' {
		i++
		var frac uint64
		scale := 1.0
		fracDigits := 0
		for i < len(b) && b[i] >= '0' && b[i] <= '9' {
			if fracDigits < 15 {
				frac = frac*10 + uint64(b[i]-'0')
				scale *= 10
				fracDigits++
			} else {
				f, err := strconv.ParseFloat(string(b), 64)
				return f, err == nil
			}
			i++
		}
		if i == len(b) && (digits > 0 || fracDigits > 0) {
			f := float64(intPart) + float64(frac)/scale
			if neg {
				f = -f
			}
			return f, true
		}
	}
	f, err := strconv.ParseFloat(string(b), 64)
	return f, err == nil && !math.IsNaN(f)
}

func extractWebhookEventTypeBytes(headers map[string][]string, payload []byte) (string, []byte) {
	if len(headers) > 0 {
		// Pass 1: O(1) exact canonical key lookups (zero scan overhead).
		for _, h := range eventTypeHeaderNames {
			if vals, ok := headers[h]; ok && len(vals) > 0 {
				if trimmed := trimASCIISpaceFwd(vals[0]); trimmed != "" {
					return trimmed, nil
				}
			}
		}
		// Pass 2: single case-insensitive fallback pass when headers use non-canonical casing.
		for _, h := range eventTypeHeaderNames {
			for k, vals := range headers {
				if len(vals) > 0 && strings.EqualFold(k, h) {
					if trimmed := trimASCIISpaceFwd(vals[0]); trimmed != "" {
						return trimmed, nil
					}
				}
			}
		}
	}
	if len(payload) == 0 || len(payload) > maxFilterJSONPayloadBytes {
		return "", nil
	}
	i := skipJSONWS(payload, 0)
	if i >= len(payload) || payload[i] != '{' {
		return "", nil
	}
	obj := payload[i:]
	if v, ok := lookupRawJSONField(obj, "type"); ok && v.kind == jsonString && len(v.raw) > 0 && !v.hasEscape {
		return "", bytes.TrimSpace(v.raw)
	}
	if v, ok := lookupRawJSONField(obj, "event_type"); ok && v.kind == jsonString && len(v.raw) > 0 && !v.hasEscape {
		return "", bytes.TrimSpace(v.raw)
	}
	if ev, ok := lookupRawJSONField(obj, "event"); ok && ev.kind == jsonObject {
		if v, ok2 := lookupRawJSONField(ev.raw, "type"); ok2 && v.kind == jsonString && len(v.raw) > 0 && !v.hasEscape {
			return "", bytes.TrimSpace(v.raw)
		}
	}
	return "", nil
}

func extractWebhookEventType(headers map[string][]string, payload []byte) string {
	s, b := extractWebhookEventTypeBytes(headers, payload)
	if s != "" {
		return s
	}
	if len(b) > 0 {
		return string(b)
	}
	// Fallback for escaped JSON strings.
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

func matchWildcardFoldBytes(lowerPattern string, value []byte) bool {
	// Trim spaces from value
	start := 0
	for start < len(value) && (value[start] == ' ' || value[start] == '\t' || value[start] == '\r' || value[start] == '\n') {
		start++
	}
	end := len(value)
	for end > start && (value[end-1] == ' ' || value[end-1] == '\t' || value[end-1] == '\r' || value[end-1] == '\n') {
		end--
	}
	v := value[start:end]
	if len(v) == 0 {
		return false
	}
	p := lowerPattern
	if p == "*" {
		return true
	}
	pi, vi := 0, 0
	starIdx, matchIdx := -1, 0
	for vi < len(v) {
		if pi < len(p) && p[pi] == asciiLowerByte(v[vi]) {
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

func rawValueEqualsScalar(val rawJSONValue, sc compiledScalar) bool {
	if val.kind == jsonNull {
		return sc.isNil
	}
	if sc.isNil {
		return false
	}
	if sc.hasF {
		if val.kind == jsonNumber || val.kind == jsonString {
			if af, ok := parseFloatBytesFast(val.raw); ok {
				return af == sc.f
			}
		}
	}
	if sc.hasB && val.kind == jsonBool {
		return val.boolVal == sc.b
	}
	return bytesEqualStr(val.raw, sc.str)
}

func rawBytesHasPrefix(raw []byte, prefix string) bool {
	if len(raw) < len(prefix) {
		return false
	}
	for i := 0; i < len(prefix); i++ {
		if raw[i] != prefix[i] {
			return false
		}
	}
	return true
}

func rawBytesContainsFold(raw []byte, lowerNeedle string) bool {
	if len(lowerNeedle) == 0 {
		return true
	}
	if len(raw) < len(lowerNeedle) {
		return false
	}
	limit := len(raw) - len(lowerNeedle)
	first := lowerNeedle[0]
	for i := 0; i <= limit; i++ {
		if asciiLowerByte(raw[i]) != first {
			continue
		}
		matched := true
		for j := 1; j < len(lowerNeedle); j++ {
			if asciiLowerByte(raw[i+j]) != lowerNeedle[j] {
				matched = false
				break
			}
		}
		if matched {
			return true
		}
	}
	return false
}

func evaluateCompiledConditionRaw(payload []byte, cc *compiledCondition) (matched bool, needsFallback bool) {
	val, exists := lookupRawJSONPath(payload, cc.segments)
	if exists && val.hasEscape {
		return false, true
	}

	switch cc.op {
	case opExists:
		return exists && val.kind != jsonNull, false
	case opNotExists:
		return !exists || val.kind == jsonNull, false
	case opEq:
		if !exists {
			return false, false
		}
		return rawValueEqualsScalar(val, compiledScalar{
			isNil: cc.expectedNil, hasF: cc.hasFloat, f: cc.expectedF,
			hasB: cc.hasBool, b: cc.expectedB, str: cc.expectedStr,
		}), false
	case opNeq:
		if !exists {
			return true, false
		}
		return !rawValueEqualsScalar(val, compiledScalar{
			isNil: cc.expectedNil, hasF: cc.hasFloat, f: cc.expectedF,
			hasB: cc.hasBool, b: cc.expectedB, str: cc.expectedStr,
		}), false
	case opPrefix:
		if !exists || val.kind == jsonNull {
			return false, false
		}
		return rawBytesHasPrefix(val.raw, cc.expectedStr), false
	case opContains:
		if !exists || val.kind == jsonNull {
			return false, false
		}
		if val.kind == jsonArray {
			target := compiledScalar{
				isNil: cc.expectedNil, hasF: cc.hasFloat, f: cc.expectedF,
				hasB: cc.hasBool, b: cc.expectedB, str: cc.expectedStr,
			}
			// Scan raw JSON array elements directly with zero allocations.
			arr := val.raw
			i := skipJSONWS(arr, 1) // skip '['
			for i < len(arr) && arr[i] != ']' {
				elem, next, ok := scanJSONValueSpan(arr, i)
				if !ok {
					return false, true
				}
				if elem.hasEscape {
					return false, true
				}
				if rawValueEqualsScalar(elem, target) {
					return true, false
				}
				i = skipJSONWS(arr, next)
				if i < len(arr) && arr[i] == ',' {
					i++
					i = skipJSONWS(arr, i)
				}
			}
			return false, false
		}
		return rawBytesContainsFold(val.raw, cc.expectedLow), false
	case opIn:
		if !exists {
			return false, false
		}
		for i := range cc.inList {
			if rawValueEqualsScalar(val, cc.inList[i]) {
				return true, false
			}
		}
		return false, false
	case opGt, opGte, opLt, opLte:
		if !exists || !cc.hasFloat {
			return false, false
		}
		if val.kind != jsonNumber && val.kind != jsonString {
			return false, false
		}
		af, ok := parseFloatBytesFast(val.raw)
		if !ok {
			return false, false
		}
		switch cc.op {
		case opGt:
			return af > cc.expectedF, false
		case opGte:
			return af >= cc.expectedF, false
		case opLt:
			return af < cc.expectedF, false
		case opLte:
			return af <= cc.expectedF, false
		}
	}
	return false, false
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

func evaluateConditionFallback(payload []byte, cond EndpointFilterCondition) bool {
	if len(payload) == 0 || len(payload) > maxFilterJSONPayloadBytes {
		return false
	}
	var doc any
	if err := json.Unmarshal(bytes.TrimSpace(payload), &doc); err != nil {
		return false
	}
	return evaluateCondition(doc, cond)
}

// evaluateFilterRules evaluates declarative event-type and JSON-path filter
// rules against an inbound webhook using precompiled plans and a zero-alloc
// byte-level JSON walker.
func evaluateFilterRules(rules *EndpointFilterRules, headers map[string][]string, payload []byte) (bool, string) {
	if rules == nil || (len(rules.EventTypes) == 0 && len(rules.Conditions) == 0) {
		return true, ""
	}

	compiled := rules.getCompiled()

	if len(compiled.eventTypes) > 0 {
		hdrType, bodyType := extractWebhookEventTypeBytes(headers, payload)
		matchedType := false
		if hdrType != "" {
			for _, pattern := range compiled.eventTypes {
				if matchWildcardFold(pattern, hdrType) {
					matchedType = true
					break
				}
			}
		} else if len(bodyType) > 0 {
			for _, pattern := range compiled.eventTypes {
				if matchWildcardFoldBytes(pattern, bodyType) {
					matchedType = true
					break
				}
			}
		} else {
			eventType := extractWebhookEventType(headers, payload)
			if eventType != "" {
				for _, pattern := range compiled.eventTypes {
					if matchWildcardFold(pattern, eventType) {
						matchedType = true
						break
					}
				}
			}
			if !matchedType {
				if eventType == "" {
					return false, "event_type missing and did not match allowed event_types"
				}
				return false, fmt.Sprintf("event_type %q did not match allowed event_types", eventType)
			}
		}
		if !matchedType {
			evName := hdrType
			if evName == "" {
				evName = string(bodyType)
			}
			return false, fmt.Sprintf("event_type %q did not match allowed event_types", evName)
		}
	}

	if len(compiled.conditions) == 0 {
		return true, ""
	}

	canScanRaw := len(payload) > 0 && len(payload) <= maxFilterJSONPayloadBytes

	if compiled.matchAny {
		for i := range compiled.conditions {
			cc := &compiled.conditions[i]
			matched := false
			if canScanRaw {
				ok, needsFallback := evaluateCompiledConditionRaw(payload, cc)
				if !needsFallback {
					matched = ok
				} else {
					matched = evaluateConditionFallback(payload, rules.Conditions[i])
				}
			} else {
				matched = evaluateConditionFallback(payload, rules.Conditions[i])
			}
			if matched {
				return true, ""
			}
		}
		return false, "no filter condition matched (match_mode=any)"
	}

	for i := range compiled.conditions {
		cc := &compiled.conditions[i]
		matched := false
		if canScanRaw {
			ok, needsFallback := evaluateCompiledConditionRaw(payload, cc)
			if !needsFallback {
				matched = ok
			} else {
				matched = evaluateConditionFallback(payload, rules.Conditions[i])
			}
		} else {
			matched = evaluateConditionFallback(payload, rules.Conditions[i])
		}
		if !matched {
			return false, fmt.Sprintf("condition failed (%s %s)", compiled.conditions[i].rawPath, compiled.conditions[i].rawOp)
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
		deliveryPolicyCacheMu.RLock()
		cached, ok := deliveryPolicyCache[id]
		deliveryPolicyCacheMu.RUnlock()
		if ok && now.Before(cached.expiresAt) {
			return cached.policy
		}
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
			// Precompile filter plan once on policy load.
			_ = parsed.getCompiled()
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
