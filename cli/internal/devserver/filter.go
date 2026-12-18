package devserver

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/dimbulg/HookGuard/cli/internal/fastedge"
)

const maxFilterPayloadBytes = 512 * 1024

// FilterCondition declares a single JSON dot-path predicate matching HookGuard's
// forwarder and Management API filter schema.
type FilterCondition struct {
	Path  string `json:"path"`
	Op    string `json:"op"`
	Value any    `json:"value,omitempty"`
}

// FilterRules declares event-type wildcard patterns and JSON dot-path conditions.
type FilterRules struct {
	MatchMode  string            `json:"match_mode,omitempty"`
	EventTypes []string          `json:"event_types,omitempty"`
	Conditions []FilterCondition `json:"conditions,omitempty"`

	compiled atomic.Pointer[compiledFilter]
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

type compiledScalar struct {
	isNil bool
	hasF  bool
	f     float64
	hasB  bool
	b     bool
	str   string
}

type compiledCondition struct {
	rawPath     string
	rawOp       string
	segments    []string
	op          filterOpCode
	hasFloat    bool
	expectedF   float64
	hasBool     bool
	expectedB   bool
	expectedNil bool
	expectedStr string
	expectedLow string
	inList      []compiledScalar
	rawValue    any
}

type compiledFilter struct {
	matchAny   bool
	eventTypes []string
	conditions []compiledCondition
}

// CompileFilter precompiles FilterRules once for zero-allocation hot-path matching.
func (r *FilterRules) Compile() *compiledFilter {
	if r == nil {
		return nil
	}
	if c := r.compiled.Load(); c != nil {
		return c
	}
	c := buildCompiledFilter(r)
	r.compiled.Store(c)
	return c
}

// IsEmpty reports whether rules have no event types and no conditions.
func (r *FilterRules) IsEmpty() bool {
	return r == nil || (len(r.EventTypes) == 0 && len(r.Conditions) == 0)
}

func buildCompiledFilter(rules *FilterRules) *compiledFilter {
	c := &compiledFilter{
		matchAny: strings.EqualFold(strings.TrimSpace(rules.MatchMode), "any"),
	}
	if len(rules.EventTypes) > 0 {
		c.eventTypes = make([]string, 0, len(rules.EventTypes))
		for _, p := range rules.EventTypes {
			if t := strings.ToLower(strings.TrimSpace(p)); t != "" {
				c.eventTypes = append(c.eventTypes, t)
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
			if tp := strings.TrimSpace(cond.Path); tp != "" {
				cc.segments = strings.Split(tp, ".")
			}
			switch strings.ToLower(strings.TrimSpace(cond.Op)) {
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
			sc := compileFilterScalar(cond.Value)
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
					cc.inList[j] = compileFilterScalar(item)
				}
			}
			c.conditions[i] = cc
		}
	}
	return c
}

func compileFilterScalar(v any) compiledScalar {
	if v == nil {
		return compiledScalar{isNil: true}
	}
	sc := compiledScalar{}
	if f, ok := toFilterFloat64(v); ok {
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

var filterEventTypeHeaders = [...]string{
	"X-HookGuard-Event",
	"X-GitHub-Event",
	"X-Shopify-Topic",
	"Linear-Event",
	"Twitch-Eventsub-Subscription-Type",
	"X-Gitlab-Event",
	"Sentry-Hook-Resource",
	"Stripe-Event-Type",
}

// EvaluateFilterRules evaluates event-type wildcards and 11-operator JSON
// dot-path conditions against standard http.Header + payload bytes.
func EvaluateFilterRules(rules *FilterRules, headers map[string][]string, payload []byte) (bool, string) {
	if rules.IsEmpty() {
		return true, ""
	}
	hdrType := ""
	for _, h := range filterEventTypeHeaders {
		if vals, ok := headers[h]; ok && len(vals) > 0 && strings.TrimSpace(vals[0]) != "" {
			hdrType = strings.TrimSpace(vals[0])
			break
		}
		for k, vals := range headers {
			if len(vals) > 0 && strings.EqualFold(k, h) && strings.TrimSpace(vals[0]) != "" {
				hdrType = strings.TrimSpace(vals[0])
				break
			}
		}
		if hdrType != "" {
			break
		}
	}
	return evaluateCompiledFilter(rules.Compile(), hdrType, payload)
}

// EvaluateFilterFast evaluates FilterRules directly on a zero-allocation
// fastedge.Request without allocating an http.Header map.
func EvaluateFilterFast(rules *FilterRules, req *fastedge.Request) (bool, string) {
	if rules.IsEmpty() {
		return true, ""
	}
	compiled := rules.Compile()
	hdrType := ""
	if len(compiled.eventTypes) > 0 {
		for _, h := range filterEventTypeHeaders {
			if v := req.HeaderString(h); v != "" {
				hdrType = v
				break
			}
		}
	}
	return evaluateCompiledFilter(compiled, hdrType, req.Body)
}

func evaluateCompiledFilter(compiled *compiledFilter, hdrType string, payload []byte) (bool, string) {
	if compiled == nil {
		return true, ""
	}

	if len(compiled.eventTypes) > 0 {
		matchedType := false
		var bodyType []byte
		if hdrType != "" {
			for _, pat := range compiled.eventTypes {
				if matchWildcardFoldStr(pat, hdrType) {
					matchedType = true
					break
				}
			}
		} else {
			bodyType = extractEventTypeFromJSONBytes(payload)
			if len(bodyType) > 0 {
				for _, pat := range compiled.eventTypes {
					if matchWildcardFoldSlice(pat, bodyType) {
						matchedType = true
						break
					}
				}
			}
		}
		if !matchedType {
			if hdrType != "" {
				return false, "event_type " + hdrType + " did not match"
			}
			if len(bodyType) > 0 {
				return false, "event_type " + string(bodyType) + " did not match"
			}
			return false, "event_type missing"
		}
	}

	if len(compiled.conditions) == 0 {
		return true, ""
	}
	if len(payload) == 0 || len(payload) > maxFilterPayloadBytes {
		return false, "payload empty or exceeds filter limit"
	}

	var fallbackDoc any
	fallbackParsed := false
	evalFallback := func(cc *compiledCondition) bool {
		if !fallbackParsed {
			fallbackParsed = true
			_ = json.Unmarshal(bytes.TrimSpace(payload), &fallbackDoc)
		}
		if fallbackDoc == nil {
			return false
		}
		return evalConditionDoc(fallbackDoc, FilterCondition{Path: cc.rawPath, Op: cc.rawOp, Value: cc.rawValue})
	}

	if compiled.matchAny {
		for i := range compiled.conditions {
			cc := &compiled.conditions[i]
			ok, needsFallback := evalConditionRawBytes(payload, cc)
			if needsFallback {
				ok = evalFallback(cc)
			}
			if ok {
				return true, ""
			}
		}
		return false, "no filter condition matched (match_mode=any)"
	}

	for i := range compiled.conditions {
		cc := &compiled.conditions[i]
		ok, needsFallback := evalConditionRawBytes(payload, cc)
		if needsFallback {
			ok = evalFallback(cc)
		}
		if !ok {
			return false, "condition failed: " + cc.rawPath + " " + cc.rawOp
		}
	}
	return true, ""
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

type rawJSONVal struct {
	kind      rawJSONKind
	raw       []byte
	hasEscape bool
	boolVal   bool
}

func skipWS(b []byte, i int) int {
	for i < len(b) && (b[i] == ' ' || b[i] == '\t' || b[i] == '\r' || b[i] == '\n') {
		i++
	}
	return i
}

func scanStr(b []byte, i int) (start, end, next int, hasEsc, ok bool) {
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

func scanValSpan(b []byte, i int) (rawJSONVal, int, bool) {
	i = skipWS(b, i)
	if i >= len(b) {
		return rawJSONVal{}, i, false
	}
	switch b[i] {
	case '"':
		s, e, n, esc, ok := scanStr(b, i)
		if !ok {
			return rawJSONVal{}, i, false
		}
		return rawJSONVal{kind: jsonString, raw: b[s:e], hasEscape: esc}, n, true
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
					return rawJSONVal{kind: kind, raw: b[start : i+1]}, i + 1, true
				}
			}
			i++
		}
		return rawJSONVal{}, i, false
	case 't':
		if i+4 <= len(b) && b[i+1] == 'r' && b[i+2] == 'u' && b[i+3] == 'e' {
			return rawJSONVal{kind: jsonBool, raw: b[i : i+4], boolVal: true}, i + 4, true
		}
		return rawJSONVal{}, i, false
	case 'f':
		if i+5 <= len(b) && b[i+1] == 'a' && b[i+2] == 'l' && b[i+3] == 's' && b[i+4] == 'e' {
			return rawJSONVal{kind: jsonBool, raw: b[i : i+5], boolVal: false}, i + 5, true
		}
		return rawJSONVal{}, i, false
	case 'n':
		if i+4 <= len(b) && b[i+1] == 'u' && b[i+2] == 'l' && b[i+3] == 'l' {
			return rawJSONVal{kind: jsonNull, raw: b[i : i+4]}, i + 4, true
		}
		return rawJSONVal{}, i, false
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
			return rawJSONVal{kind: jsonNumber, raw: b[start:i]}, i, true
		}
		return rawJSONVal{}, i, false
	}
}

func bytesEqStr(b []byte, s string) bool {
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

func lookupObjField(obj []byte, key string) (rawJSONVal, bool) {
	i := skipWS(obj, 0)
	if i >= len(obj) || obj[i] != '{' {
		return rawJSONVal{}, false
	}
	i++
	for {
		i = skipWS(obj, i)
		if i >= len(obj) || obj[i] == '}' {
			return rawJSONVal{}, false
		}
		ks, ke, next, kEsc, ok := scanStr(obj, i)
		if !ok {
			return rawJSONVal{}, false
		}
		i = skipWS(obj, next)
		if i >= len(obj) || obj[i] != ':' {
			return rawJSONVal{}, false
		}
		val, vNext, vOK := scanValSpan(obj, i+1)
		if !vOK {
			return rawJSONVal{}, false
		}
		if !kEsc && bytesEqStr(obj[ks:ke], key) {
			return val, true
		}
		i = skipWS(obj, vNext)
		if i >= len(obj) || obj[i] != ',' {
			return rawJSONVal{}, false
		}
		i++
	}
}

func lookupArrIdx(arr []byte, idx int) (rawJSONVal, bool) {
	if idx < 0 {
		return rawJSONVal{}, false
	}
	i := skipWS(arr, 0)
	if i >= len(arr) || arr[i] != '[' {
		return rawJSONVal{}, false
	}
	i++
	cur := 0
	for {
		i = skipWS(arr, i)
		if i >= len(arr) || arr[i] == ']' {
			return rawJSONVal{}, false
		}
		val, vNext, ok := scanValSpan(arr, i)
		if !ok {
			return rawJSONVal{}, false
		}
		if cur == idx {
			return val, true
		}
		cur++
		i = skipWS(arr, vNext)
		if i >= len(arr) || arr[i] != ',' {
			return rawJSONVal{}, false
		}
		i++
	}
}

func lookupRawPath(payload []byte, segments []string) (rawJSONVal, bool) {
	if len(payload) == 0 || len(segments) == 0 {
		return rawJSONVal{}, false
	}
	cur := payload
	var val rawJSONVal
	for si, seg := range segments {
		if seg == "" {
			return rawJSONVal{}, false
		}
		first := skipWS(cur, 0)
		if first >= len(cur) {
			return rawJSONVal{}, false
		}
		var ok bool
		switch cur[first] {
		case '{':
			val, ok = lookupObjField(cur[first:], seg)
		case '[':
			idx, err := parseNonNegInt(seg)
			if err != nil {
				return rawJSONVal{}, false
			}
			val, ok = lookupArrIdx(cur[first:], idx)
		default:
			return rawJSONVal{}, false
		}
		if !ok {
			return rawJSONVal{}, false
		}
		if si < len(segments)-1 {
			if val.kind != jsonObject && val.kind != jsonArray {
				return rawJSONVal{}, false
			}
			cur = val.raw
		}
	}
	return val, true
}

func extractEventTypeFromJSONBytes(payload []byte) []byte {
	if len(payload) == 0 || len(payload) > maxFilterPayloadBytes {
		return nil
	}
	i := skipWS(payload, 0)
	if i >= len(payload) || payload[i] != '{' {
		return nil
	}
	obj := payload[i:]
	if v, ok := lookupObjField(obj, "type"); ok && v.kind == jsonString && len(v.raw) > 0 && !v.hasEscape {
		return bytes.TrimSpace(v.raw)
	}
	if v, ok := lookupObjField(obj, "event_type"); ok && v.kind == jsonString && len(v.raw) > 0 && !v.hasEscape {
		return bytes.TrimSpace(v.raw)
	}
	if ev, ok := lookupObjField(obj, "event"); ok && ev.kind == jsonObject {
		if v, ok2 := lookupObjField(ev.raw, "type"); ok2 && v.kind == jsonString && len(v.raw) > 0 && !v.hasEscape {
			return bytes.TrimSpace(v.raw)
		}
	}
	return nil
}

func parseNonNegInt(s string) (int, error) {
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

func parseFloatFast(raw []byte) (float64, bool) {
	b := bytes.TrimSpace(raw)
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
			return f, err == nil && !math.IsNaN(f)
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
				return f, err == nil && !math.IsNaN(f)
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

func rawValEqScalar(val rawJSONVal, sc compiledScalar) bool {
	if val.kind == jsonNull {
		return sc.isNil
	}
	if sc.isNil {
		return false
	}
	if sc.hasF && (val.kind == jsonNumber || val.kind == jsonString) {
		if af, ok := parseFloatFast(val.raw); ok {
			return af == sc.f
		}
	}
	if sc.hasB && val.kind == jsonBool {
		return val.boolVal == sc.b
	}
	return bytesEqStr(val.raw, sc.str)
}

func asciiLower(b byte) byte {
	if b >= 'A' && b <= 'Z' {
		return b + ('a' - 'A')
	}
	return b
}

func matchWildcardFoldStr(lowerPat, value string) bool {
	if lowerPat == "*" {
		return true
	}
	pi, vi := 0, 0
	star, match := -1, 0
	for vi < len(value) {
		if pi < len(lowerPat) && lowerPat[pi] == asciiLower(value[vi]) {
			pi++
			vi++
		} else if pi < len(lowerPat) && lowerPat[pi] == '*' {
			star = pi
			match = vi
			pi++
		} else if star != -1 {
			pi = star + 1
			match++
			vi = match
		} else {
			return false
		}
	}
	for pi < len(lowerPat) && lowerPat[pi] == '*' {
		pi++
	}
	return pi == len(lowerPat)
}

func matchWildcardFoldSlice(lowerPat string, value []byte) bool {
	if lowerPat == "*" {
		return true
	}
	pi, vi := 0, 0
	star, match := -1, 0
	for vi < len(value) {
		if pi < len(lowerPat) && lowerPat[pi] == asciiLower(value[vi]) {
			pi++
			vi++
		} else if pi < len(lowerPat) && lowerPat[pi] == '*' {
			star = pi
			match = vi
			pi++
		} else if star != -1 {
			pi = star + 1
			match++
			vi = match
		} else {
			return false
		}
	}
	for pi < len(lowerPat) && lowerPat[pi] == '*' {
		pi++
	}
	return pi == len(lowerPat)
}

func evalConditionRawBytes(payload []byte, cc *compiledCondition) (matched bool, needsFallback bool) {
	val, exists := lookupRawPath(payload, cc.segments)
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
		return rawValEqScalar(val, compiledScalar{
			isNil: cc.expectedNil, hasF: cc.hasFloat, f: cc.expectedF,
			hasB: cc.hasBool, b: cc.expectedB, str: cc.expectedStr,
		}), false
	case opNeq:
		if !exists {
			return true, false
		}
		return !rawValEqScalar(val, compiledScalar{
			isNil: cc.expectedNil, hasF: cc.hasFloat, f: cc.expectedF,
			hasB: cc.hasBool, b: cc.expectedB, str: cc.expectedStr,
		}), false
	case opPrefix:
		if !exists || val.kind == jsonNull || len(val.raw) < len(cc.expectedStr) {
			return false, false
		}
		for i := 0; i < len(cc.expectedStr); i++ {
			if val.raw[i] != cc.expectedStr[i] {
				return false, false
			}
		}
		return true, false
	case opContains:
		if !exists || val.kind == jsonNull {
			return false, false
		}
		if val.kind == jsonArray {
			target := compiledScalar{
				isNil: cc.expectedNil, hasF: cc.hasFloat, f: cc.expectedF,
				hasB: cc.hasBool, b: cc.expectedB, str: cc.expectedStr,
			}
			arr := val.raw
			i := skipWS(arr, 1)
			for i < len(arr) && arr[i] != ']' {
				elem, next, ok := scanValSpan(arr, i)
				if !ok || elem.hasEscape {
					return false, true
				}
				if rawValEqScalar(elem, target) {
					return true, false
				}
				i = skipWS(arr, next)
				if i < len(arr) && arr[i] == ',' {
					i = skipWS(arr, i+1)
				}
			}
			return false, false
		}
		if len(cc.expectedLow) == 0 {
			return true, false
		}
		if len(val.raw) < len(cc.expectedLow) {
			return false, false
		}
		limit := len(val.raw) - len(cc.expectedLow)
		first := cc.expectedLow[0]
		for i := 0; i <= limit; i++ {
			if asciiLower(val.raw[i]) != first {
				continue
			}
			ok := true
			for j := 1; j < len(cc.expectedLow); j++ {
				if asciiLower(val.raw[i+j]) != cc.expectedLow[j] {
					ok = false
					break
				}
			}
			if ok {
				return true, false
			}
		}
		return false, false
	case opIn:
		if !exists {
			return false, false
		}
		for i := range cc.inList {
			if rawValEqScalar(val, cc.inList[i]) {
				return true, false
			}
		}
		return false, false
	case opGt, opGte, opLt, opLte:
		if !exists || !cc.hasFloat || (val.kind != jsonNumber && val.kind != jsonString) {
			return false, false
		}
		af, ok := parseFloatFast(val.raw)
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

func toFilterFloat64(v any) (float64, bool) {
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

func evalConditionDoc(doc any, cond FilterCondition) bool {
	cur := doc
	exists := true
	for _, seg := range strings.Split(strings.TrimSpace(cond.Path), ".") {
		if seg == "" || cur == nil {
			exists = false
			break
		}
		switch node := cur.(type) {
		case map[string]any:
			next, ok := node[seg]
			if !ok {
				exists = false
				break
			}
			cur = next
		case []any:
			idx, err := strconv.Atoi(seg)
			if err != nil || idx < 0 || idx >= len(node) {
				exists = false
				break
			}
			cur = node[idx]
		default:
			exists = false
		}
		if !exists {
			break
		}
	}
	op := strings.ToLower(strings.TrimSpace(cond.Op))
	eqVal := func(a, b any) bool {
		if a == nil && b == nil {
			return true
		}
		if a == nil || b == nil {
			return false
		}
		if af, ok1 := toFilterFloat64(a); ok1 {
			if bf, ok2 := toFilterFloat64(b); ok2 {
				return af == bf
			}
		}
		if ab, ok1 := a.(bool); ok1 {
			if bb, ok2 := b.(bool); ok2 {
				return ab == bb
			}
		}
		return fmt.Sprintf("%v", a) == fmt.Sprintf("%v", b)
	}
	switch op {
	case "exists":
		return exists && cur != nil
	case "not_exists":
		return !exists || cur == nil
	case "eq":
		return exists && eqVal(cur, cond.Value)
	case "neq":
		return !exists || !eqVal(cur, cond.Value)
	case "prefix":
		return exists && cur != nil && strings.HasPrefix(fmt.Sprintf("%v", cur), fmt.Sprintf("%v", cond.Value))
	case "contains":
		if !exists || cur == nil {
			return false
		}
		if arr, ok := cur.([]any); ok {
			for _, item := range arr {
				if eqVal(item, cond.Value) {
					return true
				}
			}
			return false
		}
		return strings.Contains(strings.ToLower(fmt.Sprintf("%v", cur)), strings.ToLower(fmt.Sprintf("%v", cond.Value)))
	case "in":
		if !exists {
			return false
		}
		if list, ok := cond.Value.([]any); ok {
			for _, cand := range list {
				if eqVal(cur, cand) {
					return true
				}
			}
		}
		return false
	case "gt", "gte", "lt", "lte":
		if !exists {
			return false
		}
		af, ok1 := toFilterFloat64(cur)
		ef, ok2 := toFilterFloat64(cond.Value)
		if !ok1 || !ok2 {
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
