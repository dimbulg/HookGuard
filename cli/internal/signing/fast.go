package signing

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"hash"
	"io"
	"net/http"
	"net/textproto"
	"strconv"
	"strings"
	"sync"
	"time"
)

type pooledRandomReader struct {
	buf [4096]byte
	pos int
}

var randReaderPool = sync.Pool{
	New: func() any {
		return &pooledRandomReader{pos: 4096}
	},
}

// FastRandomHex generates n cryptographically random bytes encoded as 2*n hex
// characters while amortizing crypto/rand syscalls across a 4 KiB pool.
func FastRandomHex(n int) string {
	if n <= 0 {
		return ""
	}
	if n > 64 {
		return RandomHex(n)
	}
	var raw [64]byte
	var hexOut [128]byte

	r := randReaderPool.Get().(*pooledRandomReader)
	if r.pos+n > len(r.buf) {
		if _, err := io.ReadFull(rand.Reader, r.buf[:]); err != nil {
			r.pos = len(r.buf)
			randReaderPool.Put(r)
			return RandomHex(n)
		}
		r.pos = 0
	}
	copy(raw[:n], r.buf[r.pos:r.pos+n])
	r.pos += n
	randReaderPool.Put(r)

	hex.Encode(hexOut[:n*2], raw[:n])
	return string(hexOut[:n*2])
}

// FastRandomHexInto writes 2*n cryptographically random hex bytes into dst
// (which must have length >= 2*n) with zero heap allocations.
func FastRandomHexInto(dst []byte, n int) int {
	if n <= 0 || n > 64 || len(dst) < n*2 {
		return 0
	}
	var raw [64]byte
	r := randReaderPool.Get().(*pooledRandomReader)
	if r.pos+n > len(r.buf) {
		if _, err := io.ReadFull(rand.Reader, r.buf[:]); err != nil {
			r.pos = len(r.buf)
			randReaderPool.Put(r)
			_, _ = rand.Read(raw[:n])
			hex.Encode(dst[:n*2], raw[:n])
			return n * 2
		}
		r.pos = 0
	}
	copy(raw[:n], r.buf[r.pos:r.pos+n])
	r.pos += n
	randReaderPool.Put(r)
	hex.Encode(dst[:n*2], raw[:n])
	return n * 2
}

type pooledMAC struct {
	mac     hash.Hash
	sum     [sha256.Size]byte
	scratch [128]byte
}

// Verifier precompiles provider metadata, canonical header names, decoded keys,
// and pooled HMAC-SHA256 states so inbound signature verification runs with
// zero heap allocations per request.
type Verifier struct {
	provider        string
	secret          string
	canonicalHeader string
	tolerance       time.Duration
	macPool         sync.Pool
	hasMACKey       bool
	edPubKey        ed25519.PublicKey
	edFallbackPub   ed25519.PublicKey
	gitlabDigest    [sha256.Size]byte
	msgBufPool      sync.Pool
}

// NewVerifier creates a reusable zero-allocation verifier for a provider+secret.
func NewVerifier(provider, secret string, tolerance time.Duration) *Verifier {
	norm := NormalizeProvider(provider)
	if tolerance <= 0 {
		tolerance = 5 * time.Minute
	}
	trimmedSecret := strings.TrimSpace(secret)
	v := &Verifier{
		provider:  norm,
		secret:    trimmedSecret,
		tolerance: tolerance,
	}
	if norm != "" {
		v.canonicalHeader = textproto.CanonicalMIMEHeaderKey(DefaultHeader(norm))
	}
	if trimmedSecret == "" || norm == "" {
		return v
	}

	switch norm {
	case ProviderStandardWebhooks:
		if key, err := DecodeStandardWebhookKey(trimmedSecret); err == nil {
			keyCopy := append([]byte(nil), key...)
			v.hasMACKey = true
			v.macPool.New = func() any {
				return &pooledMAC{mac: hmac.New(sha256.New, keyCopy)}
			}
		}
	case ProviderDiscord:
		trimmedKey := strings.TrimPrefix(trimmedSecret, "0x")
		if rawHex, err := hex.DecodeString(trimmedKey); err == nil && len(rawHex) == ed25519.PublicKeySize {
			v.edPubKey = ed25519.PublicKey(rawHex)
		}
		v.edFallbackPub, _ = deriveEd25519Keypair(trimmedSecret)
		v.msgBufPool.New = func() any {
			b := make([]byte, 0, 4096)
			return &b
		}
	case ProviderGitLab:
		v.gitlabDigest = sha256.Sum256([]byte(trimmedSecret))
	default:
		keyCopy := []byte(trimmedSecret)
		v.hasMACKey = true
		v.macPool.New = func() any {
			return &pooledMAC{mac: hmac.New(sha256.New, keyCopy)}
		}
	}
	return v
}

func trimSpaceASCII(s string) string {
	start := 0
	for start < len(s) && (s[start] == ' ' || s[start] == '\t' || s[start] == '\r' || s[start] == '\n') {
		start++
	}
	end := len(s)
	for end > start && (s[end-1] == ' ' || s[end-1] == '\t' || s[end-1] == '\r' || s[end-1] == '\n') {
		end--
	}
	return s[start:end]
}

func fromHexByte(c byte) (byte, bool) {
	switch {
	case '0' <= c && c <= '9':
		return c - '0', true
	case 'a' <= c && c <= 'f':
		return c - 'a' + 10, true
	case 'A' <= c && c <= 'F':
		return c - 'A' + 10, true
	default:
		return 0, false
	}
}

func decodeHex32(s string, dst *[sha256.Size]byte) bool {
	if len(s) != sha256.Size*2 {
		return false
	}
	for i := 0; i < sha256.Size; i++ {
		hi, ok1 := fromHexByte(s[i*2])
		lo, ok2 := fromHexByte(s[i*2+1])
		if !ok1 || !ok2 {
			return false
		}
		dst[i] = (hi << 4) | lo
	}
	return true
}

func decodeHex64(s string, dst *[ed25519.SignatureSize]byte) bool {
	if len(s) != ed25519.SignatureSize*2 {
		return false
	}
	for i := 0; i < ed25519.SignatureSize; i++ {
		hi, ok1 := fromHexByte(s[i*2])
		lo, ok2 := fromHexByte(s[i*2+1])
		if !ok1 || !ok2 {
			return false
		}
		dst[i] = (hi << 4) | lo
	}
	return true
}

func decodeBase6432(s string, dst *[sha256.Size]byte) bool {
	if len(s) < 42 || len(s) > 48 {
		return false
	}
	var src [48]byte
	n := copy(src[:], s)
	var out [48]byte
	decLen, err := base64.StdEncoding.Decode(out[:], src[:n])
	if err != nil {
		decLen, err = base64.RawStdEncoding.Decode(out[:], src[:n])
	}
	if err != nil || decLen != sha256.Size {
		return false
	}
	copy(dst[:], out[:sha256.Size])
	return true
}

func writeStrToHash(h hash.Hash, s string, scratch *[128]byte) {
	for len(s) > 0 {
		n := copy(scratch[:], s)
		_, _ = h.Write(scratch[:n])
		s = s[n:]
	}
}

func (v *Verifier) computeMAC(dst *[sha256.Size]byte, s1 string, sep1 byte, s2 string, sep2 byte, payload []byte) {
	pm := v.macPool.Get().(*pooledMAC)
	pm.mac.Reset()
	if len(s1) > 0 {
		writeStrToHash(pm.mac, s1, &pm.scratch)
	}
	if sep1 != 0 {
		pm.scratch[0] = sep1
		_, _ = pm.mac.Write(pm.scratch[:1])
	}
	if len(s2) > 0 {
		writeStrToHash(pm.mac, s2, &pm.scratch)
	}
	if sep2 != 0 {
		pm.scratch[0] = sep2
		_, _ = pm.mac.Write(pm.scratch[:1])
	}
	if len(payload) > 0 {
		_, _ = pm.mac.Write(payload)
	}
	pm.mac.Sum(pm.sum[:0])
	*dst = pm.sum
	v.macPool.Put(pm)
}

func headerCanonical(h http.Header, canonicalKey string) string {
	if h == nil {
		return ""
	}
	if vals := h[canonicalKey]; len(vals) > 0 {
		return vals[0]
	}
	return ""
}

func checkUnixTolerance(raw string, now time.Time, tolerance time.Duration) bool {
	ts, err := strconv.ParseInt(trimSpaceASCII(raw), 10, 64)
	if err != nil || ts <= 0 {
		return false
	}
	diffSec := now.Unix() - ts
	if diffSec < 0 {
		diffSec = -diffSec
	}
	tolSec := int64(tolerance / time.Second)
	if diffSec < tolSec {
		return true
	}
	diff := now.UTC().Sub(time.Unix(ts, 0).UTC())
	if diff < 0 {
		diff = -diff
	}
	return diff <= tolerance
}

// CanonicalHeader returns the canonical HTTP header name for this provider's
// primary signature header.
func (v *Verifier) CanonicalHeader() string {
	return v.canonicalHeader
}

// Provider returns the normalized provider identifier.
func (v *Verifier) Provider() string {
	return v.provider
}

// HasSecret reports whether signature enforcement is active for this verifier.
func (v *Verifier) HasSecret() bool {
	return v.secret != ""
}

// SecondaryHeaders returns optional (timestampHeader, messageIDHeader) names
// needed by multi-header providers (Slack, Standard Webhooks, Discord, Twitch).
func (v *Verifier) SecondaryHeaders() (tsHeader, msgIDHeader string) {
	switch v.provider {
	case ProviderSlack:
		return "X-Slack-Request-Timestamp", ""
	case ProviderStandardWebhooks:
		return "Webhook-Timestamp", "Webhook-Id"
	case ProviderDiscord:
		return "X-Signature-Timestamp", ""
	case ProviderTwitch:
		return "Twitch-Eventsub-Message-Timestamp", "Twitch-Eventsub-Message-Id"
	default:
		return "", ""
	}
}

// Verify verifies headers+payload against the precompiled Verifier configuration.
func (v *Verifier) Verify(headers http.Header, payload []byte, now time.Time) VerifyResult {
	if v.secret == "" {
		return VerifyResult{Valid: true, Reason: "unconfigured", Details: "No signing secret configured"}
	}
	if v.provider == "" {
		return VerifyResult{Valid: false, Reason: "unsupported_provider", Details: "Unsupported provider"}
	}
	rawSig := headerCanonical(headers, v.canonicalHeader)
	tsKey, idKey := v.SecondaryHeaders()
	var tsRaw, msgID string
	if tsKey != "" {
		tsRaw = headerCanonical(headers, tsKey)
	}
	if idKey != "" {
		msgID = headerCanonical(headers, idKey)
	}
	return v.VerifyFast(rawSig, tsRaw, msgID, payload, now)
}

// VerifyFast verifies raw signature, optional timestamp, and optional message ID
// strings directly without an http.Header map, allocating 0 bytes on the hot path.
func (v *Verifier) VerifyFast(rawSig, tsHeader, msgIDHeader string, payload []byte, now time.Time) VerifyResult {
	if v.secret == "" {
		return VerifyResult{Valid: true, Reason: "unconfigured", Details: "No signing secret configured"}
	}
	if v.provider == "" {
		return VerifyResult{Valid: false, Reason: "unsupported_provider", Details: "Unsupported provider"}
	}
	rawSig = trimSpaceASCII(rawSig)
	if rawSig == "" {
		return VerifyResult{Valid: false, Reason: "signature_missing", Details: "Missing signature header"}
	}

	switch v.provider {
	case ProviderStripe:
		var tsRaw string
		var candidates [8][sha256.Size]byte
		candCount := 0
		rest := rawSig
		for rest != "" {
			var part string
			if idx := strings.IndexByte(rest, ','); idx >= 0 {
				part = rest[:idx]
				rest = rest[idx+1:]
			} else {
				part = rest
				rest = ""
			}
			part = trimSpaceASCII(part)
			eq := strings.IndexByte(part, '=')
			if eq <= 0 {
				continue
			}
			k := trimSpaceASCII(part[:eq])
			val := trimSpaceASCII(part[eq+1:])
			if k == "t" {
				tsRaw = val
			} else if k == "v1" && candCount < len(candidates) {
				if decodeHex32(val, &candidates[candCount]) {
					candCount++
				}
			}
		}
		if tsRaw == "" || candCount == 0 {
			return VerifyResult{Valid: false, Reason: "signature_invalid", Details: "Malformed Stripe-Signature header"}
		}
		if !checkUnixTolerance(tsRaw, now, v.tolerance) {
			return VerifyResult{Valid: false, Reason: "signature_timestamp_expired", Details: "Stripe timestamp outside tolerance window"}
		}
		var expected [sha256.Size]byte
		v.computeMAC(&expected, tsRaw, '.', "", 0, payload)
		for i := 0; i < candCount; i++ {
			if hmac.Equal(candidates[i][:], expected[:]) {
				return VerifyResult{Valid: true, Reason: "verified", Details: "Valid Stripe v1 HMAC-SHA256 signature"}
			}
		}
		return VerifyResult{Valid: false, Reason: "signature_invalid", Details: "Stripe HMAC digest mismatch"}

	case ProviderShopify:
		var dec [sha256.Size]byte
		if !decodeBase6432(rawSig, &dec) {
			return VerifyResult{Valid: false, Reason: "signature_invalid", Details: "Invalid Shopify base64 signature"}
		}
		var expected [sha256.Size]byte
		v.computeMAC(&expected, "", 0, "", 0, payload)
		if hmac.Equal(dec[:], expected[:]) {
			return VerifyResult{Valid: true, Reason: "verified", Details: "Valid Shopify Base64 HMAC-SHA256 signature"}
		}
		return VerifyResult{Valid: false, Reason: "signature_invalid", Details: "Shopify HMAC digest mismatch"}

	case ProviderSlack:
		tsRaw := trimSpaceASCII(tsHeader)
		if tsRaw == "" {
			return VerifyResult{Valid: false, Reason: "signature_missing", Details: "Missing X-Slack-Request-Timestamp header"}
		}
		if !checkUnixTolerance(tsRaw, now, v.tolerance) {
			return VerifyResult{Valid: false, Reason: "signature_timestamp_expired", Details: "Slack timestamp outside tolerance window"}
		}
		if !strings.HasPrefix(rawSig, "v0=") {
			return VerifyResult{Valid: false, Reason: "signature_invalid", Details: "Slack signature must start with v0="}
		}
		var dec [sha256.Size]byte
		if !decodeHex32(rawSig[3:], &dec) {
			return VerifyResult{Valid: false, Reason: "signature_invalid", Details: "Malformed Slack hex digest"}
		}
		var expected [sha256.Size]byte
		v.computeMAC(&expected, "v0", ':', tsRaw, ':', payload)
		if hmac.Equal(dec[:], expected[:]) {
			return VerifyResult{Valid: true, Reason: "verified", Details: "Valid Slack v0 HMAC-SHA256 signature"}
		}
		return VerifyResult{Valid: false, Reason: "signature_invalid", Details: "Slack HMAC digest mismatch"}

	case ProviderStandardWebhooks:
		msgID := trimSpaceASCII(msgIDHeader)
		tsRaw := trimSpaceASCII(tsHeader)
		if msgID == "" || tsRaw == "" {
			return VerifyResult{Valid: false, Reason: "signature_missing", Details: "Missing webhook-id or webhook-timestamp header"}
		}
		if !checkUnixTolerance(tsRaw, now, v.tolerance) {
			return VerifyResult{Valid: false, Reason: "signature_timestamp_expired", Details: "Standard Webhooks timestamp outside tolerance window"}
		}
		if !v.hasMACKey {
			return VerifyResult{Valid: false, Reason: "invalid_secret", Details: "Invalid Standard Webhooks signing secret"}
		}
		var expected [sha256.Size]byte
		v.computeMAC(&expected, msgID, '.', tsRaw, '.', payload)
		rest := rawSig
		for rest != "" {
			i := 0
			for i < len(rest) && (rest[i] == ' ' || rest[i] == '\t') {
				i++
			}
			rest = rest[i:]
			if rest == "" {
				break
			}
			end := 0
			for end < len(rest) && rest[end] != ' ' && rest[end] != '\t' {
				end++
			}
			tok := rest[:end]
			rest = rest[end:]
			if len(tok) > 3 && tok[0] == 'v' && tok[1] == '1' && tok[2] == ',' {
				var dec [sha256.Size]byte
				if decodeBase6432(tok[3:], &dec) && hmac.Equal(dec[:], expected[:]) {
					return VerifyResult{Valid: true, Reason: "verified", Details: "Valid Standard Webhooks v1 signature"}
				}
			}
		}
		return VerifyResult{Valid: false, Reason: "signature_invalid", Details: "Standard Webhooks signature mismatch"}

	case ProviderDiscord:
		tsRaw := trimSpaceASCII(tsHeader)
		if tsRaw == "" {
			return VerifyResult{Valid: false, Reason: "signature_missing", Details: "Missing X-Signature-Timestamp header"}
		}
		if !checkUnixTolerance(tsRaw, now, v.tolerance) {
			return VerifyResult{Valid: false, Reason: "signature_timestamp_expired", Details: "Discord timestamp outside tolerance window"}
		}
		var sigArr [ed25519.SignatureSize]byte
		if !decodeHex64(rawSig, &sigArr) {
			return VerifyResult{Valid: false, Reason: "signature_invalid", Details: "Malformed Ed25519 signature"}
		}
		bufPtr := v.msgBufPool.Get().(*[]byte)
		msg := (*bufPtr)[:0]
		if cap(msg) < len(tsRaw)+len(payload) {
			msg = make([]byte, 0, len(tsRaw)+len(payload))
		}
		msg = append(msg, tsRaw...)
		msg = append(msg, payload...)
		ok := (len(v.edPubKey) == ed25519.PublicKeySize && ed25519.Verify(v.edPubKey, msg, sigArr[:])) ||
			(len(v.edFallbackPub) == ed25519.PublicKeySize && ed25519.Verify(v.edFallbackPub, msg, sigArr[:]))
		if cap(msg) <= 256*1024 {
			*bufPtr = msg[:0]
			v.msgBufPool.Put(bufPtr)
		}
		if ok {
			return VerifyResult{Valid: true, Reason: "verified", Details: "Valid Discord Ed25519 signature"}
		}
		return VerifyResult{Valid: false, Reason: "signature_invalid", Details: "Discord Ed25519 signature mismatch"}

	case ProviderPaddle:
		var tsRaw string
		var candidates [8][sha256.Size]byte
		candCount := 0
		rest := rawSig
		for rest != "" {
			sep := -1
			for i := 0; i < len(rest); i++ {
				if rest[i] == ';' || rest[i] == ',' {
					sep = i
					break
				}
			}
			var part string
			if sep >= 0 {
				part = rest[:sep]
				rest = rest[sep+1:]
			} else {
				part = rest
				rest = ""
			}
			part = trimSpaceASCII(part)
			eq := strings.IndexByte(part, '=')
			if eq <= 0 {
				continue
			}
			k := trimSpaceASCII(part[:eq])
			val := trimSpaceASCII(part[eq+1:])
			if k == "ts" {
				tsRaw = val
			} else if k == "h1" && candCount < len(candidates) {
				if decodeHex32(val, &candidates[candCount]) {
					candCount++
				}
			}
		}
		if tsRaw == "" || candCount == 0 {
			return VerifyResult{Valid: false, Reason: "signature_invalid", Details: "Malformed Paddle-Signature header"}
		}
		if !checkUnixTolerance(tsRaw, now, v.tolerance) {
			return VerifyResult{Valid: false, Reason: "signature_timestamp_expired", Details: "Paddle timestamp outside tolerance window"}
		}
		var expected [sha256.Size]byte
		v.computeMAC(&expected, tsRaw, ':', "", 0, payload)
		for i := 0; i < candCount; i++ {
			if hmac.Equal(candidates[i][:], expected[:]) {
				return VerifyResult{Valid: true, Reason: "verified", Details: "Valid Paddle HMAC-SHA256 signature"}
			}
		}
		return VerifyResult{Valid: false, Reason: "signature_invalid", Details: "Paddle HMAC digest mismatch"}

	case ProviderTwitch:
		msgID := trimSpaceASCII(msgIDHeader)
		tsRaw := trimSpaceASCII(tsHeader)
		if msgID == "" || tsRaw == "" {
			return VerifyResult{Valid: false, Reason: "signature_missing", Details: "Missing Twitch EventSub ID or timestamp header"}
		}
		parsedTS, err := time.Parse(time.RFC3339Nano, tsRaw)
		if err != nil {
			parsedTS, err = time.Parse(time.RFC3339, tsRaw)
		}
		if err != nil {
			return VerifyResult{Valid: false, Reason: "signature_timestamp_expired", Details: "Invalid Twitch RFC3339 timestamp"}
		}
		diff := now.UTC().Sub(parsedTS.UTC())
		if diff < 0 {
			diff = -diff
		}
		if diff > v.tolerance {
			return VerifyResult{Valid: false, Reason: "signature_timestamp_expired", Details: "Twitch timestamp outside tolerance window"}
		}
		if len(rawSig) < 7 || !strings.EqualFold(rawSig[:7], "sha256=") {
			return VerifyResult{Valid: false, Reason: "signature_invalid", Details: "Twitch signature must start with sha256="}
		}
		var dec [sha256.Size]byte
		if !decodeHex32(rawSig[7:], &dec) {
			return VerifyResult{Valid: false, Reason: "signature_invalid", Details: "Malformed Twitch signature hex"}
		}
		var expected [sha256.Size]byte
		v.computeMAC(&expected, msgID, 0, tsRaw, 0, payload)
		if hmac.Equal(dec[:], expected[:]) {
			return VerifyResult{Valid: true, Reason: "verified", Details: "Valid Twitch EventSub HMAC-SHA256 signature"}
		}
		return VerifyResult{Valid: false, Reason: "signature_invalid", Details: "Twitch HMAC digest mismatch"}

	case ProviderGitLab:
		var buf [128]byte
		var candDigest [sha256.Size]byte
		if len(rawSig) <= len(buf) {
			n := copy(buf[:], rawSig)
			candDigest = sha256.Sum256(buf[:n])
		} else {
			candDigest = sha256.Sum256([]byte(rawSig))
		}
		if hmac.Equal(candDigest[:], v.gitlabDigest[:]) {
			return VerifyResult{Valid: true, Reason: "verified", Details: "Valid GitLab webhook token"}
		}
		return VerifyResult{Valid: false, Reason: "signature_invalid", Details: "GitLab token mismatch"}

	default:
		trimmed := rawSig
		if idx := strings.IndexByte(trimmed, '='); idx >= 0 {
			trimmed = trimSpaceASCII(trimmed[idx+1:])
		}
		var dec [sha256.Size]byte
		if !decodeHex32(trimmed, &dec) {
			return VerifyResult{Valid: false, Reason: "signature_invalid", Details: "Malformed hex SHA-256 signature"}
		}
		var expected [sha256.Size]byte
		v.computeMAC(&expected, "", 0, "", 0, payload)
		if hmac.Equal(dec[:], expected[:]) {
			return VerifyResult{Valid: true, Reason: "verified", Details: "Valid HMAC-SHA256 signature"}
		}
		return VerifyResult{Valid: false, Reason: "signature_invalid", Details: "HMAC-SHA256 digest mismatch"}
	}
}

// OutboundSigner signs forwarded webhook payloads with Standard Webhooks v1.0
// using pooled HMAC states and zero payload copies.
type OutboundSigner struct {
	macPool sync.Pool
	enabled bool
}

func NewOutboundSigner(secret string) *OutboundSigner {
	s := &OutboundSigner{}
	key, err := DecodeStandardWebhookKey(secret)
	if err != nil {
		return s
	}
	keyCopy := append([]byte(nil), key...)
	s.enabled = true
	s.macPool.New = func() any {
		return &pooledMAC{mac: hmac.New(sha256.New, keyCopy)}
	}
	return s
}

func (s *OutboundSigner) Enabled() bool { return s != nil && s.enabled }

func (s *OutboundSigner) Apply(req *http.Request, deliveryID string, payload []byte, now time.Time) {
	if s == nil || !s.enabled {
		return
	}
	msgID := "msg_" + deliveryID
	var tsBuf [24]byte
	tsStr := string(strconv.AppendInt(tsBuf[:0], now.UTC().Unix(), 10))

	pm := s.macPool.Get().(*pooledMAC)
	pm.mac.Reset()
	writeStrToHash(pm.mac, msgID, &pm.scratch)
	pm.scratch[0] = '.'
	_, _ = pm.mac.Write(pm.scratch[:1])
	writeStrToHash(pm.mac, tsStr, &pm.scratch)
	pm.scratch[0] = '.'
	_, _ = pm.mac.Write(pm.scratch[:1])
	_, _ = pm.mac.Write(payload)
	pm.mac.Sum(pm.sum[:0])

	var stdBuf [3 + 44]byte
	stdBuf[0] = 'v'
	stdBuf[1] = '1'
	stdBuf[2] = ','
	base64.StdEncoding.Encode(stdBuf[3:], pm.sum[:])
	stdSig := string(stdBuf[:])

	pm.mac.Reset()
	_, _ = pm.mac.Write(payload)
	pm.mac.Sum(pm.sum[:0])
	var hexBuf [7 + 64]byte
	copy(hexBuf[:7], "sha256=")
	hex.Encode(hexBuf[7:], pm.sum[:])
	hexSig := string(hexBuf[:])
	s.macPool.Put(pm)

	req.Header["Webhook-Id"] = []string{msgID}
	req.Header["Webhook-Timestamp"] = []string{tsStr}
	req.Header["Webhook-Signature"] = []string{stdSig}
	req.Header["X-Hookguard-Signature-256"] = []string{hexSig}
}
