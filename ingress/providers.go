package main

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/textproto"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	providerGeneric          = "generic"
	providerStripe           = "stripe"
	providerGitHub           = "github"
	providerShopify          = "shopify"
	providerSlack            = "slack"
	providerStandardWebhooks = "standard_webhooks"
	providerLinear           = "linear"
	providerDiscord          = "discord"
	providerPaddle           = "paddle"
	providerTwitch           = "twitch"
	providerGitLab           = "gitlab"
	providerSentry           = "sentry"
	providerVercel           = "vercel"
	providerTwilio           = "twilio"
	providerTelegram         = "telegram"
	providerBitbucket        = "bitbucket"

	defaultTimestampToleranceSec = 300
	maxTimestampToleranceSec     = 86400
)

type signatureCheckResult struct {
	Valid   bool
	Reason  string // "signature_missing", "signature_invalid", "signature_timestamp_expired"
	Message string
}

var ed25519MsgPool = sync.Pool{
	New: func() any {
		b := make([]byte, 0, 4096)
		return &b
	},
}

func normalizeIngressProvider(raw string) string {
	switch raw {
	case "", providerGeneric:
		return providerGeneric
	case providerStripe:
		return providerStripe
	case providerGitHub:
		return providerGitHub
	case providerShopify:
		return providerShopify
	case providerSlack:
		return providerSlack
	case providerStandardWebhooks:
		return providerStandardWebhooks
	case providerLinear:
		return providerLinear
	case providerDiscord:
		return providerDiscord
	case providerPaddle:
		return providerPaddle
	case providerTwitch:
		return providerTwitch
	case providerGitLab:
		return providerGitLab
	case providerSentry:
		return providerSentry
	case providerVercel:
		return providerVercel
	case providerTwilio:
		return providerTwilio
	case providerTelegram:
		return providerTelegram
	case providerBitbucket:
		return providerBitbucket
	}
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", providerGeneric:
		return providerGeneric
	case providerStripe:
		return providerStripe
	case providerGitHub:
		return providerGitHub
	case providerShopify:
		return providerShopify
	case providerSlack:
		return providerSlack
	case providerStandardWebhooks, "svix", "standard-webhooks", "resend", "clerk", "openai", "supabase":
		return providerStandardWebhooks
	case providerLinear:
		return providerLinear
	case providerDiscord:
		return providerDiscord
	case providerPaddle:
		return providerPaddle
	case providerTwitch:
		return providerTwitch
	case providerGitLab:
		return providerGitLab
	case providerSentry:
		return providerSentry
	case providerVercel:
		return providerVercel
	case providerTwilio:
		return providerTwilio
	case providerTelegram:
		return providerTelegram
	case providerBitbucket:
		return providerBitbucket
	default:
		return providerGeneric
	}
}

func defaultSignatureHeaderForProvider(provider string) string {
	switch normalizeIngressProvider(provider) {
	case providerStripe:
		return "Stripe-Signature"
	case providerGitHub:
		return "X-Hub-Signature-256"
	case providerShopify:
		return "X-Shopify-Hmac-Sha256"
	case providerSlack:
		return "X-Slack-Signature"
	case providerStandardWebhooks:
		return "webhook-signature"
	case providerLinear:
		return "Linear-Signature"
	case providerDiscord:
		return "X-Signature-Ed25519"
	case providerPaddle:
		return "Paddle-Signature"
	case providerTwitch:
		return "Twitch-Eventsub-Message-Signature"
	case providerGitLab:
		return "X-Gitlab-Token"
	case providerSentry:
		return "Sentry-Hook-Signature"
	case providerVercel:
		return "X-Vercel-Signature"
	case providerTwilio:
		return "X-Twilio-Signature"
	case providerTelegram:
		return "X-Telegram-Bot-Api-Secret-Token"
	case providerBitbucket:
		return "X-Hub-Signature"
	default:
		return defaultIngressSignatureHeader
	}
}

// getHeaderCanonical reads an already-canonicalized header key directly from
// http.Header without calling textproto.CanonicalMIMEHeaderKey on every lookup.
func getHeaderCanonical(headers http.Header, canonicalKey string) string {
	if headers == nil {
		return ""
	}
	if vals := headers[canonicalKey]; len(vals) > 0 {
		return vals[0]
	}
	return ""
}

func getHeaderFast(headers http.Header, rawOrCanonical string) string {
	if headers == nil || rawOrCanonical == "" {
		return ""
	}
	if vals := headers[rawOrCanonical]; len(vals) > 0 {
		return vals[0]
	}
	return headers.Get(rawOrCanonical)
}

func effectiveTimestampTolerance(toleranceSec int) time.Duration {
	if toleranceSec <= 0 {
		return time.Duration(defaultTimestampToleranceSec) * time.Second
	}
	if toleranceSec > maxTimestampToleranceSec {
		toleranceSec = maxTimestampToleranceSec
	}
	return time.Duration(toleranceSec) * time.Second
}

func isTimestampWithinTolerance(unixSeconds int64, now time.Time, tolerance time.Duration) bool {
	if unixSeconds <= 0 {
		return false
	}
	diffSec := now.Unix() - unixSeconds
	if diffSec < 0 {
		diffSec = -diffSec
	}
	tolSec := int64(tolerance / time.Second)
	if diffSec < tolSec {
		return true
	}
	ts := time.Unix(unixSeconds, 0).UTC()
	diff := now.UTC().Sub(ts)
	if diff < 0 {
		diff = -diff
	}
	return diff <= tolerance
}

func computeHMACSHA256(key []byte, data []byte) []byte {
	var sum [sha256.Size]byte
	computeHMACSHA256Parts(key, &sum, data, nil, nil)
	out := make([]byte, sha256.Size)
	copy(out, sum[:])
	return out
}

func decodeStandardWebhookSecret(secret string) ([]byte, error) {
	trimmed := strings.TrimSpace(secret)
	if trimmed == "" {
		return nil, fmt.Errorf("empty signing secret")
	}
	if strings.HasPrefix(trimmed, "whsec_") {
		encoded := trimmed[len("whsec_"):]
		decoded, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil {
			decoded, err = base64.RawStdEncoding.DecodeString(encoded)
			if err != nil {
				return nil, fmt.Errorf("invalid base64 whsec_ secret: %w", err)
			}
		}
		if len(decoded) == 0 {
			return nil, fmt.Errorf("empty decoded whsec_ secret")
		}
		return decoded, nil
	}
	return []byte(trimmed), nil
}

// decodeStandardWebhookSecretStack decodes a whsec_ or raw signing secret into
// a caller-provided stack buffer to avoid heap allocation on hot paths.
func decodeStandardWebhookSecretStack(secret string, buf *[128]byte) ([]byte, error) {
	trimmed := strings.TrimSpace(secret)
	if trimmed == "" {
		return nil, fmt.Errorf("empty signing secret")
	}
	if strings.HasPrefix(trimmed, "whsec_") {
		encoded := trimmed[len("whsec_"):]
		if base64.StdEncoding.DecodedLen(len(encoded)) <= len(buf) {
			n, err := base64.StdEncoding.Decode(buf[:], stringBytesReadOnly(encoded, buf[:0]))
			if err != nil {
				n, err = base64.RawStdEncoding.Decode(buf[:], []byte(encoded))
			}
			if err != nil {
				return nil, fmt.Errorf("invalid base64 whsec_ secret: %w", err)
			}
			if n == 0 {
				return nil, fmt.Errorf("empty decoded whsec_ secret")
			}
			return buf[:n], nil
		}
		return decodeStandardWebhookSecret(trimmed)
	}
	if len(trimmed) <= len(buf) {
		n := copy(buf[:], trimmed)
		return buf[:n], nil
	}
	return []byte(trimmed), nil
}

func stringBytesReadOnly(s string, _ []byte) []byte {
	return []byte(s)
}

// decodeHex32Stack decodes a 64-char hex string into dst without heap allocations.
func decodeHex32Stack(s string, dst *[sha256.Size]byte) bool {
	if len(s) != sha256.Size*2 {
		return false
	}
	for i := 0; i < sha256.Size; i++ {
		hi, ok1 := fromHexChar(s[i*2])
		lo, ok2 := fromHexChar(s[i*2+1])
		if !ok1 || !ok2 {
			return false
		}
		dst[i] = (hi << 4) | lo
	}
	return true
}

func decodeHex64Stack(s string, dst *[ed25519.SignatureSize]byte) bool {
	if len(s) != ed25519.SignatureSize*2 {
		return false
	}
	for i := 0; i < ed25519.SignatureSize; i++ {
		hi, ok1 := fromHexChar(s[i*2])
		lo, ok2 := fromHexChar(s[i*2+1])
		if !ok1 || !ok2 {
			return false
		}
		dst[i] = (hi << 4) | lo
	}
	return true
}

func fromHexChar(c byte) (byte, bool) {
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

func decodeBase6432Stack(s string, dst *[sha256.Size]byte) bool {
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

func decodeBase64SecretStack(encoded string, dst *[128]byte) ([]byte, error) {
	if len(encoded) == 0 {
		return nil, fmt.Errorf("empty decoded whsec_ secret")
	}
	if len(encoded) <= 172 {
		var src [172]byte
		n := copy(src[:], encoded)
		decLen, err := base64.StdEncoding.Decode(dst[:], src[:n])
		if err != nil {
			decLen, err = base64.RawStdEncoding.Decode(dst[:], src[:n])
		}
		if err != nil {
			return nil, fmt.Errorf("invalid base64 whsec_ secret: %w", err)
		}
		if decLen == 0 {
			return nil, fmt.Errorf("empty decoded whsec_ secret")
		}
		return dst[:decLen], nil
	}
	decoded, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		decoded, err = base64.RawStdEncoding.DecodeString(encoded)
	}
	if err != nil {
		return nil, fmt.Errorf("invalid base64 whsec_ secret: %w", err)
	}
	if len(decoded) == 0 {
		return nil, fmt.Errorf("empty decoded whsec_ secret")
	}
	return decoded, nil
}

func trimASCIISpace(s string) string {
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

// collectPolicySecretsStack collects up to 2 deduplicated non-empty secrets on
// the stack without allocating a map or slice (covering 99.99% of endpoints).
func collectPolicySecretsStack(policy ingressEndpointPolicy, stack *[2]string) []string {
	if len(policy.hmacSecrets) == 0 && policy.hmacSecret == "" {
		return nil
	}
	if len(policy.hmacSecrets) == 1 && policy.hmacSecret == "" {
		s := trimASCIISpace(policy.hmacSecrets[0])
		if s == "" {
			return nil
		}
		stack[0] = s
		return stack[:1]
	}
	if len(policy.hmacSecrets) == 0 {
		s := trimASCIISpace(policy.hmacSecret)
		if s == "" {
			return nil
		}
		stack[0] = s
		return stack[:1]
	}
	if len(policy.hmacSecrets) <= 2 {
		count := 0
		add := func(raw string) {
			s := trimASCIISpace(raw)
			if s == "" {
				return
			}
			for i := 0; i < count; i++ {
				if stack[i] == s {
					return
				}
			}
			if count < len(stack) {
				stack[count] = s
				count++
			}
		}
		for _, s := range policy.hmacSecrets {
			add(s)
		}
		if policy.hmacSecret != "" && count < len(stack) {
			add(policy.hmacSecret)
		}
		if len(policy.hmacSecrets) < 2 || policy.hmacSecret == "" || count <= 2 {
			return stack[:count]
		}
	}
	return effectiveHMACSecrets(policy)
}

// prepareIngressPolicy precomputes canonical signature header names and decoded
// cryptographic key material once on policy load/cache insertion.
func prepareIngressPolicy(policy *ingressEndpointPolicy) {
	policy.provider = normalizeIngressProvider(policy.provider)
	hdr := trimASCIISpace(policy.signatureHeader)
	if hdr == "" {
		hdr = defaultSignatureHeaderForProvider(policy.provider)
	}
	policy.canonicalSigHeader = textproto.CanonicalMIMEHeaderKey(hdr)

	var secretStack [2]string
	secrets := collectPolicySecretsStack(*policy, &secretStack)
	if len(secrets) == 0 {
		return
	}

	switch policy.provider {
	case providerStandardWebhooks:
		policy.preparedSecrets = make([][]byte, 0, len(secrets))
		for _, s := range secrets {
			if decoded, err := decodeStandardWebhookSecret(s); err == nil {
				policy.preparedSecrets = append(policy.preparedSecrets, decoded)
			}
		}
	case providerDiscord:
		policy.preparedEd25519 = make([]ed25519.PublicKey, 0, len(secrets))
		for _, s := range secrets {
			if pub, ok := decodeEd25519PublicKeyHex(s); ok {
				policy.preparedEd25519 = append(policy.preparedEd25519, pub)
			}
		}
	case providerGitLab, providerTelegram:
		policy.preparedGitLabDigests = make([][32]byte, 0, len(secrets))
		for _, s := range secrets {
			policy.preparedGitLabDigests = append(policy.preparedGitLabDigests, sha256.Sum256([]byte(s)))
		}
	default:
		policy.preparedSecrets = make([][]byte, 0, len(secrets))
		for _, s := range secrets {
			policy.preparedSecrets = append(policy.preparedSecrets, []byte(s))
		}
	}
}

// verifyProviderRequestSignature verifies an inbound HTTP request against the
// endpoint's configured provider verification scheme and active/previous secrets.
func verifyProviderRequestSignature(
	policy ingressEndpointPolicy,
	headers http.Header,
	payload []byte,
	now time.Time,
) signatureCheckResult {
	var secretStack [2]string
	secrets := collectPolicySecretsStack(policy, &secretStack)
	if len(secrets) == 0 {
		return signatureCheckResult{Valid: true}
	}

	provider := normalizeIngressProvider(policy.provider)
	var rawSig string
	if policy.canonicalSigHeader != "" {
		rawSig = getHeaderCanonical(headers, policy.canonicalSigHeader)
	} else {
		sigHeader := trimASCIISpace(policy.signatureHeader)
		if sigHeader == "" {
			switch provider {
			case providerStripe:
				rawSig = getHeaderCanonical(headers, "Stripe-Signature")
			case providerGitHub:
				rawSig = getHeaderCanonical(headers, "X-Hub-Signature-256")
			case providerShopify:
				rawSig = getHeaderCanonical(headers, "X-Shopify-Hmac-Sha256")
			case providerSlack:
				rawSig = getHeaderCanonical(headers, "X-Slack-Signature")
			case providerStandardWebhooks:
				rawSig = getHeaderCanonical(headers, "Webhook-Signature")
			case providerLinear:
				rawSig = getHeaderCanonical(headers, "Linear-Signature")
			case providerDiscord:
				rawSig = getHeaderCanonical(headers, "X-Signature-Ed25519")
			case providerPaddle:
				rawSig = getHeaderCanonical(headers, "Paddle-Signature")
			case providerTwitch:
				rawSig = getHeaderCanonical(headers, "Twitch-Eventsub-Message-Signature")
			case providerGitLab:
				rawSig = getHeaderCanonical(headers, "X-Gitlab-Token")
			case providerSentry:
				rawSig = getHeaderCanonical(headers, "Sentry-Hook-Signature")
			case providerVercel:
				rawSig = getHeaderCanonical(headers, "X-Vercel-Signature")
			case providerTwilio:
				rawSig = getHeaderCanonical(headers, "X-Twilio-Signature")
			case providerTelegram:
				rawSig = getHeaderCanonical(headers, "X-Telegram-Bot-Api-Secret-Token")
			case providerBitbucket:
				rawSig = getHeaderCanonical(headers, "X-Hub-Signature")
			default:
				rawSig = getHeaderCanonical(headers, "X-Hookguard-Signature-256")
			}
		} else {
			rawSig = getHeaderFast(headers, sigHeader)
		}
	}
	tolerance := effectiveTimestampTolerance(policy.timestampToleranceSec)

	switch provider {
	case providerStripe:
		return verifyStripeSignatureFast(secrets, policy.preparedSecrets, rawSig, payload, now, tolerance)
	case providerShopify:
		return verifyShopifySignatureFast(secrets, policy.preparedSecrets, rawSig, payload)
	case providerSlack:
		return verifySlackSignatureFast(
			secrets,
			policy.preparedSecrets,
			rawSig,
			getHeaderCanonical(headers, "X-Slack-Request-Timestamp"),
			payload,
			now,
			tolerance,
		)
	case providerStandardWebhooks:
		return verifyStandardWebhooksSignatureFast(
			secrets,
			policy.preparedSecrets,
			getHeaderCanonical(headers, "Webhook-Id"),
			getHeaderCanonical(headers, "Webhook-Timestamp"),
			rawSig,
			payload,
			now,
			tolerance,
		)
	case providerDiscord:
		return verifyDiscordEd25519SignatureFast(
			secrets,
			policy.preparedEd25519,
			rawSig,
			getHeaderCanonical(headers, "X-Signature-Timestamp"),
			payload,
			now,
			tolerance,
		)
	case providerPaddle:
		return verifyPaddleSignatureFast(
			secrets,
			policy.preparedSecrets,
			rawSig,
			payload,
			now,
			tolerance,
		)
	case providerTwitch:
		return verifyTwitchEventSubSignatureFast(
			secrets,
			policy.preparedSecrets,
			getHeaderCanonical(headers, "Twitch-Eventsub-Message-Id"),
			getHeaderCanonical(headers, "Twitch-Eventsub-Message-Timestamp"),
			rawSig,
			payload,
			now,
			tolerance,
		)
	case providerGitLab, providerTelegram:
		return verifyGitLabTokenFast(secrets, policy.preparedGitLabDigests, rawSig)
	case providerVercel:
		return verifyHMACSHA1HexFast(secrets, policy.preparedSecrets, payload, rawSig)
	case providerTwilio:
		return verifyHMACSHA1Base64Fast(secrets, policy.preparedSecrets, payload, rawSig)
	case providerGitHub, providerLinear, providerSentry, providerBitbucket, providerGeneric:
		if trimASCIISpace(rawSig) == "" {
			return signatureCheckResult{
				Valid:   false,
				Reason:  "signature_missing",
				Message: "Unauthorized: missing signature",
			}
		}
		if !verifyHMACSignaturesFast(secrets, policy.preparedSecrets, payload, rawSig) {
			return signatureCheckResult{
				Valid:   false,
				Reason:  "signature_invalid",
				Message: "Unauthorized: invalid signature",
			}
		}
		return signatureCheckResult{Valid: true}
	default:
		return signatureCheckResult{
			Valid:   false,
			Reason:  "signature_invalid",
			Message: "Unauthorized: unsupported signature provider",
		}
	}
}

func secretToBytesStack(secret string, buf *[128]byte) []byte {
	if len(secret) <= len(buf) {
		n := copy(buf[:], secret)
		return buf[:n]
	}
	return []byte(secret)
}

func verifyStripeSignature(
	secrets []string,
	rawHeader string,
	payload []byte,
	now time.Time,
	tolerance time.Duration,
) signatureCheckResult {
	return verifyStripeSignatureFast(secrets, nil, rawHeader, payload, now, tolerance)
}

func verifyStripeSignatureFast(
	secrets []string,
	prepared [][]byte,
	rawHeader string,
	payload []byte,
	now time.Time,
	tolerance time.Duration,
) signatureCheckResult {
	trimmed := trimASCIISpace(rawHeader)
	if trimmed == "" {
		return signatureCheckResult{
			Valid:   false,
			Reason:  "signature_missing",
			Message: "Unauthorized: missing Stripe-Signature header",
		}
	}

	var timestampRaw string
	var candidates [8][sha256.Size]byte
	candCount := 0
	var extraCandidates [][sha256.Size]byte

	rest := trimmed
	for rest != "" {
		var part string
		if idx := strings.IndexByte(rest, ','); idx >= 0 {
			part = rest[:idx]
			rest = rest[idx+1:]
		} else {
			part = rest
			rest = ""
		}
		part = trimASCIISpace(part)
		eq := strings.IndexByte(part, '=')
		if eq <= 0 {
			continue
		}
		key := trimASCIISpace(part[:eq])
		val := trimASCIISpace(part[eq+1:])
		if key == "t" {
			timestampRaw = val
		} else if key == "v1" {
			var decoded [sha256.Size]byte
			if decodeHex32Stack(val, &decoded) {
				if candCount < len(candidates) {
					candidates[candCount] = decoded
					candCount++
				} else {
					extraCandidates = append(extraCandidates, decoded)
				}
			}
		}
	}

	if timestampRaw == "" || candCount == 0 {
		return signatureCheckResult{
			Valid:   false,
			Reason:  "signature_invalid",
			Message: "Unauthorized: malformed Stripe-Signature header",
		}
	}

	ts, err := strconv.ParseInt(timestampRaw, 10, 64)
	if err != nil || !isTimestampWithinTolerance(ts, now, tolerance) {
		return signatureCheckResult{
			Valid:   false,
			Reason:  "signature_timestamp_expired",
			Message: "Unauthorized: webhook timestamp outside replay tolerance window",
		}
	}

	var expected [sha256.Size]byte
	matchExpected := func() bool {
		for i := 0; i < candCount; i++ {
			if hmac.Equal(candidates[i][:], expected[:]) {
				return true
			}
		}
		for i := range extraCandidates {
			if hmac.Equal(extraCandidates[i][:], expected[:]) {
				return true
			}
		}
		return false
	}

	if len(prepared) > 0 {
		for _, k := range prepared {
			computeHMACSHA256StringParts(k, &expected, timestampRaw, '.', "", 0, payload)
			if matchExpected() {
				return signatureCheckResult{Valid: true}
			}
		}
	} else {
		for _, secret := range secrets {
			computeHMACSHA256StringKeyParts(secret, &expected, timestampRaw, '.', "", 0, payload)
			if matchExpected() {
				return signatureCheckResult{Valid: true}
			}
		}
	}

	return signatureCheckResult{
		Valid:   false,
		Reason:  "signature_invalid",
		Message: "Unauthorized: invalid Stripe signature",
	}
}

func verifyShopifySignature(secrets []string, rawHeader string, payload []byte) signatureCheckResult {
	return verifyShopifySignatureFast(secrets, nil, rawHeader, payload)
}

func verifyShopifySignatureFast(secrets []string, prepared [][]byte, rawHeader string, payload []byte) signatureCheckResult {
	trimmed := trimASCIISpace(rawHeader)
	if trimmed == "" {
		return signatureCheckResult{
			Valid:   false,
			Reason:  "signature_missing",
			Message: "Unauthorized: missing X-Shopify-Hmac-Sha256 header",
		}
	}

	var decoded [sha256.Size]byte
	if !decodeBase6432Stack(trimmed, &decoded) {
		return signatureCheckResult{
			Valid:   false,
			Reason:  "signature_invalid",
			Message: "Unauthorized: invalid Shopify base64 HMAC signature",
		}
	}

	var expected [sha256.Size]byte
	if len(prepared) > 0 {
		for _, k := range prepared {
			computeHMACSHA256Parts(k, &expected, payload, nil, nil)
			if hmac.Equal(decoded[:], expected[:]) {
				return signatureCheckResult{Valid: true}
			}
		}
	} else {
		var keyBuf [128]byte
		for _, secret := range secrets {
			computeHMACSHA256Parts(secretToBytesStack(secret, &keyBuf), &expected, payload, nil, nil)
			if hmac.Equal(decoded[:], expected[:]) {
				return signatureCheckResult{Valid: true}
			}
		}
	}

	return signatureCheckResult{
		Valid:   false,
		Reason:  "signature_invalid",
		Message: "Unauthorized: invalid Shopify signature",
	}
}

func verifySlackSignature(
	secrets []string,
	rawSig string,
	rawTimestamp string,
	payload []byte,
	now time.Time,
	tolerance time.Duration,
) signatureCheckResult {
	return verifySlackSignatureFast(secrets, nil, rawSig, rawTimestamp, payload, now, tolerance)
}

func verifySlackSignatureFast(
	secrets []string,
	prepared [][]byte,
	rawSig string,
	rawTimestamp string,
	payload []byte,
	now time.Time,
	tolerance time.Duration,
) signatureCheckResult {
	sig := trimASCIISpace(rawSig)
	tsRaw := trimASCIISpace(rawTimestamp)
	if sig == "" || tsRaw == "" {
		return signatureCheckResult{
			Valid:   false,
			Reason:  "signature_missing",
			Message: "Unauthorized: missing Slack signature or timestamp header",
		}
	}

	ts, err := strconv.ParseInt(tsRaw, 10, 64)
	if err != nil || !isTimestampWithinTolerance(ts, now, tolerance) {
		return signatureCheckResult{
			Valid:   false,
			Reason:  "signature_timestamp_expired",
			Message: "Unauthorized: Slack webhook timestamp outside replay tolerance window",
		}
	}

	if !strings.HasPrefix(sig, "v0=") {
		return signatureCheckResult{
			Valid:   false,
			Reason:  "signature_invalid",
			Message: "Unauthorized: invalid Slack signature format",
		}
	}

	var decoded [sha256.Size]byte
	if !decodeHex32Stack(sig[3:], &decoded) {
		return signatureCheckResult{
			Valid:   false,
			Reason:  "signature_invalid",
			Message: "Unauthorized: invalid Slack signature digest",
		}
	}

	var expected [sha256.Size]byte
	if len(prepared) > 0 {
		for _, k := range prepared {
			computeHMACSHA256StringParts(k, &expected, "v0", ':', tsRaw, ':', payload)
			if hmac.Equal(decoded[:], expected[:]) {
				return signatureCheckResult{Valid: true}
			}
		}
	} else {
		var keyBuf [128]byte
		for _, secret := range secrets {
			computeHMACSHA256StringParts(secretToBytesStack(secret, &keyBuf), &expected, "v0", ':', tsRaw, ':', payload)
			if hmac.Equal(decoded[:], expected[:]) {
				return signatureCheckResult{Valid: true}
			}
		}
	}

	return signatureCheckResult{
		Valid:   false,
		Reason:  "signature_invalid",
		Message: "Unauthorized: invalid Slack signature",
	}
}

func verifyStandardWebhooksSignature(
	secrets []string,
	webhookID string,
	webhookTimestamp string,
	rawSignature string,
	payload []byte,
	now time.Time,
	tolerance time.Duration,
) signatureCheckResult {
	return verifyStandardWebhooksSignatureFast(secrets, nil, webhookID, webhookTimestamp, rawSignature, payload, now, tolerance)
}

func verifyStandardWebhooksSignatureFast(
	secrets []string,
	prepared [][]byte,
	webhookID string,
	webhookTimestamp string,
	rawSignature string,
	payload []byte,
	now time.Time,
	tolerance time.Duration,
) signatureCheckResult {
	id := trimASCIISpace(webhookID)
	tsRaw := trimASCIISpace(webhookTimestamp)
	sigHeader := trimASCIISpace(rawSignature)
	if id == "" || tsRaw == "" || sigHeader == "" {
		return signatureCheckResult{
			Valid:   false,
			Reason:  "signature_missing",
			Message: "Unauthorized: missing Standard Webhooks headers (webhook-id, webhook-timestamp, webhook-signature)",
		}
	}

	ts, err := strconv.ParseInt(tsRaw, 10, 64)
	if err != nil || !isTimestampWithinTolerance(ts, now, tolerance) {
		return signatureCheckResult{
			Valid:   false,
			Reason:  "signature_timestamp_expired",
			Message: "Unauthorized: Standard Webhooks timestamp outside replay tolerance window",
		}
	}

	var candidates [8][sha256.Size]byte
	candCount := 0
	var extraCandidates [][sha256.Size]byte

	rest := sigHeader
	for rest != "" {
		// Skip whitespace between space-delimited signature entries.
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
		token := rest[:end]
		rest = rest[end:]

		if len(token) > 3 && token[0] == 'v' && token[1] == '1' && token[2] == ',' {
			var decoded [sha256.Size]byte
			if decodeBase6432Stack(token[3:], &decoded) {
				if candCount < len(candidates) {
					candidates[candCount] = decoded
					candCount++
				} else {
					extraCandidates = append(extraCandidates, decoded)
				}
			}
		}
	}

	if candCount == 0 {
		return signatureCheckResult{
			Valid:   false,
			Reason:  "signature_invalid",
			Message: "Unauthorized: no valid v1 signature found in webhook-signature",
		}
	}

	var expected [sha256.Size]byte
	matchExpected := func() bool {
		for i := 0; i < candCount; i++ {
			if hmac.Equal(candidates[i][:], expected[:]) {
				return true
			}
		}
		for i := range extraCandidates {
			if hmac.Equal(extraCandidates[i][:], expected[:]) {
				return true
			}
		}
		return false
	}

	if len(prepared) > 0 {
		for _, k := range prepared {
			computeHMACSHA256StringParts(k, &expected, id, '.', tsRaw, '.', payload)
			if matchExpected() {
				return signatureCheckResult{Valid: true}
			}
		}
	} else {
		var keyBuf [128]byte
		for _, secret := range secrets {
			trimmed := trimASCIISpace(secret)
			if trimmed == "" {
				continue
			}
			if strings.HasPrefix(trimmed, "whsec_") {
				keyBytes, keyErr := decodeBase64SecretStack(trimmed[len("whsec_"):], &keyBuf)
				if keyErr != nil {
					continue
				}
				computeHMACSHA256StringParts(keyBytes, &expected, id, '.', tsRaw, '.', payload)
			} else {
				computeHMACSHA256StringKeyParts(trimmed, &expected, id, '.', tsRaw, '.', payload)
			}
			if matchExpected() {
				return signatureCheckResult{Valid: true}
			}
		}
	}

	return signatureCheckResult{
		Valid:   false,
		Reason:  "signature_invalid",
		Message: "Unauthorized: invalid Standard Webhooks signature",
	}
}

func decodeEd25519PublicKeyHex(raw string) (ed25519.PublicKey, bool) {
	trimmed := trimASCIISpace(raw)
	trimmed = strings.TrimPrefix(trimmed, "0x")
	decoded, err := hex.DecodeString(trimmed)
	if err != nil {
		return nil, false
	}
	if len(decoded) == ed25519.PublicKeySize {
		return ed25519.PublicKey(decoded), true
	}
	if len(decoded) == ed25519.PrivateKeySize {
		pub, ok := ed25519.PrivateKey(decoded).Public().(ed25519.PublicKey)
		return pub, ok
	}
	return nil, false
}

func verifyDiscordEd25519Signature(
	keys []string,
	rawSig string,
	rawTimestamp string,
	payload []byte,
	now time.Time,
	tolerance time.Duration,
) signatureCheckResult {
	return verifyDiscordEd25519SignatureFast(keys, nil, rawSig, rawTimestamp, payload, now, tolerance)
}

func verifyDiscordEd25519SignatureFast(
	keys []string,
	prepared []ed25519.PublicKey,
	rawSig string,
	rawTimestamp string,
	payload []byte,
	now time.Time,
	tolerance time.Duration,
) signatureCheckResult {
	sigHex := trimASCIISpace(rawSig)
	tsRaw := trimASCIISpace(rawTimestamp)
	if sigHex == "" || tsRaw == "" {
		return signatureCheckResult{
			Valid:   false,
			Reason:  "signature_missing",
			Message: "Unauthorized: missing X-Signature-Ed25519 or X-Signature-Timestamp header",
		}
	}

	ts, err := strconv.ParseInt(tsRaw, 10, 64)
	if err != nil || !isTimestampWithinTolerance(ts, now, tolerance) {
		return signatureCheckResult{
			Valid:   false,
			Reason:  "signature_timestamp_expired",
			Message: "Unauthorized: Discord signature timestamp outside replay tolerance window",
		}
	}

	var sigArr [ed25519.SignatureSize]byte
	if !decodeHex64Stack(sigHex, &sigArr) {
		return signatureCheckResult{
			Valid:   false,
			Reason:  "signature_invalid",
			Message: "Unauthorized: malformed Ed25519 signature",
		}
	}

	bufPtr := ed25519MsgPool.Get().(*[]byte)
	msg := (*bufPtr)[:0]
	needed := len(tsRaw) + len(payload)
	if cap(msg) < needed {
		msg = make([]byte, 0, needed)
	}
	msg = append(msg, tsRaw...)
	msg = append(msg, payload...)
	defer func() {
		if cap(msg) <= 256*1024 {
			*bufPtr = msg[:0]
			ed25519MsgPool.Put(bufPtr)
		}
	}()

	if len(prepared) > 0 {
		for _, pubKey := range prepared {
			if ed25519.Verify(pubKey, msg, sigArr[:]) {
				return signatureCheckResult{Valid: true}
			}
		}
	} else {
		var pubArr [ed25519.PublicKeySize]byte
		for _, candidateKey := range keys {
			trimmed := strings.TrimPrefix(trimASCIISpace(candidateKey), "0x")
			if decodeHex32Stack(trimmed, &pubArr) {
				if ed25519.Verify(ed25519.PublicKey(pubArr[:]), msg, sigArr[:]) {
					return signatureCheckResult{Valid: true}
				}
				continue
			}
			if pubKey, ok := decodeEd25519PublicKeyHex(candidateKey); ok {
				if ed25519.Verify(pubKey, msg, sigArr[:]) {
					return signatureCheckResult{Valid: true}
				}
			}
		}
	}

	return signatureCheckResult{
		Valid:   false,
		Reason:  "signature_invalid",
		Message: "Unauthorized: invalid Discord Ed25519 signature",
	}
}

func verifyPaddleSignature(
	keys []string,
	rawHeader string,
	payload []byte,
	now time.Time,
	tolerance time.Duration,
) signatureCheckResult {
	return verifyPaddleSignatureFast(keys, nil, rawHeader, payload, now, tolerance)
}

func verifyPaddleSignatureFast(
	keys []string,
	prepared [][]byte,
	rawHeader string,
	payload []byte,
	now time.Time,
	tolerance time.Duration,
) signatureCheckResult {
	trimmed := trimASCIISpace(rawHeader)
	if trimmed == "" {
		return signatureCheckResult{
			Valid:   false,
			Reason:  "signature_missing",
			Message: "Unauthorized: missing Paddle-Signature header",
		}
	}

	var tsRaw string
	var candidates [8][sha256.Size]byte
	candCount := 0
	var extraCandidates [][sha256.Size]byte

	rest := trimmed
	for rest != "" {
		sepIdx := -1
		for i := 0; i < len(rest); i++ {
			if rest[i] == ';' || rest[i] == ',' {
				sepIdx = i
				break
			}
		}
		var part string
		if sepIdx >= 0 {
			part = rest[:sepIdx]
			rest = rest[sepIdx+1:]
		} else {
			part = rest
			rest = ""
		}
		part = trimASCIISpace(part)
		eq := strings.IndexByte(part, '=')
		if eq <= 0 {
			continue
		}
		k := trimASCIISpace(part[:eq])
		v := trimASCIISpace(part[eq+1:])
		if k == "ts" {
			tsRaw = v
		} else if k == "h1" {
			var decoded [sha256.Size]byte
			if decodeHex32Stack(v, &decoded) {
				if candCount < len(candidates) {
					candidates[candCount] = decoded
					candCount++
				} else {
					extraCandidates = append(extraCandidates, decoded)
				}
			}
		}
	}

	if tsRaw == "" || candCount == 0 {
		return signatureCheckResult{
			Valid:   false,
			Reason:  "signature_invalid",
			Message: "Unauthorized: malformed Paddle-Signature header",
		}
	}

	ts, err := strconv.ParseInt(tsRaw, 10, 64)
	if err != nil || !isTimestampWithinTolerance(ts, now, tolerance) {
		return signatureCheckResult{
			Valid:   false,
			Reason:  "signature_timestamp_expired",
			Message: "Unauthorized: Paddle webhook timestamp outside replay tolerance window",
		}
	}

	var expected [sha256.Size]byte
	matchExpected := func() bool {
		for i := 0; i < candCount; i++ {
			if hmac.Equal(candidates[i][:], expected[:]) {
				return true
			}
		}
		for i := range extraCandidates {
			if hmac.Equal(extraCandidates[i][:], expected[:]) {
				return true
			}
		}
		return false
	}

	if len(prepared) > 0 {
		for _, k := range prepared {
			computeHMACSHA256StringParts(k, &expected, tsRaw, ':', "", 0, payload)
			if matchExpected() {
				return signatureCheckResult{Valid: true}
			}
		}
	} else {
		for _, key := range keys {
			computeHMACSHA256StringKeyParts(key, &expected, tsRaw, ':', "", 0, payload)
			if matchExpected() {
				return signatureCheckResult{Valid: true}
			}
		}
	}

	return signatureCheckResult{
		Valid:   false,
		Reason:  "signature_invalid",
		Message: "Unauthorized: invalid Paddle signature",
	}
}

func hasASCIIPrefixFold(s, prefix string) bool {
	if len(s) < len(prefix) {
		return false
	}
	for i := 0; i < len(prefix); i++ {
		a := s[i]
		b := prefix[i]
		if a == b {
			continue
		}
		if a >= 'A' && a <= 'Z' {
			a += 'a' - 'A'
		}
		if b >= 'A' && b <= 'Z' {
			b += 'a' - 'A'
		}
		if a != b {
			return false
		}
	}
	return true
}

func verifyTwitchEventSubSignature(
	keys []string,
	messageID string,
	rawTimestamp string,
	rawSig string,
	payload []byte,
	now time.Time,
	tolerance time.Duration,
) signatureCheckResult {
	return verifyTwitchEventSubSignatureFast(keys, nil, messageID, rawTimestamp, rawSig, payload, now, tolerance)
}

func verifyTwitchEventSubSignatureFast(
	keys []string,
	prepared [][]byte,
	messageID string,
	rawTimestamp string,
	rawSig string,
	payload []byte,
	now time.Time,
	tolerance time.Duration,
) signatureCheckResult {
	id := trimASCIISpace(messageID)
	tsRaw := trimASCIISpace(rawTimestamp)
	sig := trimASCIISpace(rawSig)
	if id == "" || tsRaw == "" || sig == "" {
		return signatureCheckResult{
			Valid:   false,
			Reason:  "signature_missing",
			Message: "Unauthorized: missing Twitch EventSub headers",
		}
	}

	parsedTS, err := time.Parse(time.RFC3339Nano, tsRaw)
	if err != nil {
		parsedTS, err = time.Parse(time.RFC3339, tsRaw)
	}
	if err != nil {
		return signatureCheckResult{
			Valid:   false,
			Reason:  "signature_timestamp_expired",
			Message: "Unauthorized: invalid Twitch EventSub timestamp",
		}
	}
	diff := now.UTC().Sub(parsedTS.UTC())
	if diff < 0 {
		diff = -diff
	}
	if diff > tolerance {
		return signatureCheckResult{
			Valid:   false,
			Reason:  "signature_timestamp_expired",
			Message: "Unauthorized: Twitch EventSub timestamp outside replay tolerance window",
		}
	}

	if !hasASCIIPrefixFold(sig, "sha256=") {
		return signatureCheckResult{
			Valid:   false,
			Reason:  "signature_invalid",
			Message: "Unauthorized: invalid Twitch signature prefix",
		}
	}
	var decoded [sha256.Size]byte
	if !decodeHex32Stack(sig[len("sha256="):], &decoded) {
		return signatureCheckResult{
			Valid:   false,
			Reason:  "signature_invalid",
			Message: "Unauthorized: malformed Twitch EventSub signature digest",
		}
	}

	var expected [sha256.Size]byte
	if len(prepared) > 0 {
		for _, k := range prepared {
			computeHMACSHA256StringParts(k, &expected, id, 0, tsRaw, 0, payload)
			if hmac.Equal(decoded[:], expected[:]) {
				return signatureCheckResult{Valid: true}
			}
		}
	} else {
		var keyBuf [128]byte
		for _, key := range keys {
			computeHMACSHA256StringParts(secretToBytesStack(key, &keyBuf), &expected, id, 0, tsRaw, 0, payload)
			if hmac.Equal(decoded[:], expected[:]) {
				return signatureCheckResult{Valid: true}
			}
		}
	}

	return signatureCheckResult{
		Valid:   false,
		Reason:  "signature_invalid",
		Message: "Unauthorized: invalid Twitch EventSub signature",
	}
}

func verifyGitLabToken(keys []string, rawHeader string) signatureCheckResult {
	return verifyGitLabTokenFast(keys, nil, rawHeader)
}

func verifyGitLabTokenFast(keys []string, preparedDigests [][32]byte, rawHeader string) signatureCheckResult {
	token := trimASCIISpace(rawHeader)
	if token == "" {
		return signatureCheckResult{
			Valid:   false,
			Reason:  "signature_missing",
			Message: "Unauthorized: missing X-Gitlab-Token header",
		}
	}

	var tokenBuf [128]byte
	candidateDigest := sha256.Sum256(secretToBytesStack(token, &tokenBuf))
	if len(preparedDigests) > 0 {
		for i := range preparedDigests {
			if hmac.Equal(candidateDigest[:], preparedDigests[i][:]) {
				return signatureCheckResult{Valid: true}
			}
		}
	} else {
		var keyBuf [128]byte
		for _, key := range keys {
			expectedDigest := sha256.Sum256(secretToBytesStack(key, &keyBuf))
			if hmac.Equal(candidateDigest[:], expectedDigest[:]) {
				return signatureCheckResult{Valid: true}
			}
		}
	}

	return signatureCheckResult{
		Valid:   false,
		Reason:  "signature_invalid",
		Message: "Unauthorized: invalid GitLab webhook token",
	}
}

func verifyHMACSignaturesFast(secrets []string, prepared [][]byte, payload []byte, signatureHeaderValue string) bool {
	if len(prepared) == 0 && len(secrets) == 0 {
		return true
	}

	var candidates [8][sha256.Size]byte
	candCount := 0
	var extraCandidates [][sha256.Size]byte

	rest := signatureHeaderValue
	for rest != "" {
		var part string
		if idx := strings.IndexByte(rest, ','); idx >= 0 {
			part = rest[:idx]
			rest = rest[idx+1:]
		} else {
			part = rest
			rest = ""
		}
		part = trimASCIISpace(part)
		if eq := strings.IndexByte(part, '='); eq >= 0 {
			part = trimASCIISpace(part[eq+1:])
		}
		part = strings.Trim(part, "\"")
		var decoded [sha256.Size]byte
		if decodeHex32Stack(part, &decoded) {
			if candCount < len(candidates) {
				candidates[candCount] = decoded
				candCount++
			} else {
				extraCandidates = append(extraCandidates, decoded)
			}
		}
	}
	if candCount == 0 {
		return false
	}

	var expected [sha256.Size]byte
	checkKey := func(keyBytes []byte) bool {
		computeHMACSHA256Parts(keyBytes, &expected, payload, nil, nil)
		for i := 0; i < candCount; i++ {
			if hmac.Equal(candidates[i][:], expected[:]) {
				return true
			}
		}
		for i := range extraCandidates {
			if hmac.Equal(extraCandidates[i][:], expected[:]) {
				return true
			}
		}
		return false
	}

	if len(prepared) > 0 {
		for _, k := range prepared {
			if checkKey(k) {
				return true
			}
		}
		return false
	}

	var keyBuf [128]byte
	anyValidSecret := false
	for _, raw := range secrets {
		trimmed := trimASCIISpace(raw)
		if trimmed == "" {
			continue
		}
		anyValidSecret = true
		if checkKey(secretToBytesStack(trimmed, &keyBuf)) {
			return true
		}
	}
	return !anyValidSecret
}

func verifyHMACSHA1HexFast(secrets []string, prepared [][]byte, payload []byte, rawSig string) signatureCheckResult {
	s := trimASCIISpace(rawSig)
	if s == "" {
		return signatureCheckResult{Valid: false, Reason: "signature_missing", Message: "Unauthorized: missing X-Vercel-Signature header"}
	}
	if eq := strings.IndexByte(s, '='); eq >= 0 {
		s = trimASCIISpace(s[eq+1:])
	}
	cand, err := hex.DecodeString(s)
	if err != nil || len(cand) != sha1.Size {
		return signatureCheckResult{Valid: false, Reason: "signature_invalid", Message: "Unauthorized: malformed HMAC-SHA1 hex signature"}
	}
	check := func(k []byte) bool {
		mac := hmac.New(sha1.New, k)
		mac.Write(payload)
		return hmac.Equal(cand, mac.Sum(nil))
	}
	if len(prepared) > 0 {
		for _, k := range prepared {
			if check(k) {
				return signatureCheckResult{Valid: true}
			}
		}
		return signatureCheckResult{Valid: false, Reason: "signature_invalid", Message: "Unauthorized: invalid Vercel signature"}
	}
	for _, raw := range secrets {
		if t := trimASCIISpace(raw); t != "" && check([]byte(t)) {
			return signatureCheckResult{Valid: true}
		}
	}
	return signatureCheckResult{Valid: false, Reason: "signature_invalid", Message: "Unauthorized: invalid Vercel signature"}
}

func verifyHMACSHA1Base64Fast(secrets []string, prepared [][]byte, payload []byte, rawSig string) signatureCheckResult {
	s := trimASCIISpace(rawSig)
	if s == "" {
		return signatureCheckResult{Valid: false, Reason: "signature_missing", Message: "Unauthorized: missing X-Twilio-Signature header"}
	}
	cand, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		cand, err = base64.RawStdEncoding.DecodeString(s)
	}
	if err != nil || len(cand) != sha1.Size {
		return signatureCheckResult{Valid: false, Reason: "signature_invalid", Message: "Unauthorized: malformed Twilio Base64 SHA-1 signature"}
	}
	check := func(k []byte) bool {
		mac := hmac.New(sha1.New, k)
		mac.Write(payload)
		return hmac.Equal(cand, mac.Sum(nil))
	}
	if len(prepared) > 0 {
		for _, k := range prepared {
			if check(k) {
				return signatureCheckResult{Valid: true}
			}
		}
		return signatureCheckResult{Valid: false, Reason: "signature_invalid", Message: "Unauthorized: invalid Twilio signature"}
	}
	for _, raw := range secrets {
		if t := trimASCIISpace(raw); t != "" && check([]byte(t)) {
			return signatureCheckResult{Valid: true}
		}
	}
	return signatureCheckResult{Valid: false, Reason: "signature_invalid", Message: "Unauthorized: invalid Twilio signature"}
}
