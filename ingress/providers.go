package main

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"strconv"
	"strings"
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

	defaultTimestampToleranceSec = 300
	maxTimestampToleranceSec     = 86400
)

type signatureCheckResult struct {
	Valid   bool
	Reason  string // "signature_missing", "signature_invalid", "signature_timestamp_expired"
	Message string
}

func normalizeIngressProvider(raw string) string {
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
	case providerStandardWebhooks, "svix", "standard-webhooks":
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
	default:
		return defaultIngressSignatureHeader
	}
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
	ts := time.Unix(unixSeconds, 0).UTC()
	diff := now.UTC().Sub(ts)
	if diff < 0 {
		diff = -diff
	}
	return diff <= tolerance
}

func computeHMACSHA256(key []byte, data []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(data)
	return mac.Sum(nil)
}

func decodeStandardWebhookSecret(secret string) ([]byte, error) {
	trimmed := strings.TrimSpace(secret)
	if trimmed == "" {
		return nil, fmt.Errorf("empty signing secret")
	}
	if strings.HasPrefix(trimmed, "whsec_") {
		encoded := strings.TrimPrefix(trimmed, "whsec_")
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

// verifyProviderRequestSignature verifies an inbound HTTP request against the
// endpoint's configured provider verification scheme and active/previous HMAC secrets.
func verifyProviderRequestSignature(
	policy ingressEndpointPolicy,
	headers http.Header,
	payload []byte,
	now time.Time,
) signatureCheckResult {
	secrets := effectiveHMACSecrets(policy)
	if len(secrets) == 0 {
		return signatureCheckResult{Valid: true}
	}

	provider := normalizeIngressProvider(policy.provider)
	sigHeader := strings.TrimSpace(policy.signatureHeader)
	if sigHeader == "" {
		sigHeader = defaultSignatureHeaderForProvider(provider)
	}
	tolerance := effectiveTimestampTolerance(policy.timestampToleranceSec)

	switch provider {
	case providerStripe:
		return verifyStripeSignature(secrets, headers.Get(sigHeader), payload, now, tolerance)
	case providerShopify:
		return verifyShopifySignature(secrets, headers.Get(sigHeader), payload)
	case providerSlack:
		return verifySlackSignature(
			secrets,
			headers.Get(sigHeader),
			headers.Get("X-Slack-Request-Timestamp"),
			payload,
			now,
			tolerance,
		)
	case providerStandardWebhooks:
		return verifyStandardWebhooksSignature(
			secrets,
			headers.Get("webhook-id"),
			headers.Get("webhook-timestamp"),
			headers.Get(sigHeader),
			payload,
			now,
			tolerance,
		)
	case providerDiscord:
		return verifyDiscordEd25519Signature(
			secrets,
			headers.Get(sigHeader),
			headers.Get("X-Signature-Timestamp"),
			payload,
			now,
			tolerance,
		)
	case providerPaddle:
		return verifyPaddleSignature(
			secrets,
			headers.Get(sigHeader),
			payload,
			now,
			tolerance,
		)
	case providerTwitch:
		return verifyTwitchEventSubSignature(
			secrets,
			headers.Get("Twitch-Eventsub-Message-Id"),
			headers.Get("Twitch-Eventsub-Message-Timestamp"),
			headers.Get(sigHeader),
			payload,
			now,
			tolerance,
		)
	case providerGitLab:
		return verifyGitLabToken(secrets, headers.Get(sigHeader))
	case providerGitHub, providerLinear, providerSentry, providerGeneric:
		rawSig := headers.Get(sigHeader)
		if strings.TrimSpace(rawSig) == "" {
			return signatureCheckResult{
				Valid:   false,
				Reason:  "signature_missing",
				Message: "Unauthorized: missing signature",
			}
		}
		if !verifyHMACSignatures(secrets, payload, rawSig) {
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

func verifyStripeSignature(
	secrets []string,
	rawHeader string,
	payload []byte,
	now time.Time,
	tolerance time.Duration,
) signatureCheckResult {
	trimmed := strings.TrimSpace(rawHeader)
	if trimmed == "" {
		return signatureCheckResult{
			Valid:   false,
			Reason:  "signature_missing",
			Message: "Unauthorized: missing Stripe-Signature header",
		}
	}

	var timestampRaw string
	var candidates [][]byte
	for _, part := range strings.Split(trimmed, ",") {
		kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
		if len(kv) != 2 {
			continue
		}
		key := strings.TrimSpace(kv[0])
		val := strings.TrimSpace(kv[1])
		switch key {
		case "t":
			timestampRaw = val
		case "v1":
			if decoded, err := hex.DecodeString(val); err == nil && len(decoded) == sha256.Size {
				candidates = append(candidates, decoded)
			}
		}
	}

	if timestampRaw == "" || len(candidates) == 0 {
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

	signedPayload := make([]byte, 0, len(timestampRaw)+1+len(payload))
	signedPayload = append(signedPayload, timestampRaw...)
	signedPayload = append(signedPayload, '.')
	signedPayload = append(signedPayload, payload...)

	for _, secret := range secrets {
		expected := computeHMACSHA256([]byte(secret), signedPayload)
		for _, candidate := range candidates {
			if hmac.Equal(candidate, expected) {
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
	trimmed := strings.TrimSpace(rawHeader)
	if trimmed == "" {
		return signatureCheckResult{
			Valid:   false,
			Reason:  "signature_missing",
			Message: "Unauthorized: missing X-Shopify-Hmac-Sha256 header",
		}
	}

	decoded, err := base64.StdEncoding.DecodeString(trimmed)
	if err != nil || len(decoded) != sha256.Size {
		return signatureCheckResult{
			Valid:   false,
			Reason:  "signature_invalid",
			Message: "Unauthorized: invalid Shopify base64 HMAC signature",
		}
	}

	for _, secret := range secrets {
		expected := computeHMACSHA256([]byte(secret), payload)
		if hmac.Equal(decoded, expected) {
			return signatureCheckResult{Valid: true}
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
	sig := strings.TrimSpace(rawSig)
	tsRaw := strings.TrimSpace(rawTimestamp)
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

	decoded, err := hex.DecodeString(strings.TrimPrefix(sig, "v0="))
	if err != nil || len(decoded) != sha256.Size {
		return signatureCheckResult{
			Valid:   false,
			Reason:  "signature_invalid",
			Message: "Unauthorized: invalid Slack signature digest",
		}
	}

	base := make([]byte, 0, 3+len(tsRaw)+1+len(payload))
	base = append(base, "v0:"...)
	base = append(base, tsRaw...)
	base = append(base, ':')
	base = append(base, payload...)

	for _, secret := range secrets {
		expected := computeHMACSHA256([]byte(secret), base)
		if hmac.Equal(decoded, expected) {
			return signatureCheckResult{Valid: true}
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
	id := strings.TrimSpace(webhookID)
	tsRaw := strings.TrimSpace(webhookTimestamp)
	sigHeader := strings.TrimSpace(rawSignature)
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

	var candidates [][]byte
	for _, token := range strings.Fields(sigHeader) {
		parts := strings.SplitN(strings.TrimSpace(token), ",", 2)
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
		return signatureCheckResult{
			Valid:   false,
			Reason:  "signature_invalid",
			Message: "Unauthorized: no valid v1 signature found in webhook-signature",
		}
	}

	signedContent := make([]byte, 0, len(id)+1+len(tsRaw)+1+len(payload))
	signedContent = append(signedContent, id...)
	signedContent = append(signedContent, '.')
	signedContent = append(signedContent, tsRaw...)
	signedContent = append(signedContent, '.')
	signedContent = append(signedContent, payload...)

	for _, secret := range secrets {
		key, keyErr := decodeStandardWebhookSecret(secret)
		if keyErr != nil {
			continue
		}
		expected := computeHMACSHA256(key, signedContent)
		for _, candidate := range candidates {
			if hmac.Equal(candidate, expected) {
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
	trimmed := strings.TrimSpace(raw)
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
	sigHex := strings.TrimSpace(rawSig)
	tsRaw := strings.TrimSpace(rawTimestamp)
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

	sigBytes, err := hex.DecodeString(sigHex)
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return signatureCheckResult{
			Valid:   false,
			Reason:  "signature_invalid",
			Message: "Unauthorized: malformed Ed25519 signature",
		}
	}

	msg := make([]byte, 0, len(tsRaw)+len(payload))
	msg = append(msg, tsRaw...)
	msg = append(msg, payload...)

	for _, candidateKey := range keys {
		pubKey, ok := decodeEd25519PublicKeyHex(candidateKey)
		if !ok {
			continue
		}
		if ed25519.Verify(pubKey, msg, sigBytes) {
			return signatureCheckResult{Valid: true}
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
	trimmed := strings.TrimSpace(rawHeader)
	if trimmed == "" {
		return signatureCheckResult{
			Valid:   false,
			Reason:  "signature_missing",
			Message: "Unauthorized: missing Paddle-Signature header",
		}
	}

	var tsRaw string
	var candidates [][]byte
	normalized := strings.ReplaceAll(trimmed, ",", ";")
	for _, part := range strings.Split(normalized, ";") {
		kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
		if len(kv) != 2 {
			continue
		}
		k := strings.TrimSpace(kv[0])
		v := strings.TrimSpace(kv[1])
		switch k {
		case "ts":
			tsRaw = v
		case "h1":
			if decoded, err := hex.DecodeString(v); err == nil && len(decoded) == sha256.Size {
				candidates = append(candidates, decoded)
			}
		}
	}

	if tsRaw == "" || len(candidates) == 0 {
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

	signed := make([]byte, 0, len(tsRaw)+1+len(payload))
	signed = append(signed, tsRaw...)
	signed = append(signed, ':')
	signed = append(signed, payload...)

	for _, key := range keys {
		expected := computeHMACSHA256([]byte(key), signed)
		for _, candidate := range candidates {
			if hmac.Equal(candidate, expected) {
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

func verifyTwitchEventSubSignature(
	keys []string,
	messageID string,
	rawTimestamp string,
	rawSig string,
	payload []byte,
	now time.Time,
	tolerance time.Duration,
) signatureCheckResult {
	id := strings.TrimSpace(messageID)
	tsRaw := strings.TrimSpace(rawTimestamp)
	sig := strings.TrimSpace(rawSig)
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

	if !strings.HasPrefix(strings.ToLower(sig), "sha256=") {
		return signatureCheckResult{
			Valid:   false,
			Reason:  "signature_invalid",
			Message: "Unauthorized: invalid Twitch signature prefix",
		}
	}
	decoded, err := hex.DecodeString(sig[len("sha256="):])
	if err != nil || len(decoded) != sha256.Size {
		return signatureCheckResult{
			Valid:   false,
			Reason:  "signature_invalid",
			Message: "Unauthorized: malformed Twitch EventSub signature digest",
		}
	}

	signed := make([]byte, 0, len(id)+len(tsRaw)+len(payload))
	signed = append(signed, id...)
	signed = append(signed, tsRaw...)
	signed = append(signed, payload...)

	for _, key := range keys {
		expected := computeHMACSHA256([]byte(key), signed)
		if hmac.Equal(decoded, expected) {
			return signatureCheckResult{Valid: true}
		}
	}

	return signatureCheckResult{
		Valid:   false,
		Reason:  "signature_invalid",
		Message: "Unauthorized: invalid Twitch EventSub signature",
	}
}

func verifyGitLabToken(keys []string, rawHeader string) signatureCheckResult {
	token := strings.TrimSpace(rawHeader)
	if token == "" {
		return signatureCheckResult{
			Valid:   false,
			Reason:  "signature_missing",
			Message: "Unauthorized: missing X-Gitlab-Token header",
		}
	}

	candidateDigest := sha256.Sum256([]byte(token))
	for _, key := range keys {
		expectedDigest := sha256.Sum256([]byte(key))
		if hmac.Equal(candidateDigest[:], expectedDigest[:]) {
			return signatureCheckResult{Valid: true}
		}
	}

	return signatureCheckResult{
		Valid:   false,
		Reason:  "signature_invalid",
		Message: "Unauthorized: invalid GitLab webhook token",
	}
}
