package signing

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	ProviderGeneric          = "generic"
	ProviderStripe           = "stripe"
	ProviderGitHub           = "github"
	ProviderShopify          = "shopify"
	ProviderSlack            = "slack"
	ProviderStandardWebhooks = "standard_webhooks"
	ProviderLinear           = "linear"
	ProviderDiscord          = "discord"
	ProviderPaddle           = "paddle"
	ProviderTwitch           = "twitch"
	ProviderGitLab           = "gitlab"
	ProviderSentry           = "sentry"
	ProviderVercel           = "vercel"
	ProviderTwilio           = "twilio"
	ProviderTelegram         = "telegram"
	ProviderBitbucket        = "bitbucket"
	ProviderAgent            = "agent"
)

type SignedRequest struct {
	Provider        string
	SignatureHeader string
	Headers         http.Header
	Payload         []byte
}

type VerifyResult struct {
	Valid   bool   `json:"valid"`
	Reason  string `json:"reason"`
	Details string `json:"details"`
}

func NormalizeProvider(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", ProviderGeneric:
		return ProviderGeneric
	case ProviderStripe:
		return ProviderStripe
	case ProviderGitHub:
		return ProviderGitHub
	case ProviderShopify:
		return ProviderShopify
	case ProviderSlack:
		return ProviderSlack
	case ProviderStandardWebhooks, "standard-webhooks", "svix", "resend", "clerk", "openai", "supabase":
		return ProviderStandardWebhooks
	case ProviderLinear:
		return ProviderLinear
	case ProviderDiscord:
		return ProviderDiscord
	case ProviderPaddle:
		return ProviderPaddle
	case ProviderTwitch:
		return ProviderTwitch
	case ProviderGitLab:
		return ProviderGitLab
	case ProviderSentry:
		return ProviderSentry
	case ProviderVercel:
		return ProviderVercel
	case ProviderTwilio:
		return ProviderTwilio
	case ProviderTelegram:
		return ProviderTelegram
	case ProviderBitbucket:
		return ProviderBitbucket
	case ProviderAgent:
		return ProviderAgent
	default:
		return ""
	}
}

func DefaultHeader(provider string) string {
	switch NormalizeProvider(provider) {
	case ProviderStripe:
		return "Stripe-Signature"
	case ProviderGitHub:
		return "X-Hub-Signature-256"
	case ProviderShopify:
		return "X-Shopify-Hmac-Sha256"
	case ProviderSlack:
		return "X-Slack-Signature"
	case ProviderStandardWebhooks:
		return "webhook-signature"
	case ProviderLinear:
		return "Linear-Signature"
	case ProviderDiscord:
		return "X-Signature-Ed25519"
	case ProviderPaddle:
		return "Paddle-Signature"
	case ProviderTwitch:
		return "Twitch-Eventsub-Message-Signature"
	case ProviderGitLab:
		return "X-Gitlab-Token"
	case ProviderSentry:
		return "Sentry-Hook-Signature"
	case ProviderVercel:
		return "X-Vercel-Signature"
	case ProviderTwilio:
		return "X-Twilio-Signature"
	case ProviderTelegram:
		return "X-Telegram-Bot-Api-Secret-Token"
	case ProviderBitbucket:
		return "X-Hub-Signature"
	default:
		return "X-HookGuard-Signature-256"
	}
}

func deriveEd25519Keypair(raw string) (ed25519.PublicKey, ed25519.PrivateKey) {
	trimmed := strings.TrimPrefix(strings.TrimSpace(raw), "0x")
	if decoded, err := hex.DecodeString(trimmed); err == nil {
		if len(decoded) == ed25519.PrivateKeySize {
			priv := ed25519.PrivateKey(decoded)
			return priv.Public().(ed25519.PublicKey), priv
		}
		if len(decoded) == ed25519.SeedSize {
			priv := ed25519.NewKeyFromSeed(decoded)
			return priv.Public().(ed25519.PublicKey), priv
		}
	}
	sum := sha256.Sum256([]byte(strings.TrimSpace(raw)))
	priv := ed25519.NewKeyFromSeed(sum[:])
	return priv.Public().(ed25519.PublicKey), priv
}

func RandomHex(n int) string {
	buf := make([]byte, n)
	_, _ = rand.Read(buf)
	return hex.EncodeToString(buf)
}

func DecodeStandardWebhookKey(secret string) ([]byte, error) {
	trimmed := strings.TrimSpace(secret)
	if trimmed == "" {
		return nil, errors.New("empty signing secret")
	}
	if strings.HasPrefix(trimmed, "whsec_") {
		encoded := strings.TrimPrefix(trimmed, "whsec_")
		raw, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil {
			raw, err = base64.RawStdEncoding.DecodeString(encoded)
			if err != nil {
				return nil, fmt.Errorf("invalid whsec_ base64 key: %w", err)
			}
		}
		if len(raw) == 0 {
			return nil, errors.New("decoded whsec_ key is empty")
		}
		return raw, nil
	}
	return []byte(trimmed), nil
}

func computeHMAC(key, data []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(data)
	return mac.Sum(nil)
}

func SamplePayload(provider string, now time.Time) []byte {
	id := RandomHex(8)
	ts := now.UTC().Unix()
	iso := now.UTC().Format(time.RFC3339)

	switch NormalizeProvider(provider) {
	case ProviderStripe:
		return []byte(fmt.Sprintf(`{"id":"evt_%s","object":"event","api_version":"2024-06-20","created":%d,"type":"payment_intent.succeeded","data":{"object":{"id":"pi_%s","amount":4900,"currency":"usd","status":"succeeded"}}}`, id, ts, id))
	case ProviderGitHub:
		return []byte(fmt.Sprintf(`{"ref":"refs/heads/main","after":"%s","repository":{"full_name":"acme/hookguard-demo","private":false},"pusher":{"name":"octocat"},"head_commit":{"id":"%s","timestamp":"%s","message":"chore: verify webhook delivery pipeline"}}`, id, id, iso))
	case ProviderShopify:
		return []byte(fmt.Sprintf(`{"id":%d,"order_number":1042,"created_at":"%s","currency":"USD","total_price":"129.00","financial_status":"paid","email":"buyer@example.com"}`, ts, iso))
	case ProviderSlack:
		return []byte(fmt.Sprintf(`{"type":"event_callback","team_id":"T01HOOKGUARD","event_id":"Ev%s","event_time":%d,"event":{"type":"app_mention","user":"U01DEV","channel":"C01OPS","text":"<@U01BOT> inspect failed webhooks"}}`, id, ts))
	case ProviderStandardWebhooks:
		return []byte(fmt.Sprintf(`{"type":"invoice.paid","timestamp":"%s","data":{"id":"inv_%s","customer_id":"cus_demo","amount_cents":9900,"currency":"USD"}}`, iso, id))
	case ProviderLinear:
		return []byte(fmt.Sprintf(`{"action":"create","type":"Issue","createdAt":"%s","webhookTimestamp":%d,"data":{"id":"lin_%s","identifier":"ENG-404","title":"Verify billing webhook idempotency","priority":1}}`, iso, ts*1000, id))
	case ProviderDiscord:
		return []byte(fmt.Sprintf(`{"id":"12457890%d","type":2,"application_id":"100000000000000000","data":{"name":"deploy-status","options":[{"name":"env","value":"production"}]}}`, ts))
	case ProviderPaddle:
		return []byte(fmt.Sprintf(`{"event_id":"evt_%s","event_type":"transaction.completed","occurred_at":"%s","data":{"id":"txn_%s","currency_code":"USD","status":"completed"}}`, id, iso, id))
	case ProviderTwitch:
		return []byte(fmt.Sprintf(`{"subscription":{"id":"sub_%s","type":"channel.follow","version":"2"},"event":{"user_login":"hookguard_dev","broadcaster_user_login":"acme_live"}}`, id))
	case ProviderGitLab:
		return []byte(fmt.Sprintf(`{"object_kind":"pipeline","object_attributes":{"id":%d,"ref":"main","status":"success"},"project":{"path_with_namespace":"acme/hookguard"}}`, ts))
	case ProviderSentry:
		return []byte(fmt.Sprintf(`{"action":"created","data":{"issue":{"id":"iss_%s","title":"TimeoutError in billing webhook","level":"error"}}}`, id))
	case ProviderAgent:
		return []byte(fmt.Sprintf(`{"id":"evt_%s","type":"agent.workflow.completed","created":"%s","source":"hookguard.cli","data":{"run_id":"run_%s","status":"completed","summary":"Verified webhook delivery"}}`, id, iso, id))
	default:
		return []byte(fmt.Sprintf(`{"id":"evt_%s","type":"hookguard.sample","timestamp":"%s","data":{"source":"hookguard-cli","ok":true}}`, id, iso))
	}
}

func SignRequest(provider string, secret string, payload []byte, now time.Time) (SignedRequest, error) {
	norm := NormalizeProvider(provider)
	if norm == "" {
		return SignedRequest{}, fmt.Errorf("unsupported provider %q", provider)
	}
	headers := http.Header{}
	headers.Set("Content-Type", "application/json")
	headers.Set("User-Agent", "HookGuard-CLI/0.7.0")

	sigHeader := DefaultHeader(norm)
	ts := strconv.FormatInt(now.UTC().Unix(), 10)
	id := RandomHex(8)

	switch norm {
	case ProviderStripe:
		headers.Set("Stripe-Event-Id", "evt_"+id)
		headers.Set("Stripe-Event-Type", "payment_intent.succeeded")
		if secret != "" {
			sig := hex.EncodeToString(computeHMAC([]byte(secret), []byte(ts+"."+string(payload))))
			headers.Set(sigHeader, fmt.Sprintf("t=%s,v1=%s", ts, sig))
		}
	case ProviderGitHub:
		headers.Set("X-GitHub-Event", "push")
		headers.Set("X-GitHub-Delivery", id)
		if secret != "" {
			sig := hex.EncodeToString(computeHMAC([]byte(secret), payload))
			headers.Set(sigHeader, "sha256="+sig)
		}
	case ProviderShopify:
		headers.Set("X-Shopify-Topic", "orders/create")
		headers.Set("X-Shopify-Shop-Domain", "demo.myshopify.com")
		if secret != "" {
			sig := base64.StdEncoding.EncodeToString(computeHMAC([]byte(secret), payload))
			headers.Set(sigHeader, sig)
		}
	case ProviderSlack:
		headers.Set("X-Slack-Request-Timestamp", ts)
		if secret != "" {
			sig := hex.EncodeToString(computeHMAC([]byte(secret), []byte("v0:"+ts+":"+string(payload))))
			headers.Set(sigHeader, "v0="+sig)
		}
	case ProviderStandardWebhooks:
		msgID := "msg_" + id
		headers.Set("webhook-id", msgID)
		headers.Set("webhook-timestamp", ts)
		if secret != "" {
			key, err := DecodeStandardWebhookKey(secret)
			if err != nil {
				return SignedRequest{}, err
			}
			sig := base64.StdEncoding.EncodeToString(computeHMAC(key, []byte(msgID+"."+ts+"."+string(payload))))
			headers.Set(sigHeader, "v1,"+sig)
		}
	case ProviderLinear:
		headers.Set("Linear-Event", "Issue")
		headers.Set("Linear-Delivery", id)
		if secret != "" {
			sig := hex.EncodeToString(computeHMAC([]byte(secret), payload))
			headers.Set(sigHeader, sig)
		}
	case ProviderDiscord:
		headers.Set("X-Signature-Timestamp", ts)
		headers.Set("X-HookGuard-Event", "APPLICATION_COMMAND")
		if secret != "" {
			_, priv := deriveEd25519Keypair(secret)
			sig := ed25519.Sign(priv, append([]byte(ts), payload...))
			headers.Set(sigHeader, hex.EncodeToString(sig))
		}
	case ProviderPaddle:
		if secret != "" {
			sig := hex.EncodeToString(computeHMAC([]byte(secret), []byte(ts+":"+string(payload))))
			headers.Set(sigHeader, fmt.Sprintf("ts=%s;h1=%s", ts, sig))
		}
	case ProviderTwitch:
		msgID := "tw_" + id
		tsRFC := now.UTC().Format(time.RFC3339Nano)
		headers.Set("Twitch-Eventsub-Message-Id", msgID)
		headers.Set("Twitch-Eventsub-Message-Timestamp", tsRFC)
		headers.Set("Twitch-Eventsub-Subscription-Type", "channel.follow")
		if secret != "" {
			sig := hex.EncodeToString(computeHMAC([]byte(secret), []byte(msgID+tsRFC+string(payload))))
			headers.Set(sigHeader, "sha256="+sig)
		}
	case ProviderGitLab:
		headers.Set("X-Gitlab-Event", "Pipeline Hook")
		headers.Set("X-Gitlab-Event-UUID", "gl-"+id)
		if secret != "" {
			headers.Set(sigHeader, secret)
		}
	case ProviderSentry:
		headers.Set("Sentry-Hook-Resource", "issue")
		headers.Set("Request-ID", "req_"+id)
		if secret != "" {
			sig := hex.EncodeToString(computeHMAC([]byte(secret), payload))
			headers.Set(sigHeader, sig)
		}
	case ProviderVercel:
		headers.Set("X-Vercel-Event", "deployment.succeeded")
		if secret != "" {
			mac := hmac.New(sha1.New, []byte(secret))
			mac.Write(payload)
			headers.Set(sigHeader, hex.EncodeToString(mac.Sum(nil)))
		}
	case ProviderTwilio:
		headers.Set("X-Twilio-Event", "message.delivered")
		if secret != "" {
			mac := hmac.New(sha1.New, []byte(secret))
			mac.Write(payload)
			headers.Set(sigHeader, base64.StdEncoding.EncodeToString(mac.Sum(nil)))
		}
	case ProviderTelegram:
		if secret != "" {
			headers.Set(sigHeader, secret)
		}
	case ProviderBitbucket:
		headers.Set("X-Event-Key", "repo:push")
		headers.Set("X-Request-UUID", id)
		if secret != "" {
			sig := hex.EncodeToString(computeHMAC([]byte(secret), payload))
			headers.Set(sigHeader, "sha256="+sig)
		}
	case ProviderAgent:
		headers.Set("X-Agent-Event", "agent.workflow.completed")
		headers.Set("X-Agent-Run-Id", "run_"+id)
		if secret != "" {
			sig := hex.EncodeToString(computeHMAC([]byte(secret), payload))
			headers.Set(sigHeader, "sha256="+sig)
		}
	default:
		if secret != "" {
			sig := hex.EncodeToString(computeHMAC([]byte(secret), payload))
			headers.Set(sigHeader, "sha256="+sig)
		}
	}

	return SignedRequest{
		Provider:        norm,
		SignatureHeader: sigHeader,
		Headers:         headers,
		Payload:         payload,
	}, nil
}

func VerifyRequest(provider string, secret string, headers http.Header, payload []byte, now time.Time, tolerance time.Duration) VerifyResult {
	if strings.TrimSpace(secret) == "" {
		return VerifyResult{Valid: true, Reason: "unconfigured", Details: "No signing secret configured"}
	}
	norm := NormalizeProvider(provider)
	if norm == "" {
		return VerifyResult{Valid: false, Reason: "unsupported_provider", Details: fmt.Sprintf("Unsupported provider %q", provider)}
	}
	if tolerance <= 0 {
		tolerance = 5 * time.Minute
	}

	sigHeader := DefaultHeader(norm)
	rawSig := strings.TrimSpace(headers.Get(sigHeader))
	if rawSig == "" {
		return VerifyResult{
			Valid:   false,
			Reason:  "signature_missing",
			Details: fmt.Sprintf("Missing %s header", sigHeader),
		}
	}

	checkTS := func(raw string) (int64, bool) {
		ts, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
		if err != nil || ts <= 0 {
			return 0, false
		}
		diff := now.UTC().Sub(time.Unix(ts, 0).UTC())
		if diff < 0 {
			diff = -diff
		}
		return ts, diff <= tolerance
	}

	switch norm {
	case ProviderStripe:
		var tsRaw string
		var candidates [][]byte
		for _, part := range strings.Split(rawSig, ",") {
			kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
			if len(kv) != 2 {
				continue
			}
			if kv[0] == "t" {
				tsRaw = strings.TrimSpace(kv[1])
			} else if kv[0] == "v1" {
				if dec, err := hex.DecodeString(strings.TrimSpace(kv[1])); err == nil && len(dec) == sha256.Size {
					candidates = append(candidates, dec)
				}
			}
		}
		if tsRaw == "" || len(candidates) == 0 {
			return VerifyResult{Valid: false, Reason: "signature_invalid", Details: "Malformed Stripe-Signature header"}
		}
		if _, ok := checkTS(tsRaw); !ok {
			return VerifyResult{Valid: false, Reason: "signature_timestamp_expired", Details: "Stripe timestamp outside tolerance window"}
		}
		expected := computeHMAC([]byte(secret), []byte(tsRaw+"."+string(payload)))
		for _, c := range candidates {
			if hmac.Equal(c, expected) {
				return VerifyResult{Valid: true, Reason: "verified", Details: "Valid Stripe v1 HMAC-SHA256 signature"}
			}
		}
		return VerifyResult{Valid: false, Reason: "signature_invalid", Details: "Stripe HMAC digest mismatch"}

	case ProviderShopify:
		dec, err := base64.StdEncoding.DecodeString(rawSig)
		if err != nil || len(dec) != sha256.Size {
			return VerifyResult{Valid: false, Reason: "signature_invalid", Details: "Invalid Shopify base64 signature"}
		}
		expected := computeHMAC([]byte(secret), payload)
		if hmac.Equal(dec, expected) {
			return VerifyResult{Valid: true, Reason: "verified", Details: "Valid Shopify Base64 HMAC-SHA256 signature"}
		}
		return VerifyResult{Valid: false, Reason: "signature_invalid", Details: "Shopify HMAC digest mismatch"}

	case ProviderSlack:
		tsRaw := strings.TrimSpace(headers.Get("X-Slack-Request-Timestamp"))
		if tsRaw == "" {
			return VerifyResult{Valid: false, Reason: "signature_missing", Details: "Missing X-Slack-Request-Timestamp header"}
		}
		if _, ok := checkTS(tsRaw); !ok {
			return VerifyResult{Valid: false, Reason: "signature_timestamp_expired", Details: "Slack timestamp outside tolerance window"}
		}
		if !strings.HasPrefix(rawSig, "v0=") {
			return VerifyResult{Valid: false, Reason: "signature_invalid", Details: "Slack signature must start with v0="}
		}
		dec, err := hex.DecodeString(strings.TrimPrefix(rawSig, "v0="))
		if err != nil || len(dec) != sha256.Size {
			return VerifyResult{Valid: false, Reason: "signature_invalid", Details: "Malformed Slack hex digest"}
		}
		expected := computeHMAC([]byte(secret), []byte("v0:"+tsRaw+":"+string(payload)))
		if hmac.Equal(dec, expected) {
			return VerifyResult{Valid: true, Reason: "verified", Details: "Valid Slack v0 HMAC-SHA256 signature"}
		}
		return VerifyResult{Valid: false, Reason: "signature_invalid", Details: "Slack HMAC digest mismatch"}

	case ProviderStandardWebhooks:
		msgID := strings.TrimSpace(headers.Get("webhook-id"))
		tsRaw := strings.TrimSpace(headers.Get("webhook-timestamp"))
		if msgID == "" || tsRaw == "" {
			return VerifyResult{Valid: false, Reason: "signature_missing", Details: "Missing webhook-id or webhook-timestamp header"}
		}
		if _, ok := checkTS(tsRaw); !ok {
			return VerifyResult{Valid: false, Reason: "signature_timestamp_expired", Details: "Standard Webhooks timestamp outside tolerance window"}
		}
		key, err := DecodeStandardWebhookKey(secret)
		if err != nil {
			return VerifyResult{Valid: false, Reason: "invalid_secret", Details: err.Error()}
		}
		expected := computeHMAC(key, []byte(msgID+"."+tsRaw+"."+string(payload)))
		for _, tok := range strings.Fields(rawSig) {
			parts := strings.SplitN(tok, ",", 2)
			if len(parts) != 2 || parts[0] != "v1" {
				continue
			}
			dec, err := base64.StdEncoding.DecodeString(parts[1])
			if err != nil {
				dec, err = base64.RawStdEncoding.DecodeString(parts[1])
			}
			if err == nil && len(dec) == sha256.Size && hmac.Equal(dec, expected) {
				return VerifyResult{Valid: true, Reason: "verified", Details: "Valid Standard Webhooks v1 signature"}
			}
		}
		return VerifyResult{Valid: false, Reason: "signature_invalid", Details: "Standard Webhooks signature mismatch"}

	case ProviderDiscord:
		tsRaw := strings.TrimSpace(headers.Get("X-Signature-Timestamp"))
		if tsRaw == "" {
			return VerifyResult{Valid: false, Reason: "signature_missing", Details: "Missing X-Signature-Timestamp header"}
		}
		if _, ok := checkTS(tsRaw); !ok {
			return VerifyResult{Valid: false, Reason: "signature_timestamp_expired", Details: "Discord timestamp outside tolerance window"}
		}
		sigBytes, err := hex.DecodeString(rawSig)
		if err != nil || len(sigBytes) != ed25519.SignatureSize {
			return VerifyResult{Valid: false, Reason: "signature_invalid", Details: "Malformed Ed25519 signature"}
		}
		msg := append([]byte(tsRaw), payload...)
		trimmedKey := strings.TrimPrefix(strings.TrimSpace(secret), "0x")
		if rawHex, hexErr := hex.DecodeString(trimmedKey); hexErr == nil && len(rawHex) == ed25519.PublicKeySize {
			if ed25519.Verify(ed25519.PublicKey(rawHex), msg, sigBytes) {
				return VerifyResult{Valid: true, Reason: "verified", Details: "Valid Discord Ed25519 signature"}
			}
		}
		pub, _ := deriveEd25519Keypair(secret)
		if ed25519.Verify(pub, msg, sigBytes) {
			return VerifyResult{Valid: true, Reason: "verified", Details: "Valid Discord Ed25519 signature"}
		}
		return VerifyResult{Valid: false, Reason: "signature_invalid", Details: "Discord Ed25519 signature mismatch"}

	case ProviderPaddle:
		var tsRaw string
		var candidates [][]byte
		for _, part := range strings.Split(strings.ReplaceAll(rawSig, ",", ";"), ";") {
			kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
			if len(kv) != 2 {
				continue
			}
			if kv[0] == "ts" {
				tsRaw = strings.TrimSpace(kv[1])
			} else if kv[0] == "h1" {
				if dec, err := hex.DecodeString(strings.TrimSpace(kv[1])); err == nil && len(dec) == sha256.Size {
					candidates = append(candidates, dec)
				}
			}
		}
		if tsRaw == "" || len(candidates) == 0 {
			return VerifyResult{Valid: false, Reason: "signature_invalid", Details: "Malformed Paddle-Signature header"}
		}
		if _, ok := checkTS(tsRaw); !ok {
			return VerifyResult{Valid: false, Reason: "signature_timestamp_expired", Details: "Paddle timestamp outside tolerance window"}
		}
		expected := computeHMAC([]byte(secret), []byte(tsRaw+":"+string(payload)))
		for _, c := range candidates {
			if hmac.Equal(c, expected) {
				return VerifyResult{Valid: true, Reason: "verified", Details: "Valid Paddle HMAC-SHA256 signature"}
			}
		}
		return VerifyResult{Valid: false, Reason: "signature_invalid", Details: "Paddle HMAC digest mismatch"}

	case ProviderTwitch:
		msgID := strings.TrimSpace(headers.Get("Twitch-Eventsub-Message-Id"))
		tsRaw := strings.TrimSpace(headers.Get("Twitch-Eventsub-Message-Timestamp"))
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
		if diff > tolerance {
			return VerifyResult{Valid: false, Reason: "signature_timestamp_expired", Details: "Twitch timestamp outside tolerance window"}
		}
		if !strings.HasPrefix(strings.ToLower(rawSig), "sha256=") {
			return VerifyResult{Valid: false, Reason: "signature_invalid", Details: "Twitch signature must start with sha256="}
		}
		dec, err := hex.DecodeString(rawSig[len("sha256="):])
		if err != nil || len(dec) != sha256.Size {
			return VerifyResult{Valid: false, Reason: "signature_invalid", Details: "Malformed Twitch signature hex"}
		}
		expected := computeHMAC([]byte(secret), []byte(msgID+tsRaw+string(payload)))
		if hmac.Equal(dec, expected) {
			return VerifyResult{Valid: true, Reason: "verified", Details: "Valid Twitch EventSub HMAC-SHA256 signature"}
		}
		return VerifyResult{Valid: false, Reason: "signature_invalid", Details: "Twitch HMAC digest mismatch"}

	case ProviderGitLab, ProviderTelegram:
		a := sha256.Sum256([]byte(rawSig))
		b := sha256.Sum256([]byte(secret))
		if hmac.Equal(a[:], b[:]) {
			return VerifyResult{Valid: true, Reason: "verified", Details: fmt.Sprintf("Valid %s secret token", norm)}
		}
		return VerifyResult{Valid: false, Reason: "signature_invalid", Details: "Secret token mismatch"}

	case ProviderVercel:
		trimmed := rawSig
		if idx := strings.Index(trimmed, "="); idx >= 0 {
			trimmed = strings.TrimSpace(trimmed[idx+1:])
		}
		dec, err := hex.DecodeString(trimmed)
		if err != nil || len(dec) != sha1.Size {
			return VerifyResult{Valid: false, Reason: "signature_invalid", Details: "Malformed Vercel HMAC-SHA1 hex"}
		}
		mac := hmac.New(sha1.New, []byte(secret))
		mac.Write(payload)
		if hmac.Equal(dec, mac.Sum(nil)) {
			return VerifyResult{Valid: true, Reason: "verified", Details: "Valid Vercel HMAC-SHA1 signature"}
		}
		return VerifyResult{Valid: false, Reason: "signature_invalid", Details: "Vercel HMAC-SHA1 mismatch"}

	case ProviderTwilio:
		dec, err := base64.StdEncoding.DecodeString(rawSig)
		if err != nil || len(dec) != sha1.Size {
			return VerifyResult{Valid: false, Reason: "signature_invalid", Details: "Malformed Twilio Base64 SHA-1 signature"}
		}
		mac := hmac.New(sha1.New, []byte(secret))
		mac.Write(payload)
		if hmac.Equal(dec, mac.Sum(nil)) {
			return VerifyResult{Valid: true, Reason: "verified", Details: "Valid Twilio HMAC-SHA1 signature"}
		}
		return VerifyResult{Valid: false, Reason: "signature_invalid", Details: "Twilio HMAC-SHA1 mismatch"}

	default:
		trimmed := rawSig
		if idx := strings.Index(trimmed, "="); idx >= 0 {
			trimmed = strings.TrimSpace(trimmed[idx+1:])
		}
		dec, err := hex.DecodeString(trimmed)
		if err != nil || len(dec) != sha256.Size {
			return VerifyResult{Valid: false, Reason: "signature_invalid", Details: "Malformed hex SHA-256 signature"}
		}
		expected := computeHMAC([]byte(secret), payload)
		if hmac.Equal(dec, expected) {
			return VerifyResult{Valid: true, Reason: "verified", Details: fmt.Sprintf("Valid %s HMAC-SHA256 signature", norm)}
		}
		return VerifyResult{Valid: false, Reason: "signature_invalid", Details: "HMAC-SHA256 digest mismatch"}
	}
}
