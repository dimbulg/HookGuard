package signing

import (
	"crypto/hmac"
	"crypto/rand"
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
	case ProviderStandardWebhooks, "standard-webhooks", "svix":
		return ProviderStandardWebhooks
	case ProviderLinear:
		return ProviderLinear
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
	default:
		return "X-HookGuard-Signature-256"
	}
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
	headers.Set("User-Agent", "HookGuard-CLI/0.2.0")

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
