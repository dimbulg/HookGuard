# Provider Signature Verification & Outbound Signing

HookGuard eliminates bespoke webhook verification middleware across your services by validating **7 inbound provider schemes at the edge** (with zero-downtime key-rotation grace windows) and optionally re-signing every forwarded delivery with **Standard Webhooks v1.0**.

## Supported Inbound Providers

| Provider (`ingress_provider`) | Default Header | Cryptographic Scheme | Timestamp Replay Protection |
| --- | --- | --- | :---: |
| `stripe` | `Stripe-Signature` | `t=<unix>,v1=<hex(HMAC-SHA256(secret, "<t>.<body>"))>` | Yes (default ±300s) |
| `github` | `X-Hub-Signature-256` | `sha256=<hex(HMAC-SHA256(secret, <body>))>` | — |
| `shopify` | `X-Shopify-Hmac-Sha256` | `base64(HMAC-SHA256(secret, <body>))` | — |
| `slack` | `X-Slack-Signature` | `v0=<hex(HMAC-SHA256(secret, "v0:<ts>:<body>"))>` + `X-Slack-Request-Timestamp` | Yes (default ±300s) |
| `standard_webhooks` | `webhook-signature` | `v1,<base64(HMAC-SHA256(key, "<id>.<ts>.<body>"))>` (`whsec_` keys — Svix, Resend, Clerk, OpenAI, Supabase) | Yes (default ±300s) |
| `linear` | `Linear-Signature` | `<hex(HMAC-SHA256(secret, <body>))>` | — |
| `generic` | `X-HookGuard-Signature-256` | `sha256=<hex>` or `<hex>` over raw body | — |

## Zero-Downtime Secret Rotation

Every provider supports rotating the inbound secret with a configurable grace window (`POST /api/endpoints/{id}/hmac/rotate` or `hookguard endpoints rotate-secret`). During the grace window, HookGuard accepts requests signed with either the current or previous encrypted secret.

## Unified Outbound Signing (Standard Webhooks v1.0)

When `outbound_signing_secret` is configured on an endpoint (encrypted at rest via AES-256-GCM), `forwarder` attaches the following headers on every initial attempt, retry, and replay:

- `webhook-id`: `msg_<delivery_id>`
- `webhook-timestamp`: Unix timestamp in seconds
- `webhook-signature`: `v1,<base64(HMAC-SHA256(key, "<webhook-id>.<webhook-timestamp>.<body>"))>`
- `X-HookGuard-Delivery`: `<delivery_id>`
- `X-HookGuard-Event`: `<event_id>`
- `X-HookGuard-Signature-256`: `sha256=<hex(HMAC-SHA256(key, <body>))>`

If `outbound_signing_secret` starts with `whsec_`, HookGuard Base64-decodes the suffix per the official [Standard Webhooks v1.0 specification](https://www.standardwebhooks.com/).

### Verify in Your Backend

- **TypeScript / Node / Edge / Cloudflare Workers:** `await verifyStandardWebhook(rawBody, req.headers, secret)` from [`sdk/typescript`](../sdk/typescript/README.md)
- **Go (`net/http`):** `hookguard.VerifyMiddleware([]string{secret}, 5*time.Minute, 2<<20)` from [`sdk/go`](../sdk/go/README.md)
- **Python / FastAPI / Flask:** `verify_standard_webhook(raw_body, request.headers, secret)` from [`sdk/python`](../sdk/python/README.md)
