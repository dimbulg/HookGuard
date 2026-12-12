# Provider Signature Verification, Edge Deduplication & Outbound Signing

HookGuard eliminates bespoke webhook verification middleware across your services by validating **12 inbound provider schemes at the edge** (covering HMAC-SHA256, Base64 HMAC, timestamped replay windows, constant-time tokens, and asymmetric **Ed25519**), deduplicating upstream retries at the edge, and optionally re-signing every forwarded delivery with **Standard Webhooks v1.0**.

## Supported Inbound Providers (12)

| Provider (`ingress_provider`) | Default Header | Cryptographic Scheme | Replay Protection | Auto Idempotency Key |
| --- | --- | --- | :---: | --- |
| `stripe` | `Stripe-Signature` | `t=<unix>,v1=<hex(HMAC-SHA256(secret, "<t>.<body>"))>` | Yes (±300s) | JSON `id` (`evt_...`) |
| `github` | `X-Hub-Signature-256` | `sha256=<hex(HMAC-SHA256(secret, <body>))>` | — | `X-GitHub-Delivery` |
| `shopify` | `X-Shopify-Hmac-Sha256` | `base64(HMAC-SHA256(secret, <body>))` | — | `X-Shopify-Webhook-Id` |
| `slack` | `X-Slack-Signature` | `v0=<hex(HMAC-SHA256(secret, "v0:<ts>:<body>"))>` + `X-Slack-Request-Timestamp` | Yes (±300s) | JSON `event_id` |
| `standard_webhooks` | `webhook-signature` | `v1,<base64(HMAC-SHA256(key, "<id>.<ts>.<body>"))>` (`whsec_` — Svix, Resend, Clerk, OpenAI, Supabase) | Yes (±300s) | `webhook-id` |
| `linear` | `Linear-Signature` | `<hex(HMAC-SHA256(secret, <body>))>` | — | `Linear-Delivery` |
| `discord` | `X-Signature-Ed25519` | **Asymmetric Ed25519** (`crypto/ed25519`) over `<X-Signature-Timestamp><body>` using 64-hex public key | Yes (±300s) | JSON `id` |
| `paddle` | `Paddle-Signature` | `ts=<unix>;h1=<hex(HMAC-SHA256(secret, "<ts>:<body>"))>` | Yes (±300s) | JSON `event_id` |
| `twitch` | `Twitch-Eventsub-Message-Signature` | `sha256=<hex(HMAC-SHA256(secret, "<id><rfc3339_ts><body>"))>` | Yes (RFC3339) | `Twitch-Eventsub-Message-Id` |
| `gitlab` | `X-Gitlab-Token` | Constant-time SHA-256 token digest comparison | — | `X-Gitlab-Event-UUID` |
| `sentry` | `Sentry-Hook-Signature` | `<hex(HMAC-SHA256(client_secret, <body>))>` | — | `Request-ID` |
| `generic` | `X-HookGuard-Signature-256` | `sha256=<hex>` or `<hex>` over raw body | — | `Idempotency-Key` / SHA-256 |

## Edge Idempotency & Replay Deduplication

Configure `ingress_dedupe_window_sec` (e.g., `300`, `3600`, or up to `86400` seconds) per endpoint. When enabled:

1. `ingress` extracts the idempotency key from `Idempotency-Key` / `X-HookGuard-Idempotency-Key`, the provider's delivery header, JSON top-level `id`/`event_id`, or a deterministic SHA-256 payload digest fallback.
2. Before persisting a duplicate event, `ingress` checks PostgreSQL (durable source of truth, accelerated by a bounded post-persist memory cache).
3. Duplicate retries inside the window receive `202 Accepted` with `{"delivery_id": "<original_id>", "deduplicated": true}` without re-queuing duplicate downstream deliveries.

## Declarative Event Filtering & Encrypted Custom Headers

Configure `delivery_filter_rules` (`event_types` glob patterns + JSON dot-path predicates `eq`, `neq`, `exists`, `not_exists`, `prefix`, `contains`, `in`, `gt`, `gte`, `lt`, `lte`), `delivery_timeout_ms` (`500`–`30000`), and AES-256-GCM encrypted `outbound_custom_headers` per endpoint. Non-matching events are persisted durably and marked `FILTERED` without consuming retries or polluting the DLQ.

## Zero-Downtime Secret Rotation

Every provider (including Discord Ed25519 public keys and GitLab tokens) supports rotating the inbound secret with a configurable grace window (`POST /api/endpoints/{id}/hmac/rotate` or `hookguard endpoints rotate-secret`). During the grace window, HookGuard accepts requests signed with either the current or previous encrypted key.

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
