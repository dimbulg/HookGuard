# 5-Minute Migration Guides

Drop-in migration paths from **Hookdeck**, **Convoy**, **Svix**, **Hookdeck Outpost**, and **ngrok** to **HookGuard `v0.7.0`** (MIT, zero paywalls).

---

## 1. Migrating from Hookdeck (Inbound Queueing, Pacing & Local CLI)

| Hookdeck Concept | HookGuard `v0.7.0` Equivalent |
| --- | --- |
| Source URL (`https://hkdk.events/...`) | `POST https://hooks.yourapp.com/i/<slug>` |
| Verification Rules | Built-in 16 providers (`stripe`, `github`, `shopify`, `slack`, `vercel`, `twilio`, `telegram`, `bitbucket`, `discord`, `paddle`, `twitch`, `linear`, `gitlab`, `sentry`, `standard_webhooks`, `generic`) |
| Filter Rules ($2.50/M discarded in Hookdeck) | Zero-cost 11-op byte-level `delivery_filter_rules` (terminal `FILTERED`, 0 retries) |
| Transformations | Declarative `delivery_transform_rules` (`redact_fields`, `drop_fields`, `pick_fields`, `rename_fields`, `set_fields`) |
| Destination Rate Limit / Concurrency | Per-route `delivery_rate_per_sec`, `max_in_flight`, and automatic HTTP `Retry-After` respect |
| `hookdeck listen 3000` | `hookguard dev --public --forward http://localhost:3000/webhooks --provider stripe --secret whsec_local` |

**Drop-in GitOps manifest (`hookguard.endpoints.json`):**

```json
{
  "version": "hookguard/v1",
  "endpoints": [
    {
      "slug": "stripe-billing",
      "ingress_provider": "stripe",
      "ingress_hmac_secret": "${STRIPE_WEBHOOK_SECRET}",
      "target_url": "https://api.yourapp.com/internal/stripe",
      "delivery_rate_per_sec": 50,
      "max_in_flight": 10,
      "ingress_dedupe_window_sec": 3600,
      "delivery_filter_rules": {
        "event_types": ["payment_intent.*", "invoice.paid"]
      },
      "delivery_transform_rules": {
        "redact_fields": ["data.object.receipt_email"],
        "drop_fields": ["data.object.metadata.debug"]
      }
    }
  ]
}
```

Run immediately with zero Postgres/Redis:

```bash
HOOKGUARD_ENCRYPTION_KEY="$(openssl rand -hex 32)" \
hookguard serve --config hookguard.endpoints.json --data ./wal --port 8080 --ui-port 4040
```

---

## 2. Migrating from Svix (Outbound WaaS & Embeddable Customer Portal)

HookGuard uses the exact same **Standard Webhooks v1.0** signature headers (`webhook-id`, `webhook-timestamp`, `webhook-signature`, `whsec_...` keys), so **your customers do not need to change a single line of verification code!**

| Svix Feature | HookGuard `v0.7.0` Equivalent |
| --- | --- |
| `POST /api/v1/app/{app_id}/msg/` | `POST /o/publish` (`{"tenant_id": "...", "event_type": "...", "payload": {...}}`) |
| `POST /api/v1/auth/app-portal-access/` | `POST /api/portal-sessions` (returns signed `hg_ptl_...` token, `portal_url`, and ready `<iframe>`) |
| Customer Portal `<iframe>` | `GET /portal?token=<signed_token>` (white-label `brand_name` & `accent_color`, strict tenant isolation) |
| Auto-disable failing endpoints | `auto_disable_after: 50` (per-endpoint poison protection + ops alert) |
| Customer verification SDK | Existing Svix / Standard Webhooks verifier OR HookGuard zero-dep SDKs (TS, Go, Python) |

```bash
# 1. Mint a 1-hour white-label Customer Portal session for tenant "org_acme"
curl -X POST http://localhost:4040/api/portal-sessions \
  -H "Authorization: Bearer $HOOKGUARD_PORTAL_ADMIN_KEY" \
  -H "Content-Type: application/json" \
  -d '{"tenant_id":"org_acme","brand_name":"Acme Cloud","accent_color":"#38bdf8","ttl_sec":3600}'

# 2. Publish an outbound event to all matching endpoints & Event Sinks of "org_acme"
curl -X POST http://localhost:8080/o/publish \
  -H "Authorization: Bearer $HOOKGUARD_PUBLISH_KEY" \
  -H "Content-Type: application/json" \
  -d '{"tenant_id":"org_acme","event_type":"invoice.paid","idempotency_key":"inv_1001","payload":{"amount":49900}}'
```

---

## 3. Migrating from Convoy ($999/mo Self-Hosted Premium -> $0 MIT)

Every feature behind Convoy's $999/mo Premium paywall is built directly into HookGuard MIT:

- **Portal Links:** `POST /api/portal-sessions` + `GET /portal?token=...`
- **Payload Transformations:** `delivery_transform_rules`
- **Circuit Breakers:** `circuit_breaker_threshold` + `circuit_breaker_cooldown_sec`
- **OpenTelemetry Export:** `OTEL_EXPORTER_OTLP_ENDPOINT=http://otel-collector:4318` (W3C `traceparent` + OTLP/HTTP JSON spans)
- **RBAC & Multi-Tenant Management API:** Included in `management/` (`ADMIN`, `OPERATOR`, `VIEWER`, `INGEST`)

---

## 4. Migrating from Hookdeck Outpost (Multi-Destination Event Sinks)

Point any inbound route or outbound tenant subscription directly at non-HTTP destinations in `target_url` / `fanout_target_urls`:

- **AWS SQS (native SigV4, zero AWS SDK):** `sqs+https://sqs.us-east-1.amazonaws.com/123456789012/webhooks` (uses `AWS_ACCESS_KEY_ID` & `AWS_SECRET_ACCESS_KEY`)
- **Redis Streams (native RESP2 `XADD`):** `redis://redis.internal:6379/billing_stream`
- **NATS / JetStream (native `PUB`):** `nats://nats.internal:4222/billing.invoices`
- **Data Lake / DuckDB NDJSON File Sink:** `file:///var/log/hookguard/events.ndjson` (with `--allow-localhost`)
- **Slack / Discord Channels:** `slack://hooks.slack.com/services/...` or `discord://discord.com/api/webhooks/...`

---

## 5. Replacing `ngrok` for Local Webhook Development

No accounts, no session limits, plus a built-in Obsidian replay UI (`:4040`) and cryptographic verification:

```bash
hookguard dev --public \
  --route stripe=http://localhost:3000/api/webhooks/stripe \
  --route github=http://localhost:3000/api/webhooks/github \
  --provider stripe \
  --secret "$STRIPE_WEBHOOK_SECRET"
```
