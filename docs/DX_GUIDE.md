# HookGuard Developer DX Guide

This guide covers Wave-4 DX artifacts shipped for local development and integration.

## 1) OpenAPI Contract

Canonical contract file:

- `openapi/hookguard.v1.yaml`

Scope:

- ingress (`POST /i/{slug}`)
- management auth, endpoints, events, replay, DLQ, dashboard, audit
- health/readiness probes

Usage examples:

```bash
# quick inspect
sed -n '1,120p' openapi/hookguard.v1.yaml
```

```bash
# optional: use any OpenAPI-compatible tooling
# e.g. preview in Swagger UI / Redoc
```

## 2) Typed TypeScript SDK

Location:

- `sdk/typescript`

Build locally:

```bash
cd sdk/typescript
npm ci
npm run typecheck
npm run build
```

Minimal usage:

```ts
import { HookGuardClient } from '@hugart/hookguard-client';

const client = new HookGuardClient({
  managementBaseUrl: 'http://localhost:3000',
  ingressBaseUrl: 'http://localhost:8080',
  apiKey: process.env.HOOKGUARD_API_KEY,
});

const endpoint = await client.createEndpoint({
  target_url: 'https://example.com/webhooks/receiver',
  fanout_target_urls: ['https://example.com/webhooks/receiver-backup'],
});

const accepted = await client.ingestWebhook(endpoint.slug, {
  type: 'invoice.created',
  source: 'sdk',
});

const event = await client.getEventDetails(accepted.delivery_id);
console.log(event.deliveries[0]?.status);
```

## 3) Webhook Sender Playground CLI

Script:

- `scripts/dev/webhook_sender.sh`

Provider presets:

- `generic`
- `stripe`
- `github`
- `shopify`
- `agent`

Template files:

- `config/playground/templates/generic.event.json`
- `config/playground/templates/stripe.payment_intent.succeeded.json`
- `config/playground/templates/github.push.json`
- `config/playground/templates/shopify.orders_create.json`
- `config/playground/templates/agent.workflow.completed.json`

Common examples:

```bash
# dry run preview
./scripts/dev/webhook_sender.sh --slug my-endpoint --provider stripe --secret my-secret --dry-run
```

```bash
# live send to ingress
./scripts/dev/webhook_sender.sh --slug my-endpoint --provider github --secret my-secret
```

```bash
# custom payload file
./scripts/dev/webhook_sender.sh --slug my-endpoint --provider generic --secret my-secret --payload-file ./payload.json
```

Notes:

- For HMAC-protected endpoints, `--secret` must match the endpoint ingress HMAC secret.
- Shopify preset emits `X-Shopify-Hmac-SHA256` in hex for HookGuard verification compatibility.
- You can override base URL with `--ingress-url`.

## 4) Policy v2 Fields (Additive)

Endpoint creation now supports additive ingress policy fields:

- `ingress_method_allowlist` (`["POST","PUT"]`)
- `ingress_max_payload_bytes` (`256..10485760`)
- `ingress_rate_limit_rps` (`0..100000`, local limiter per ingress instance)
- `delivery_circuit_breaker_threshold` (`0..10000`, 0 disables)
- `delivery_circuit_breaker_open_seconds` (`1..86400`, default `60`)

These are available in the OpenAPI contract and TypeScript SDK request types.

HMAC rotation is available via management API and SDK:

```bash
curl -sS -X POST "http://localhost:3000/api/endpoints/<endpoint-id>/hmac/rotate" \
  -H "Authorization: Bearer $HOOKGUARD_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "new_ingress_hmac_secret": "next-shared-secret",
    "grace_period_seconds": 900
  }'
```
