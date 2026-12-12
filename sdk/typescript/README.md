# HookGuard TypeScript SDK (`@hugart/hookguard-client`)

Zero-dependency TypeScript client for the HookGuard Management/Ingress API plus Standard Webhooks v1.0 receiver signature verification.

## Build & Test

```bash
cd sdk/typescript
npm ci
npm run typecheck
npm test
```

## Verify Outbound HookGuard Webhooks (Standard Webhooks v1.0)

Verify webhooks forwarded by HookGuard in 3 lines — regardless of whether the inbound source was Stripe, GitHub, Shopify, Slack, or Linear:

```ts
import { verifyStandardWebhook } from '@hugart/hookguard-client';

export async function POST(req: Request) {
  const rawBody = await req.text();
  const verified = await verifyStandardWebhook(
    rawBody,
    req.headers,
    process.env.HOOKGUARD_OUTBOUND_SECRET!,
  );
  return Response.json({ ok: true, webhookId: verified.webhookId });
}
```

## Control Plane Client

```ts
import { HookGuardClient } from '@hugart/hookguard-client';

const client = new HookGuardClient({
  managementBaseUrl: 'http://localhost:3000',
  ingressBaseUrl: 'http://localhost:8080',
  apiKey: process.env.HOOKGUARD_API_KEY,
});

const endpoint = await client.createEndpoint({
  target_url: 'https://api.yourapp.com/webhooks/stripe',
  ingress_provider: 'stripe',
  ingress_hmac_secret: process.env.STRIPE_WEBHOOK_SECRET,
  outbound_signing_secret: process.env.HOOKGUARD_OUTBOUND_SECRET,
  delivery_circuit_breaker_threshold: 5,
});

await client.updateEndpoint(endpoint.id, { is_active: false });
const diagnosis = await client.diagnoseDlq({
  delivery_id: '00000000-0000-0000-0000-000000000101',
  mode: 'auto',
});
```
