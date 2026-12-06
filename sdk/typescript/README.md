<p align="left">
  <img src="../../assets/hookguard-logo.png" alt="HookGuard logo" width="64" height="64" />
</p>

# @hugart/hookguard-client

Typed TypeScript client for HookGuard management and ingress APIs.

## Install (local workspace)

```bash
cd sdk/typescript
npm ci
npm run build
```

## Usage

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
  ingress_method_allowlist: ['POST'],
  ingress_max_payload_bytes: 65536,
  ingress_rate_limit_rps: 200,
  delivery_circuit_breaker_threshold: 5,
  delivery_circuit_breaker_open_seconds: 60,
});

await client.rotateEndpointHMACSecret(endpoint.id, {
  new_ingress_hmac_secret: 'next-shared-secret',
  grace_period_seconds: 900,
});

const accepted = await client.ingestWebhook(endpoint.slug, {
  type: 'invoice.created',
  source: 'sdk-example',
});

const details = await client.getEventDetails(accepted.delivery_id);
console.log(details.deliveries[0]?.status);
```

## Covered methods

- Auth: `authCheck`, `login`, `logout`
- Endpoints: `listEndpoints`, `createEndpoint`, `rotateEndpointHMACSecret`, `createTestDelivery`
- Events: `listEndpointEvents`, `getEventDetails`, `previewEventPayload`, `downloadEventPayload`
- Deliveries: `getDeliveryDetails`, `replayDelivery`, `replayDeliveriesBulk`
- Operations: `listDlqItems`, `getDlqDiagnosticsStatus`, `diagnoseDlq`, `getDashboardSummary`, `listAuditEvents`, `getManagementHealth`, `getManagementReadiness`
- Ingress: `ingestWebhook`

## API errors

Client methods throw `HookGuardApiError` with:

- `status`
- `statusText`
- `body` (parsed JSON if available)

Use `asErrorResponse(error.body)` helper for typed error extraction.
