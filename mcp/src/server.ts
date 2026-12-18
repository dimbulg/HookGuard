import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';
import { HookGuardHttpError, HookGuardMcpClient } from './client.js';

const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const MAX_TEST_PAYLOAD_BYTES = 16 * 1024;

function jsonToolResult(data: unknown, isError = false) {
  return {
    isError,
    content: [
      {
        type: 'text' as const,
        text: JSON.stringify(data, null, 2),
      },
    ],
  };
}

function formatError(error: unknown) {
  if (error instanceof HookGuardHttpError) {
    return jsonToolResult(
      {
        error: error.message,
        status: error.status,
        code: error.code,
      },
      true,
    );
  }
  return jsonToolResult(
    {
      error: error instanceof Error ? error.message : String(error),
    },
    true,
  );
}

export function createHookGuardMcpServer(client: HookGuardMcpClient): McpServer {
  const server = new McpServer({
    name: 'hookguard',
    version: '0.7.0',
  });

  server.registerTool(
    'hookguard_health',
    {
      title: 'HookGuard Health & Operational Summary',
      description:
        'Check HookGuard management health, readiness, authenticated RBAC role, queue lag, retry depth, DLQ depth, and AI diagnostics configuration.',
      inputSchema: {
        window_minutes: z
          .number()
          .int()
          .min(5)
          .max(1440)
          .optional()
          .describe('Dashboard metrics aggregation window in minutes (default: 60).'),
      },
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
    },
    async ({ window_minutes }) => {
      try {
        const snapshot = await client.getHealthSnapshot(window_minutes ?? 60);
        return jsonToolResult(snapshot);
      } catch (error) {
        return formatError(error);
      }
    },
  );

  server.registerTool(
    'hookguard_list_endpoints',
    {
      title: 'List HookGuard Endpoints',
      description:
        'List configured webhook endpoints, target URLs, fanout targets, HMAC status, and ingress/circuit-breaker policies.',
      inputSchema: {
        slug_filter: z
          .string()
          .max(128)
          .optional()
          .describe('Optional case-insensitive substring filter on endpoint slug or target URL.'),
        active_only: z
          .boolean()
          .optional()
          .describe('If true, return only active endpoints.'),
      },
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
    },
    async ({ slug_filter, active_only }) => {
      try {
        let endpoints = await client.listEndpoints();
        if (active_only) {
          endpoints = endpoints.filter((ep) => Boolean(ep.is_active));
        }
        if (slug_filter && slug_filter.trim()) {
          const needle = slug_filter.trim().toLowerCase();
          endpoints = endpoints.filter((ep) => {
            const slug = String(ep.slug ?? '').toLowerCase();
            const target = String(ep.target_url ?? '').toLowerCase();
            return slug.includes(needle) || target.includes(needle);
          });
        }
        return jsonToolResult({
          count: endpoints.length,
          endpoints,
        });
      } catch (error) {
        return formatError(error);
      }
    },
  );

  server.registerTool(
    'hookguard_get_endpoint',
    {
      title: 'Get Single Endpoint Details',
      description:
        'Inspect a single webhook endpoint by endpoint_id, including provider verification scheme, outbound Standard Webhooks signing status, fanout targets, and circuit breaker settings.',
      inputSchema: {
        endpoint_id: z
          .string()
          .regex(UUID_REGEX, 'endpoint_id must be a valid UUID')
          .describe('UUID of the endpoint to inspect.'),
      },
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
    },
    async ({ endpoint_id }) => {
      try {
        const endpoint = await client.getEndpoint(endpoint_id);
        return jsonToolResult(endpoint);
      } catch (error) {
        return formatError(error);
      }
    },
  );

  server.registerTool(
    'hookguard_list_events',
    {
      title: 'List Endpoint Webhook Events',
      description:
        'List recent persisted webhook events for a specific endpoint with optional status and search filtering.',
      inputSchema: {
        endpoint_id: z
          .string()
          .regex(UUID_REGEX, 'endpoint_id must be a valid UUID')
          .describe('UUID of the endpoint.'),
        status: z
          .enum(['all', 'failed', 'pending', 'successful', 'manual', 'filtered'])
          .optional()
          .describe('Optional delivery status filter (default: all).'),
        search: z
          .string()
          .max(128)
          .optional()
          .describe('Optional search substring (event ID, delivery ID, or HTTP method).'),
        limit: z
          .number()
          .int()
          .min(1)
          .max(100)
          .optional()
          .describe('Maximum number of events to return (default: 20).'),
      },
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
    },
    async ({ endpoint_id, status, search, limit }) => {
      try {
        const events = await client.listEndpointEvents(endpoint_id, {
          status: status ?? 'all',
          search,
          limit: limit ?? 20,
        });
        return jsonToolResult(events);
      } catch (error) {
        return formatError(error);
      }
    },
  );

  server.registerTool(
    'hookguard_list_dlq',
    {
      title: 'List Dead-Letter Queue (DLQ) Entries',
      description:
        'Inspect failed webhook deliveries in the HookGuard Dead-Letter Queue with optional filtering by endpoint slug, failure reason, or replayability.',
      inputSchema: {
        limit: z
          .number()
          .int()
          .min(1)
          .max(100)
          .optional()
          .describe('Maximum number of DLQ items to return (default: 20, max: 100).'),
        cursor: z
          .string()
          .optional()
          .describe('Redis stream ID cursor for pagination (from previous next_cursor).'),
        endpoint: z
          .string()
          .max(128)
          .optional()
          .describe('Filter DLQ items by endpoint slug substring.'),
        reason: z
          .string()
          .max(128)
          .optional()
          .describe('Filter DLQ items by failure reason substring.'),
        replayable_only: z
          .boolean()
          .optional()
          .describe('If true, only return entries that can be safely replayed.'),
      },
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
    },
    async ({ limit, cursor, endpoint, reason, replayable_only }) => {
      try {
        const result = await client.listDlq({
          limit: limit ?? 20,
          cursor,
          endpoint,
          reason,
          replayable_only,
        });
        return jsonToolResult(result);
      } catch (error) {
        return formatError(error);
      }
    },
  );

  server.registerTool(
    'hookguard_inspect_event',
    {
      title: 'Inspect Webhook Event Details',
      description:
        'Inspect a persisted webhook event including redacted headers, bounded payload preview, and all delivery attempts.',
      inputSchema: {
        event_id: z
          .string()
          .regex(UUID_REGEX, 'event_id must be a valid UUID')
          .describe('UUID of the webhook event to inspect.'),
        preview_bytes: z
          .number()
          .int()
          .min(256)
          .max(65536)
          .optional()
          .describe('Maximum payload preview size in bytes (default: 16384).'),
      },
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
    },
    async ({ event_id, preview_bytes }) => {
      try {
        const details = await client.inspectEvent(event_id, preview_bytes);
        return jsonToolResult(details);
      } catch (error) {
        return formatError(error);
      }
    },
  );

  server.registerTool(
    'hookguard_inspect_delivery',
    {
      title: 'Inspect Single Delivery Attempt',
      description:
        'Inspect a specific webhook delivery attempt by delivery_id, including HTTP status code, latency, response body, retry count, and parent event metadata.',
      inputSchema: {
        delivery_id: z
          .string()
          .regex(UUID_REGEX, 'delivery_id must be a valid UUID')
          .describe('UUID of the delivery attempt to inspect.'),
        preview_bytes: z
          .number()
          .int()
          .min(256)
          .max(65536)
          .optional()
          .describe('Maximum parent event payload preview size in bytes (default: 8192).'),
      },
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
    },
    async ({ delivery_id, preview_bytes }) => {
      try {
        const details = await client.inspectDelivery(delivery_id, preview_bytes);
        return jsonToolResult(details);
      } catch (error) {
        return formatError(error);
      }
    },
  );

  server.registerTool(
    'hookguard_diagnose_dlq',
    {
      title: 'Diagnose DLQ Failure (AI or Local SRE Heuristics)',
      description:
        'Run redacted root-cause triage on a failed DLQ delivery or event. Supports mode="auto" (uses configured AI provider such as xAI Grok, OpenAI, OpenRouter, or Ollama, falling back to zero-key local SRE heuristic rules), mode="heuristic" (always local, zero external calls), or mode="ai" (requires external AI API key).',
      inputSchema: {
        delivery_id: z
          .string()
          .regex(UUID_REGEX, 'delivery_id must be a valid UUID')
          .optional()
          .describe('UUID of the failed delivery to diagnose.'),
        event_id: z
          .string()
          .regex(UUID_REGEX, 'event_id must be a valid UUID')
          .optional()
          .describe('UUID of the event to diagnose (used if delivery_id is omitted).'),
        dlq_reason: z
          .string()
          .max(256)
          .optional()
          .describe('Optional DLQ failure reason from hookguard_list_dlq.'),
        dlq_error: z
          .string()
          .max(1024)
          .optional()
          .describe('Optional DLQ error string from hookguard_list_dlq.'),
        mode: z
          .enum(['ai', 'heuristic', 'auto'])
          .optional()
          .describe('Diagnostics mode: "ai" (external LLM only), "heuristic" (local rules), or "auto" (LLM if configured else local rules).'),
      },
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
    },
    async ({ delivery_id, event_id, dlq_reason, dlq_error, mode }) => {
      if (!delivery_id && !event_id) {
        return jsonToolResult(
          { error: 'Provide either delivery_id or event_id to diagnose.' },
          true,
        );
      }
      try {
        const diagnosis = await client.diagnoseDlq({
          delivery_id,
          event_id,
          dlq_reason,
          dlq_error,
          mode,
        });
        return jsonToolResult(diagnosis);
      } catch (error) {
        return formatError(error);
      }
    },
  );

  server.registerTool(
    'hookguard_replay_delivery',
    {
      title: 'Replay Single Delivery (Guarded Mutation)',
      description:
        'Queue a single failed delivery for manual replay through HookGuard guarded queue controls. Intentionally single-delivery only (no bulk replay) to prevent accidental replay storms. Pass confirm=true to execute; omitting confirm returns a safe dry-run preview.',
      inputSchema: {
        delivery_id: z
          .string()
          .regex(UUID_REGEX, 'delivery_id must be a valid UUID')
          .describe('UUID of the single delivery to replay.'),
        confirm: z
          .boolean()
          .default(false)
          .describe(
            'Safety guardrail: set to true only after verifying the delivery is safe to replay. Defaults to false (dry-run preview).',
          ),
      },
      annotations: {
        readOnlyHint: false,
        destructiveHint: false,
        idempotentHint: false,
        openWorldHint: false,
      },
    },
    async ({ delivery_id, confirm }) => {
      try {
        if (!confirm) {
          const delivery = await client.inspectDelivery(delivery_id, 1024).catch(() => null);
          return jsonToolResult({
            dry_run: true,
            action: 'hookguard_replay_delivery',
            delivery_id,
            message:
              'Dry-run safety check: replay was NOT queued. Inspect the target below and re-call with confirm=true to queue this single replay.',
            delivery_preview: delivery
              ? {
                  endpoint_slug: delivery.endpoint_slug,
                  target_url: delivery.target_url,
                  status: delivery.status,
                  response_status_code: delivery.response_status_code,
                  retry_count: delivery.retry_count,
                }
              : null,
          });
        }

        const queued = await client.replayDelivery(delivery_id);
        return jsonToolResult({
          dry_run: false,
          replayed_from_delivery_id: delivery_id,
          ...queued,
        });
      } catch (error) {
        return formatError(error);
      }
    },
  );

  server.registerTool(
    'hookguard_send_test_delivery',
    {
      title: 'Send Synthetic Test Delivery (Guarded Mutation)',
      description:
        'Queue a single synthetic test webhook to an existing HookGuard endpoint to verify downstream connectivity before replaying DLQ traffic. Pass confirm=true to execute; omitting confirm returns a safe dry-run preview.',
      inputSchema: {
        endpoint_id: z
          .string()
          .regex(UUID_REGEX, 'endpoint_id must be a valid UUID')
          .describe('UUID of the target endpoint.'),
        http_method: z
          .enum(['POST', 'PUT', 'PATCH'])
          .default('POST')
          .describe('HTTP method for the synthetic test delivery (default: POST).'),
        payload: z
          .record(z.string(), z.unknown())
          .optional()
          .describe('Optional JSON object payload (max 16 KiB).'),
        confirm: z
          .boolean()
          .default(false)
          .describe(
            'Safety guardrail: set to true to send the test webhook. Defaults to false (dry-run preview).',
          ),
      },
      annotations: {
        readOnlyHint: false,
        destructiveHint: false,
        idempotentHint: false,
        openWorldHint: false,
      },
    },
    async ({ endpoint_id, http_method, payload, confirm }) => {
      const effectivePayload = payload ?? {
        event: 'hookguard.mcp.test_delivery',
        source: 'hookguard-mcp',
        timestamp: new Date().toISOString(),
      };
      const serializedBytes = Buffer.byteLength(JSON.stringify(effectivePayload), 'utf8');
      if (serializedBytes > MAX_TEST_PAYLOAD_BYTES) {
        return jsonToolResult(
          {
            error: `Test payload exceeds ${MAX_TEST_PAYLOAD_BYTES} bytes (got ${serializedBytes} bytes).`,
          },
          true,
        );
      }

      try {
        if (!confirm) {
          return jsonToolResult({
            dry_run: true,
            action: 'hookguard_send_test_delivery',
            endpoint_id,
            http_method,
            payload_bytes: serializedBytes,
            message:
              'Dry-run safety check: test delivery was NOT queued. Re-call with confirm=true to queue this single test webhook.',
          });
        }

        const queued = await client.sendTestDelivery(endpoint_id, {
          http_method,
          payload: effectivePayload,
        });
        return jsonToolResult({
          dry_run: false,
          endpoint_id,
          http_method,
          ...queued,
        });
      } catch (error) {
        return formatError(error);
      }
    },
  );

  server.registerTool(
    'hookguard_create_endpoint',
    {
      title: 'Create Webhook Endpoint (Guarded Mutation)',
      description:
        'Create a single new HookGuard webhook endpoint with optional provider verification preset and circuit breaker policy. Pass confirm=true to execute; omitting confirm returns a safe dry-run preview.',
      inputSchema: {
        target_url: z
          .string()
          .url()
          .describe('Public SSRF-safe downstream URL to forward webhooks to.'),
        ingress_provider: z
          .enum([
            'generic',
            'stripe',
            'github',
            'shopify',
            'slack',
            'standard_webhooks',
            'linear',
            'discord',
            'paddle',
            'twitch',
            'gitlab',
            'sentry',
          ])
          .default('generic')
          .describe('Inbound signature verification preset (default: generic).'),
        slug: z
          .string()
          .regex(/^[a-zA-Z0-9_-]{3,32}$/, 'slug must be 3-32 alphanumeric/dash/underscore chars')
          .optional()
          .describe('Optional custom endpoint slug (auto-generated if omitted).'),
        ingress_dedupe_window_sec: z
          .number()
          .int()
          .min(0)
          .max(86400)
          .optional()
          .describe('Optional edge deduplication window in seconds (0 = disabled).'),
        delivery_circuit_breaker_threshold: z
          .number()
          .int()
          .min(0)
          .max(10000)
          .optional()
          .describe('Optional consecutive failure threshold for circuit breaker.'),
        confirm: z
          .boolean()
          .default(false)
          .describe('Safety guardrail: pass true to create the endpoint. Defaults to false (dry-run).'),
      },
      annotations: {
        readOnlyHint: false,
        destructiveHint: false,
        idempotentHint: false,
        openWorldHint: false,
      },
    },
    async ({
      target_url,
      ingress_provider,
      slug,
      ingress_dedupe_window_sec,
      delivery_circuit_breaker_threshold,
      confirm,
    }) => {
      try {
        if (!confirm) {
          return jsonToolResult({
            dry_run: true,
            action: 'hookguard_create_endpoint',
            target_url,
            ingress_provider,
            ...(slug ? { slug } : {}),
            ...(ingress_dedupe_window_sec != null ? { ingress_dedupe_window_sec } : {}),
            delivery_circuit_breaker_threshold: delivery_circuit_breaker_threshold ?? 0,
            message:
              'Dry-run safety check: endpoint was NOT created. Re-call with confirm=true to create this endpoint.',
          });
        }
        const created = await client.createEndpoint({
          target_url,
          ingress_provider,
          ...(slug ? { slug } : {}),
          ...(ingress_dedupe_window_sec != null ? { ingress_dedupe_window_sec } : {}),
          ...(delivery_circuit_breaker_threshold != null
            ? { delivery_circuit_breaker_threshold }
            : {}),
        });
        return jsonToolResult({ dry_run: false, ...created });
      } catch (error) {
        return formatError(error);
      }
    },
  );

  server.registerTool(
    'hookguard_set_endpoint_active',
    {
      title: 'Pause or Resume Endpoint (Guarded Mutation)',
      description:
        'Pause or resume a single HookGuard endpoint (sets is_active=false or true) during incidents or maintenance windows. Pass confirm=true to execute; omitting confirm returns a safe dry-run preview.',
      inputSchema: {
        endpoint_id: z
          .string()
          .regex(UUID_REGEX, 'endpoint_id must be a valid UUID')
          .describe('UUID of the endpoint to pause or resume.'),
        is_active: z
          .boolean()
          .describe('Set to false to pause ingest/delivery, or true to resume.'),
        confirm: z
          .boolean()
          .default(false)
          .describe('Safety guardrail: pass true to apply the state change. Defaults to false (dry-run).'),
      },
      annotations: {
        readOnlyHint: false,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
    },
    async ({ endpoint_id, is_active, confirm }) => {
      try {
        if (!confirm) {
          return jsonToolResult({
            dry_run: true,
            action: 'hookguard_set_endpoint_active',
            endpoint_id,
            is_active,
            message:
              'Dry-run safety check: endpoint state was NOT changed. Re-call with confirm=true to apply.',
          });
        }
        const updated = await client.updateEndpoint(endpoint_id, { is_active });
        return jsonToolResult({ dry_run: false, ...updated });
      } catch (error) {
        return formatError(error);
      }
    },
  );

  server.registerTool(
    'hookguard_export_config',
    {
      title: 'Export Declarative GitOps Endpoint Config',
      description:
        'Export all configured endpoints in the authenticated organization as a portable hookguard/v1 GitOps manifest (redacting all secret material).',
      inputSchema: {},
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
    },
    async () => {
      try {
        const manifest = await client.exportConfig();
        return jsonToolResult(manifest);
      } catch (error) {
        return formatError(error);
      }
    },
  );

  server.registerTool(
    'hookguard_simulate_filter',
    {
      title: 'Simulate Webhook Filter & Idempotency Rules',
      description:
        'Dry-run evaluate event_types globs, JSON path filter conditions, and edge idempotency key extraction against sample headers and payload without sending any network request.',
      inputSchema: {
        provider: z
          .enum([
            'generic',
            'stripe',
            'github',
            'shopify',
            'slack',
            'standard_webhooks',
            'linear',
            'discord',
            'paddle',
            'twitch',
            'gitlab',
            'sentry',
          ])
          .default('generic')
          .describe('Webhook provider format for event-type & idempotency extraction.'),
        headers: z
          .record(z.string(), z.string())
          .optional()
          .describe('Optional sample HTTP headers.'),
        payload: z
          .union([z.string(), z.record(z.string(), z.unknown())])
          .describe('Sample webhook JSON payload (string or object).'),
        filter_rules: z
          .record(z.string(), z.unknown())
          .nullable()
          .optional()
          .describe('Optional declarative delivery_filter_rules object to test.'),
        dedupe_window_sec: z
          .number()
          .int()
          .min(0)
          .max(86400)
          .optional()
          .describe('Optional deduplication window in seconds.'),
      },
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
    },
    async ({ provider, headers, payload, filter_rules, dedupe_window_sec }) => {
      try {
        const result = await client.simulateFilter({
          provider,
          headers,
          payload,
          filter_rules: filter_rules ?? null,
          dedupe_window_sec,
        });
        return jsonToolResult(result);
      } catch (error) {
        return formatError(error);
      }
    },
  );

  server.registerTool(
    'hookguard_configure_endpoint_rules',
    {
      title: 'Configure Endpoint Filter, Dedupe & Timeout Rules (Guarded Mutation)',
      description:
        'Configure or clear delivery_filter_rules, ingress_dedupe_window_sec, and delivery_timeout_ms on a single endpoint. Pass confirm=true to apply; omitting confirm returns a safe dry-run preview.',
      inputSchema: {
        endpoint_id: z
          .string()
          .regex(UUID_REGEX, 'endpoint_id must be a valid UUID')
          .describe('UUID of the single endpoint to update.'),
        ingress_dedupe_window_sec: z
          .number()
          .int()
          .min(0)
          .max(86400)
          .optional()
          .describe('Edge idempotency deduplication window in seconds (0 disables dedupe).'),
        delivery_filter_rules: z
          .record(z.string(), z.unknown())
          .nullable()
          .optional()
          .describe('Declarative delivery_filter_rules object (or null to clear filter rules).'),
        delivery_timeout_ms: z
          .number()
          .int()
          .min(500)
          .max(30000)
          .nullable()
          .optional()
          .describe('Per-endpoint outbound HTTP timeout in ms (or null for default).'),
        confirm: z
          .boolean()
          .default(false)
          .describe('Safety guardrail: pass true to apply rules. Defaults to false (dry-run).'),
      },
      annotations: {
        readOnlyHint: false,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
    },
    async ({
      endpoint_id,
      ingress_dedupe_window_sec,
      delivery_filter_rules,
      delivery_timeout_ms,
      confirm,
    }) => {
      try {
        const patchBody: Record<string, unknown> = {};
        if (ingress_dedupe_window_sec !== undefined) {
          patchBody.ingress_dedupe_window_sec = ingress_dedupe_window_sec;
        }
        if (delivery_filter_rules !== undefined) {
          patchBody.delivery_filter_rules = delivery_filter_rules;
        }
        if (delivery_timeout_ms !== undefined) {
          patchBody.delivery_timeout_ms = delivery_timeout_ms;
        }
        if (Object.keys(patchBody).length === 0) {
          return jsonToolResult(
            {
              error:
                'Specify at least one of ingress_dedupe_window_sec, delivery_filter_rules, or delivery_timeout_ms.',
            },
            true,
          );
        }
        if (!confirm) {
          return jsonToolResult({
            dry_run: true,
            action: 'hookguard_configure_endpoint_rules',
            endpoint_id,
            changes: patchBody,
            message:
              'Dry-run safety check: endpoint rules were NOT modified. Re-call with confirm=true to apply.',
          });
        }
        const updated = await client.updateEndpoint(endpoint_id, patchBody);
        return jsonToolResult({ dry_run: false, ...updated });
      } catch (error) {
        return formatError(error);
      }
    },
  );

  return server;
}
