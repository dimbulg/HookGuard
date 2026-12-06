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
    version: '0.1.0',
  });

  server.registerTool(
    'hookguard_health',
    {
      title: 'HookGuard Health & Operational Summary',
      description:
        'Check HookGuard management health, readiness, authenticated RBAC role, queue lag, retry depth, DLQ depth, and xAI Grok diagnostics status.',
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
      title: 'Diagnose DLQ Failure with Grok (xAI)',
      description:
        'Run redacted root-cause triage on a failed DLQ delivery or event using xAI Grok API (requires XAI_API_KEY on HookGuard management). Sensitive headers and tokens are automatically redacted before sending to Grok.',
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
      },
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
    },
    async ({ delivery_id, event_id, dlq_reason, dlq_error }) => {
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

  return server;
}
