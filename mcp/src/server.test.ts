import assert from 'node:assert/strict';
import test from 'node:test';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { HookGuardMcpClient } from './client.js';
import { createHookGuardMcpServer } from './server.js';

const ENDPOINT_ID = '00000000-0000-0000-0000-000000000010';
const EVENT_ID = '00000000-0000-0000-0000-000000000201';
const DELIVERY_ID = '00000000-0000-0000-0000-000000000101';

function jsonRes(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

async function setupHarness(
  handler: (url: string, init?: RequestInit) => Response | Promise<Response>,
  apiKey = 'test-mcp-key',
) {
  const calls: Array<{ url: string; method: string; auth: string | null; body: string | null }> = [];
  const fetchImpl: typeof fetch = async (input, init) => {
    const url = String(input);
    const headers = new Headers(init?.headers);
    calls.push({
      url,
      method: init?.method ?? 'GET',
      auth: headers.get('Authorization'),
      body: typeof init?.body === 'string' ? init.body : null,
    });
    return handler(url, init);
  };

  const apiClient = new HookGuardMcpClient({
    baseUrl: 'http://hookguard.local:3000',
    apiKey,
    fetchImpl,
  });
  const server = createHookGuardMcpServer(apiClient);
  const client = new Client({ name: 'hookguard-mcp-test', version: '0.1.0' });
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  await Promise.all([server.connect(serverTransport), client.connect(clientTransport)]);

  return {
    client,
    calls,
    close: async () => {
      await client.close();
      await server.close();
    },
  };
}

function parseToolJson(result: Awaited<ReturnType<Client['callTool']>>): Record<string, unknown> {
  const content = result.content as Array<{ type: string; text?: string }>;
  const first = content[0];
  assert.equal(first?.type, 'text');
  return JSON.parse(first?.text ?? '{}') as Record<string, unknown>;
}

test('registers all 15 HookGuard MCP tools with expected safety annotations', async () => {
  const harness = await setupHarness(() => jsonRes({}));
  try {
    const listed = await harness.client.listTools();
    const byName = new Map(listed.tools.map((t) => [t.name, t]));
    assert.deepEqual(Array.from(byName.keys()).sort(), [
      'hookguard_configure_endpoint_rules',
      'hookguard_create_endpoint',
      'hookguard_diagnose_dlq',
      'hookguard_export_config',
      'hookguard_get_endpoint',
      'hookguard_health',
      'hookguard_inspect_delivery',
      'hookguard_inspect_event',
      'hookguard_list_dlq',
      'hookguard_list_endpoints',
      'hookguard_list_events',
      'hookguard_replay_delivery',
      'hookguard_send_test_delivery',
      'hookguard_set_endpoint_active',
      'hookguard_simulate_filter',
    ]);

    for (const roName of [
      'hookguard_health',
      'hookguard_list_endpoints',
      'hookguard_get_endpoint',
      'hookguard_list_events',
      'hookguard_list_dlq',
      'hookguard_inspect_event',
      'hookguard_inspect_delivery',
      'hookguard_diagnose_dlq',
      'hookguard_export_config',
      'hookguard_simulate_filter',
    ]) {
      assert.equal(byName.get(roName)?.annotations?.readOnlyHint, true, `${roName} must be readOnlyHint`);
    }

    for (const mutName of [
      'hookguard_replay_delivery',
      'hookguard_send_test_delivery',
      'hookguard_create_endpoint',
      'hookguard_set_endpoint_active',
      'hookguard_configure_endpoint_rules',
    ]) {
      assert.equal(byName.get(mutName)?.annotations?.readOnlyHint, false, `${mutName} must be mutating`);
    }
  } finally {
    await harness.close();
  }
});

test('read-only tools query management API with Bearer auth and filter results', async () => {
  const harness = await setupHarness((url) => {
    if (url.endsWith('/api/healthz')) return jsonRes({ ok: true, status: 'live' });
    if (url.endsWith('/api/readyz')) return jsonRes({ ok: true, status: 'ready' });
    if (url.endsWith('/api/auth/check')) return jsonRes({ authenticated: true, role: 'admin' });
    if (url.includes('/api/dashboard/summary')) return jsonRes({ dlq_depth: 2, deliveries_total: 10 });
    if (url.endsWith('/api/dlq/diagnose')) return jsonRes({ enabled: false, provider: 'xai', model: null });
    if (url.endsWith('/api/endpoints')) {
      return jsonRes([
        { id: ENDPOINT_ID, slug: 'payments-live', target_url: 'https://pay.example.com', is_active: true },
        { id: '00000000-0000-0000-0000-000000000011', slug: 'legacy-hook', target_url: 'https://old.example.com', is_active: false },
      ]);
    }
    if (url.includes('/api/dlq?')) {
      return jsonRes({
        items: [{ stream_id: '1-0', delivery_id: DELIVERY_ID, event_id: EVENT_ID, slug: 'payments-live', replayable: true }],
        next_cursor: null,
      });
    }
    if (url.includes(`/api/events/${EVENT_ID}/details`)) {
      return jsonRes({ id: EVENT_ID, endpoint_slug: 'payments-live', deliveries: [] });
    }
    if (url.includes(`/api/v1/deliveries/${DELIVERY_ID}`)) {
      return jsonRes({ id: DELIVERY_ID, event_id: EVENT_ID, status: 'FAILED', response_status_code: 503 });
    }
    return jsonRes({ error: 'not found' }, 404);
  });

  try {
    const health = parseToolJson(await harness.client.callTool({ name: 'hookguard_health', arguments: {} }));
    assert.equal((health.healthz as { ok: boolean }).ok, true);
    assert.equal((health.summary as { dlq_depth: number }).dlq_depth, 2);

    const endpoints = parseToolJson(
      await harness.client.callTool({
        name: 'hookguard_list_endpoints',
        arguments: { active_only: true, slug_filter: 'pay' },
      }),
    );
    assert.equal(endpoints.count, 1);

    const dlq = parseToolJson(
      await harness.client.callTool({
        name: 'hookguard_list_dlq',
        arguments: { limit: 10, replayable_only: true },
      }),
    );
    assert.equal((dlq.items as unknown[]).length, 1);

    const event = parseToolJson(
      await harness.client.callTool({
        name: 'hookguard_inspect_event',
        arguments: { event_id: EVENT_ID },
      }),
    );
    assert.equal(event.id, EVENT_ID);

    const delivery = parseToolJson(
      await harness.client.callTool({
        name: 'hookguard_inspect_delivery',
        arguments: { delivery_id: DELIVERY_ID },
      }),
    );
    assert.equal(delivery.id, DELIVERY_ID);
    assert.equal(delivery.response_status_code, 503);
    assert.ok(harness.calls.every((c) => c.auth === 'Bearer test-mcp-key'));
  } finally {
    await harness.close();
  }
});

test('mutating tools enforce confirm=true dry-run guardrail before executing POST', async () => {
  const harness = await setupHarness((url, init) => {
    if (url.includes(`/api/v1/deliveries/${DELIVERY_ID}`) && (init?.method ?? 'GET') === 'GET') {
      return jsonRes({
        id: DELIVERY_ID,
        endpoint_slug: 'payments-live',
        target_url: 'https://pay.example.com/hook',
        status: 'FAILED',
        response_status_code: 503,
        retry_count: 5,
      });
    }
    if (url.endsWith(`/api/v1/deliveries/${DELIVERY_ID}/replay`) && init?.method === 'POST') {
      return jsonRes({ message: 'Replay queued', delivery_id: '00000000-0000-0000-0000-000000000999', status: 'QUEUED' }, 202);
    }
    if (url.endsWith(`/api/endpoints/${ENDPOINT_ID}/test-delivery`) && init?.method === 'POST') {
      return jsonRes({ message: 'Test delivery queued', delivery_id: '00000000-0000-0000-0000-000000000888', status: 'QUEUED' }, 202);
    }
    return jsonRes({ error: 'unexpected' }, 404);
  });

  try {
    const dryReplay = parseToolJson(
      await harness.client.callTool({
        name: 'hookguard_replay_delivery',
        arguments: { delivery_id: DELIVERY_ID },
      }),
    );
    assert.equal(dryReplay.dry_run, true);
    assert.equal(harness.calls.filter((c) => c.method === 'POST').length, 0);

    const realReplay = parseToolJson(
      await harness.client.callTool({
        name: 'hookguard_replay_delivery',
        arguments: { delivery_id: DELIVERY_ID, confirm: true },
      }),
    );
    assert.equal(realReplay.dry_run, false);
    assert.equal(realReplay.status, 'QUEUED');

    const dryTest = parseToolJson(
      await harness.client.callTool({
        name: 'hookguard_send_test_delivery',
        arguments: { endpoint_id: ENDPOINT_ID },
      }),
    );
    assert.equal(dryTest.dry_run, true);
    assert.equal(harness.calls.filter((c) => c.url.includes('/test-delivery')).length, 0);

    const realTest = parseToolJson(
      await harness.client.callTool({
        name: 'hookguard_send_test_delivery',
        arguments: { endpoint_id: ENDPOINT_ID, http_method: 'POST', confirm: true },
      }),
    );
    assert.equal(realTest.dry_run, false);
    assert.equal(realTest.status, 'QUEUED');
  } finally {
    await harness.close();
  }
});

test('hookguard_diagnose_dlq returns structured Grok triage and surfaces disabled state cleanly', async () => {
  let enabled = false;
  const harness = await setupHarness((url, init) => {
    if (url.endsWith('/api/dlq/diagnose') && init?.method === 'POST') {
      if (!enabled) {
        return jsonRes(
          { error: 'AI DLQ diagnostics is disabled. Set XAI_API_KEY.', code: 'AI_DIAGNOSTICS_DISABLED' },
          503,
        );
      }
      return jsonRes({
        provider: 'xai',
        model: 'grok-3-mini',
        delivery_id: DELIVERY_ID,
        event_id: EVENT_ID,
        endpoint_slug: 'payments-live',
        diagnosis: {
          category: 'upstream_5xx',
          severity: 'high',
          summary: 'Downstream returned HTTP 503.',
          root_cause: 'Temporary service outage.',
          safe_to_replay: true,
          replay_guidance: 'Safe to replay now.',
          remediation_steps: ['Verify receiver health.', 'Replay delivery.'],
        },
        redaction: { headers_redacted: 2, payload_bytes_sent: 120 },
      });
    }
    return jsonRes({ error: 'not found' }, 404);
  });

  try {
    const disabledRes = await harness.client.callTool({
      name: 'hookguard_diagnose_dlq',
      arguments: { delivery_id: DELIVERY_ID },
    });
    assert.equal(disabledRes.isError, true);
    assert.equal(parseToolJson(disabledRes).code, 'AI_DIAGNOSTICS_DISABLED');

    enabled = true;
    const okRes = await harness.client.callTool({
      name: 'hookguard_diagnose_dlq',
      arguments: { delivery_id: DELIVERY_ID, dlq_reason: 'max_retries_exceeded_initial_delivery' },
    });
    assert.notEqual(okRes.isError, true);
    const parsed = parseToolJson(okRes);
    assert.equal(parsed.provider, 'xai');
    assert.equal((parsed.diagnosis as { safe_to_replay: boolean }).safe_to_replay, true);
  } finally {
    await harness.close();
  }
});

test('v0.3.0 GitOps export, filter simulation, and guarded rule configuration tools work', async () => {
  const harness = await setupHarness((url, init) => {
    if (url.endsWith('/api/endpoints/export') && (!init?.method || init.method === 'GET')) {
      return jsonRes({ version: 'hookguard/v1', endpoints: [{ slug: 'billing', ingress_provider: 'stripe' }] });
    }
    if (url.endsWith('/api/playground/simulate') && init?.method === 'POST') {
      return jsonRes({
        provider: 'stripe',
        event_type: 'payment_intent.succeeded',
        idempotency_key: 'evt_sim_9',
        dedupe_enabled: true,
        filter_matched: true,
        filter_reason: null,
        delivery_outcome: 'DELIVER',
      });
    }
    if (url.endsWith(`/api/endpoints/${ENDPOINT_ID}`) && init?.method === 'PATCH') {
      return jsonRes({ id: ENDPOINT_ID, slug: 'billing', ingress_dedupe_window_sec: 3600 });
    }
    return jsonRes({ error: 'not found' }, 404);
  });

  try {
    const exported = parseToolJson(await harness.client.callTool({ name: 'hookguard_export_config', arguments: {} }));
    assert.equal(exported.version, 'hookguard/v1');

    const sim = parseToolJson(
      await harness.client.callTool({
        name: 'hookguard_simulate_filter',
        arguments: {
          provider: 'stripe',
          payload: { id: 'evt_sim_9', type: 'payment_intent.succeeded' },
          filter_rules: { event_types: ['payment_intent.*'] },
          dedupe_window_sec: 3600,
        },
      }),
    );
    assert.equal(sim.delivery_outcome, 'DELIVER');

    // Dry-run must NOT call PATCH
    const dryRes = parseToolJson(
      await harness.client.callTool({
        name: 'hookguard_configure_endpoint_rules',
        arguments: { endpoint_id: ENDPOINT_ID, ingress_dedupe_window_sec: 3600 },
      }),
    );
    assert.equal(dryRes.dry_run, true);
    assert.equal(harness.calls.some((c) => c.method === 'PATCH'), false);

    // Confirm=true executes PATCH
    const applied = parseToolJson(
      await harness.client.callTool({
        name: 'hookguard_configure_endpoint_rules',
        arguments: { endpoint_id: ENDPOINT_ID, ingress_dedupe_window_sec: 3600, confirm: true },
      }),
    );
    assert.equal(applied.dry_run, false);
    assert.equal(applied.ingress_dedupe_window_sec, 3600);
  } finally {
    await harness.close();
  }
});
