import AxeBuilder from '@axe-core/playwright';
import { expect, Page, Route } from '@playwright/test';

export const FIXTURE_ENDPOINT_ID = '00000000-0000-0000-0000-000000000011';
export const FIXTURE_EVENT_ID = '00000000-0000-0000-0000-000000000111';
export const FIXTURE_DELIVERY_ID = '00000000-0000-0000-0000-000000000211';

const ENDPOINT_FIXTURE = {
  id: FIXTURE_ENDPOINT_ID,
  slug: 'alpha-endpoint',
  target_url: 'https://example.com/webhooks/alpha',
  fanout_target_urls: [
    'https://example.com/webhooks/alpha-secondary',
    'https://example.com/webhooks/alpha-tertiary',
  ],
  fanout_target_count: 3,
  is_active: true,
  hmac_enabled: true,
  ingress_signature_header: 'X-HookGuard-Signature-256',
  ingress_ip_allowlist: ['203.0.113.0/24'],
  ingress_content_type_allowlist: ['application/json'],
  created_at: '2026-02-28T10:00:00.000Z',
};

const EVENT_LIST_ITEM = {
  id: FIXTURE_EVENT_ID,
  http_method: 'POST',
  payload_size_bytes: 128,
  created_at: '2026-02-28T10:01:00.000Z',
  has_payload: true,
  delivery_summary: {
    total: 2,
    success: 1,
    failed: 1,
    pending: 0,
    manual: 1,
    last_status: 'FAILED',
    last_response_status_code: 503,
    last_attempt_at: '2026-02-28T10:01:30.000Z',
  },
  headers: {},
  query_params: {},
  deliveries: [],
  payload_text: null,
  payload_encoding: 'unavailable',
  payload_truncated: false,
  payload_preview_bytes: 0,
};

const DETAILS_FIXTURE = {
  id: FIXTURE_EVENT_ID,
  endpoint_id: FIXTURE_ENDPOINT_ID,
  endpoint_slug: 'alpha-endpoint',
  endpoint_target_url: 'https://example.com/webhooks/alpha',
  http_method: 'POST',
  headers: {
    'content-type': ['application/json'],
    'x-request-id': ['fixture-req-1'],
  },
  query_params: {
    source: ['fixture'],
  },
  payload_size_bytes: 128,
  payload_retained: true,
  payload_encrypted: false,
  payload_preview: {
    payloadText: '{"order":"123","currency":"USD"}',
    payloadEncoding: 'utf8',
    payloadTruncated: false,
    payloadPreviewBytes: 31,
  },
  payload_preview_permission_required: false,
  payload_download_url: `/api/events/${FIXTURE_EVENT_ID}/payload`,
  created_at: '2026-02-28T10:01:00.000Z',
  deliveries: [
    {
      id: FIXTURE_DELIVERY_ID,
      status: 'FAILED',
      response_status_code: 503,
      response_time_ms: 240,
      response_body: 'upstream timeout',
      is_manual: false,
      retry_count: 1,
      target_id: '00000000-0000-0000-0000-000000000401',
      target_url: 'https://example.com/webhooks/alpha',
      next_retry_at: '2026-02-28T10:03:00.000Z',
      created_at: '2026-02-28T10:01:30.000Z',
    },
    {
      id: '00000000-0000-0000-0000-000000000212',
      status: 'SUCCESS',
      response_status_code: 200,
      response_time_ms: 74,
      response_body: 'ok',
      is_manual: true,
      retry_count: 0,
      target_id: '00000000-0000-0000-0000-000000000402',
      target_url: 'https://example.com/webhooks/alpha-secondary',
      next_retry_at: null,
      created_at: '2026-02-28T10:01:05.000Z',
    },
  ],
};

const DLQ_FIXTURE = {
  items: [
    {
      stream_id: '1740765000000-0',
      failed_at: '2026-02-28T10:30:00.000Z',
      reason: 'max_retries_exceeded_initial_delivery',
      error: 'upstream timeout',
      source_stream: 'events_queue',
      source_consumer: 'forwarder-1',
      message_id: '1740764999000-0',
      target_url: 'https://example.com/webhooks/alpha',
      slug: 'alpha-endpoint',
      delivery_id: FIXTURE_DELIVERY_ID,
      event_id: FIXTURE_EVENT_ID,
      replayable: true,
    },
    {
      stream_id: '1740765000000-1',
      failed_at: '2026-02-28T10:30:02.000Z',
      reason: 'invalid_query_params',
      error: 'malformed query params',
      source_stream: 'events_queue',
      source_consumer: 'forwarder-1',
      message_id: '1740764999000-1',
      target_url: 'https://example.com/webhooks/alpha',
      slug: 'alpha-endpoint',
      delivery_id: '00000000-0000-0000-0000-000000000213',
      event_id: '00000000-0000-0000-0000-000000000113',
      replayable: true,
    },
  ],
  next_cursor: null,
};

const AUDIT_FIXTURE = {
  items: [
    {
      id: 1001,
      created_at: '2026-02-28T10:40:00.000Z',
      actor_key_id: 'admin-key',
      actor_role: 'admin',
      action: 'delivery.replay',
      resource_type: 'delivery',
      resource_id: FIXTURE_DELIVERY_ID,
      outcome: 'success',
      metadata: {
        endpoint_slug: 'alpha-endpoint',
      },
    },
    {
      id: 1000,
      created_at: '2026-02-28T10:35:00.000Z',
      actor_key_id: 'readonly-key',
      actor_role: 'readonly',
      action: 'endpoint.create',
      resource_type: 'endpoint',
      resource_id: FIXTURE_ENDPOINT_ID,
      outcome: 'denied',
      metadata: {
        reason: 'permission_denied',
      },
    },
  ],
  next_cursor: null,
};

const SUMMARY_FIXTURE = {
  window_minutes: 60,
  deliveries_total: 200,
  deliveries_success: 196,
  deliveries_failed: 4,
  deliveries_retrying: 2,
  success_rate_percent: 98,
  latency_p95_ms: 140,
  latency_p99_ms: 260,
  queue_lag: 3,
  queue_pending: 1,
  retry_queue_depth: 4,
  dlq_depth: 2,
  top_failed_endpoints: [
    {
      slug: 'alpha-endpoint',
      failed_deliveries: 4,
      last_failed_at: '2026-02-28T10:40:00.000Z',
    },
  ],
};

async function fulfillJSON(route: Route, body: unknown, status = 200): Promise<void> {
  await route.fulfill({
    status,
    headers: {
      'content-type': 'application/json',
    },
    body: JSON.stringify(body),
  });
}

export async function mockManagementApis(page: Page): Promise<void> {
  await page.route('**/api/**', async (route) => {
    const request = route.request();
    const method = request.method().toUpperCase();
    const url = new URL(request.url());
    const { pathname } = url;

    // Keep auth flow real to validate session/middleware behavior.
    if (pathname.startsWith('/api/auth/')) {
      await route.continue();
      return;
    }

    if (method === 'GET' && pathname === '/api/dashboard/summary') {
      await fulfillJSON(route, SUMMARY_FIXTURE);
      return;
    }

    if (method === 'GET' && pathname === '/api/endpoints') {
      await fulfillJSON(route, [ENDPOINT_FIXTURE]);
      return;
    }

    if (method === 'GET' && pathname === `/api/endpoints/${FIXTURE_ENDPOINT_ID}/events`) {
      const status = url.searchParams.get('status') ?? 'all';
      const withStatus = {
        ...EVENT_LIST_ITEM,
        delivery_summary: {
          ...EVENT_LIST_ITEM.delivery_summary,
          last_status: status === 'successful' ? 'SUCCESS' : status === 'pending' ? 'PENDING' : EVENT_LIST_ITEM.delivery_summary.last_status,
        },
      };
      await fulfillJSON(route, {
        items: [withStatus],
        next_cursor: null,
      });
      return;
    }

    if (method === 'GET' && pathname === `/api/events/${FIXTURE_EVENT_ID}/details`) {
      await fulfillJSON(route, DETAILS_FIXTURE);
      return;
    }

    if (method === 'GET' && pathname === `/api/events/${FIXTURE_EVENT_ID}/preview`) {
      await fulfillJSON(route, {
        event_id: FIXTURE_EVENT_ID,
        payload_size_bytes: 128,
        max_bytes: 32768,
        payload_text: '{"order":"123","currency":"USD"}',
        payload_encoding: 'utf8',
        payload_truncated: false,
        payload_preview_bytes: 31,
        content_type: 'application/json',
        download_url: `/api/events/${FIXTURE_EVENT_ID}/payload`,
      });
      return;
    }

    if (method === 'POST' && pathname === `/api/endpoints/${FIXTURE_ENDPOINT_ID}/test-delivery`) {
      await fulfillJSON(route, {
        status: 'QUEUED',
        event_id: '00000000-0000-0000-0000-000000000311',
        delivery_id: '00000000-0000-0000-0000-000000000311',
        message: 'Test delivery accepted',
      }, 202);
      return;
    }

    if (method === 'POST' && /^\/api\/v1\/deliveries\/[0-9a-f-]+\/replay$/i.test(pathname)) {
      await fulfillJSON(route, {
        delivery_id: '00000000-0000-0000-0000-000000000411',
        status: 'QUEUED',
      }, 202);
      return;
    }

    if (method === 'POST' && pathname === '/api/v1/deliveries/replay-bulk') {
      await fulfillJSON(route, {
        requested_count: 2,
        queued_count: 2,
        failed_count: 0,
      }, 202);
      return;
    }

    if (method === 'GET' && pathname === '/api/dlq') {
      const search = (url.searchParams.get('search') ?? '').toLowerCase().trim();
      const filtered = search
        ? DLQ_FIXTURE.items.filter((entry) => {
            const haystack = [entry.delivery_id, entry.event_id, entry.slug, entry.reason]
              .filter(Boolean)
              .join(' ')
              .toLowerCase();
            return haystack.includes(search);
          })
        : DLQ_FIXTURE.items;
      await fulfillJSON(route, { items: filtered, next_cursor: null });
      return;
    }

    if (method === 'GET' && pathname === '/api/audit') {
      const outcome = (url.searchParams.get('outcome') ?? '').toLowerCase();
      const filtered = outcome
        ? AUDIT_FIXTURE.items.filter((item) => item.outcome === outcome)
        : AUDIT_FIXTURE.items;
      await fulfillJSON(route, { items: filtered, next_cursor: null });
      return;
    }

    await route.continue();
  });
}

export async function loginAsAdmin(page: Page): Promise<void> {
  const key = process.env.HOOKGUARD_API_KEY ?? 'e2e-admin-key';
  await page.goto('/login');
  await page.locator('input[type="password"]').fill(key);
  await Promise.all([
    page.waitForURL('**/'),
    page.getByRole('button', { name: /sign in/i }).click(),
  ]);
  await expect(page).toHaveURL(/\/$/);
}

export async function expectNoSeriousA11yIssues(page: Page): Promise<void> {
  const analysis = await new AxeBuilder({ page }).analyze();
  const blocking = analysis.violations.filter((violation) => {
    return violation.impact === 'serious' || violation.impact === 'critical';
  });

  expect(
    blocking,
    `Serious accessibility violations found: ${blocking
      .map((item) => `${item.id} (${item.impact})`)
      .join(', ')}`,
  ).toEqual([]);
}
