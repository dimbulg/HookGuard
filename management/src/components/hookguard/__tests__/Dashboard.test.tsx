import React from 'react';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { Dashboard } from '@/components/hookguard/Dashboard';

function jsonResponse(body: unknown, init?: ResponseInit): Response {
  return new Response(JSON.stringify(body), {
    status: init?.status ?? 200,
    headers: {
      'Content-Type': 'application/json',
      ...(init?.headers ?? {}),
    },
  });
}

const baseEndpoints = [
  {
    id: '00000000-0000-0000-0000-000000000001',
    slug: 'alpha-endpoint',
    target_url: 'https://example.com/alpha',
    is_active: true,
    hmac_enabled: true,
    ingress_signature_header: 'X-HookGuard-Signature-256',
    ingress_ip_allowlist: [],
    ingress_content_type_allowlist: [],
    created_at: '2026-02-28T10:00:00.000Z',
  },
  {
    id: '00000000-0000-0000-0000-000000000002',
    slug: 'beta-endpoint',
    target_url: 'https://example.com/beta',
    is_active: true,
    hmac_enabled: false,
    ingress_signature_header: null,
    ingress_ip_allowlist: [],
    ingress_content_type_allowlist: [],
    created_at: '2026-02-28T10:00:01.000Z',
  },
];

const baseSummary = {
  window_minutes: 60,
  deliveries_total: 100,
  deliveries_success: 98,
  deliveries_failed: 2,
  deliveries_retrying: 1,
  success_rate_percent: 98,
  latency_p95_ms: 120,
  latency_p99_ms: 220,
  queue_lag: 42,
  queue_pending: 7,
  retry_queue_depth: 3,
  dlq_depth: 0,
  top_failed_endpoints: [
    {
      slug: 'beta-endpoint',
      failed_deliveries: 2,
      last_failed_at: '2026-02-28T10:10:00.000Z',
    },
  ],
};

const baseDLQEntries = {
  items: [
    {
      stream_id: '1740765000000-0',
      failed_at: '2026-02-28T10:30:00.000Z',
      reason: 'max_retries_exceeded_initial_delivery',
      error: 'upstream timeout',
      source_stream: 'events_queue',
      source_consumer: 'forwarder_group',
      message_id: '1740764999000-0',
      target_url: 'https://example.com/alpha',
      slug: 'alpha-endpoint',
      delivery_id: '00000000-0000-0000-0000-000000000101',
      event_id: '00000000-0000-0000-0000-000000000201',
      replayable: true,
    },
  ],
  next_cursor: null,
};

const baseAuditEntries = {
  items: [
    {
      id: 101,
      created_at: '2026-02-28T10:32:00.000Z',
      actor_key_id: 'admin-key-1',
      actor_role: 'admin',
      action: 'delivery.replay',
      resource_type: 'delivery',
      resource_id: '00000000-0000-0000-0000-000000000101',
      outcome: 'success',
      metadata: {
        endpoint_slug: 'alpha-endpoint',
      },
    },
  ],
  next_cursor: null,
};

describe('Dashboard', () => {
  beforeEach(() => {
    vi.stubGlobal('fetch', vi.fn((input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes('/api/auth/check')) {
        return Promise.resolve(jsonResponse({
          permissions: [
            'management:write',
            'endpoints:read',
            'endpoints:write',
            'events:read',
            'deliveries:replay',
            'audit:read',
            'session:logout',
          ],
          organization_id: '00000000-0000-0000-0000-000000000000',
          endpoint_slugs: null,
        }));
      }
      if (url.includes('/api/endpoints')) {
        return Promise.resolve(jsonResponse(baseEndpoints));
      }
      if (url.includes('/api/dashboard/summary')) {
        return Promise.resolve(jsonResponse(baseSummary));
      }
      if (url.includes('/api/dlq')) {
        return Promise.resolve(jsonResponse(baseDLQEntries));
      }
      if (url.includes('/api/audit')) {
        return Promise.resolve(jsonResponse(baseAuditEntries));
      }
      return Promise.resolve(jsonResponse({}, { status: 404 }));
    }));
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    vi.clearAllMocks();
  });

  it('renders dashboard summary cards and filters endpoints by search query', async () => {
    render(<Dashboard />);

    await waitFor(() => {
      expect(screen.getByText('https://example.com/alpha')).toBeInTheDocument();
      expect(screen.getByText('https://example.com/beta')).toBeInTheDocument();
    });

    expect(screen.getByText('Delivery Health (Last 60m)')).toBeInTheDocument();
    expect(screen.getByText('98.0%')).toBeInTheDocument();
    expect(screen.getByText('120ms / 220ms')).toBeInTheDocument();

    const input = screen.getByPlaceholderText('Search endpoints...');
    fireEvent.change(input, { target: { value: 'beta' } });

    await waitFor(() => {
      expect(screen.queryByText('https://example.com/alpha')).not.toBeInTheDocument();
      expect(screen.getByText('https://example.com/beta')).toBeInTheDocument();
    });
  });

  it('disables endpoint creation for read-only permissions', async () => {
    vi.stubGlobal('fetch', vi.fn((input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes('/api/auth/check')) {
        return Promise.resolve(jsonResponse({
          permissions: ['endpoints:read', 'events:read', 'session:logout'],
          organization_id: '00000000-0000-0000-0000-000000000000',
          endpoint_slugs: null,
        }));
      }
      if (url.includes('/api/endpoints')) {
        return Promise.resolve(jsonResponse(baseEndpoints));
      }
      if (url.includes('/api/dashboard/summary')) {
        return Promise.resolve(jsonResponse(baseSummary));
      }
      return Promise.resolve(jsonResponse({}, { status: 404 }));
    }));

    render(<Dashboard />);

    const newEndpointButtons = await screen.findAllByRole('button', { name: 'New Endpoint' });
    expect(newEndpointButtons.some((button) => button.hasAttribute('disabled'))).toBe(true);
  });

  it('opens DLQ inbox panel and loads DLQ entries', async () => {
    vi.stubGlobal('fetch', vi.fn((input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes('/api/auth/check')) {
        return Promise.resolve(jsonResponse({
          permissions: [
            'management:write',
            'endpoints:read',
            'endpoints:write',
            'events:read',
            'deliveries:replay',
            'audit:read',
            'session:logout',
          ],
          organization_id: '00000000-0000-0000-0000-000000000000',
          endpoint_slugs: null,
        }));
      }
      if (url.includes('/api/endpoints')) {
        return Promise.resolve(jsonResponse(baseEndpoints));
      }
      if (url.includes('/api/dashboard/summary')) {
        return Promise.resolve(jsonResponse({
          ...baseSummary,
          dlq_depth: 2,
        }));
      }
      if (url.includes('/api/dlq')) {
        return Promise.resolve(jsonResponse(baseDLQEntries));
      }
      if (url.includes('/api/audit')) {
        return Promise.resolve(jsonResponse(baseAuditEntries));
      }
      return Promise.resolve(jsonResponse({}, { status: 404 }));
    }));

    render(<Dashboard />);

    const dlqButton = await screen.findByRole('button', { name: /DLQ Inbox/i });
    fireEvent.click(dlqButton);

    await waitFor(() => {
      expect(screen.getByText('Dead-letter triage')).toBeInTheDocument();
      expect(screen.getAllByText('max_retries_exceeded_initial_delivery').length).toBeGreaterThan(0);
    });
  });

  it('opens audit trail panel and renders audit action entries', async () => {
    render(<Dashboard />);

    const auditButtons = await screen.findAllByRole('button', { name: /Audit Trail/i });
    fireEvent.click(auditButtons[0]);

    await waitFor(() => {
      expect(screen.getByText('Immutable management actions with outcome, actor, and sanitized metadata.')).toBeInTheDocument();
      expect(screen.getByText('delivery.replay')).toBeInTheDocument();
      expect(screen.getByText(/admin-key-1/)).toBeInTheDocument();
    });
  });
});
