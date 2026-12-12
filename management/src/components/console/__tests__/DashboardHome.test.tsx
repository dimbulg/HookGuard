import React from 'react';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { DashboardHome } from '@/components/console/DashboardHome';

const mockRouter = { push: vi.fn() };

vi.mock('next/navigation', () => ({
  usePathname: () => '/',
  useRouter: () => mockRouter,
}));

function jsonResponse(body: unknown, init?: ResponseInit): Response {
  return new Response(JSON.stringify(body), {
    status: init?.status ?? 200,
    headers: { 'Content-Type': 'application/json', ...(init?.headers ?? {}) },
  });
}

describe('DashboardHome', () => {
  beforeEach(() => {
    vi.stubGlobal(
      'fetch',
      vi.fn((input: RequestInfo | URL) => {
        const url = String(input);
        if (url.includes('/api/auth/check')) {
          return Promise.resolve(
            jsonResponse({
              permissions: [
                'endpoints:read',
                'endpoints:write',
                'events:read',
                'deliveries:replay',
                'audit:read',
              ],
              organization_id: '00000000-0000-0000-0000-000000000000',
              endpoint_slugs: null,
            }),
          );
        }
        if (url.includes('/api/dashboard/summary')) {
          return Promise.resolve(
            jsonResponse({
              window_minutes: 60,
              deliveries_total: 250,
              deliveries_success: 248,
              deliveries_failed: 2,
              deliveries_retrying: 0,
              success_rate_percent: 99.2,
              latency_p95_ms: 42,
              latency_p99_ms: 88,
              queue_lag: 0,
              queue_pending: 0,
              retry_queue_depth: 0,
              dlq_depth: 1,
              top_failed_endpoints: [],
            }),
          );
        }
        if (url.includes('/api/endpoints')) {
          return Promise.resolve(
            jsonResponse([
              {
                id: '00000000-0000-0000-0000-000000000001',
                slug: 'stripe-live',
                target_url: 'https://api.acme.dev/webhooks/stripe',
                is_active: true,
                hmac_enabled: true,
                ingress_provider: 'stripe',
                outbound_signing_enabled: true,
                ingress_signature_header: 'Stripe-Signature',
                ingress_ip_allowlist: [],
                ingress_content_type_allowlist: [],
                fanout_target_count: 2,
                created_at: '2026-12-06T10:00:00.000Z',
              },
            ]),
          );
        }
        return Promise.resolve(jsonResponse({}, { status: 404 }));
      }),
    );
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    vi.clearAllMocks();
  });

  it('renders unified Delivery Control Plane with provider badges and opens New Endpoint modal', async () => {
    render(<DashboardHome />);

    await waitFor(() => {
      expect(screen.getByRole('heading', { name: 'Delivery Control Plane' })).toBeInTheDocument();
      expect(screen.getByText('/stripe-live')).toBeInTheDocument();
    });

    expect(screen.getByText('99.2%')).toBeInTheDocument();
    expect(screen.getByText(/Stripe verified/)).toBeInTheDocument();
    expect(screen.getByText('Std Webhooks signed')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /New endpoint/i }));
    await waitFor(() => {
      expect(screen.getByRole('heading', { name: 'New Webhook Endpoint' })).toBeInTheDocument();
    });
  });
});
