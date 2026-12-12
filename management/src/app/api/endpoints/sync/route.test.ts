import { beforeEach, describe, expect, it, vi } from 'vitest';

const clientQueryMock = vi.fn();
const clientReleaseMock = vi.fn();

vi.mock('@/lib/requestAuth', () => ({
  requirePermission: () => null,
  requireOrganizationID: () => '00000000-0000-0000-0000-000000000001',
  getRequestEndpointScope: () => null,
  getRequestAuthRole: () => 'admin',
  getRequestKeyID: () => 'admin-test',
}));

vi.mock('@/lib/rateLimit', () => ({
  checkRateLimit: async () => true,
}));

vi.mock('@/lib/ssrf', () => ({
  validateSSRFSafe: async (url: string) =>
    url.startsWith('https://') ? { ok: true } : { ok: false, error: 'SSRF blocked' },
}));

vi.mock('@/lib/audit', () => ({
  recordAuditEventSafe: async () => {},
}));

vi.mock('@/lib/db', () => ({
  default: {
    connect: async () => ({
      query: (...args: unknown[]) => clientQueryMock(...args),
      release: clientReleaseMock,
    }),
  },
}));

import { POST } from './route';

describe('POST /api/endpoints/sync', () => {
  beforeEach(() => {
    clientQueryMock.mockReset();
    clientReleaseMock.mockReset();
  });

  it('rejects private/SSRF targets before opening DB transaction', async () => {
    const req = new Request('http://localhost:3000/api/endpoints/sync', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        version: 'hookguard/v1',
        dry_run: true,
        endpoints: [
          {
            slug: 'billing-prod',
            target_url: 'http://127.0.0.1:9000/internal',
          },
        ],
      }),
    });
    const res = await POST(req);
    expect(res.status).toBe(400);
    expect(clientQueryMock).not.toHaveBeenCalled();
  });

  it('computes create/unchanged diff cleanly on dry_run', async () => {
    clientQueryMock
      .mockResolvedValueOnce({}) // BEGIN
      .mockResolvedValueOnce({
        rows: [
          {
            id: '00000000-0000-0000-0000-000000000111',
            organization_id: '00000000-0000-0000-0000-000000000001',
            slug: 'existing-hook',
            target_url: 'https://receiver.example.com/hook',
            is_active: true,
            ingress_provider: 'stripe',
            ingress_signature_header: null,
            ingress_timestamp_tolerance_sec: 300,
            ingress_dedupe_window_sec: 3600,
            delivery_filter_rules: null,
            delivery_timeout_ms: null,
            ingress_ip_allowlist: [],
            ingress_content_type_allowlist: [],
            ingress_method_allowlist: [],
            ingress_max_payload_bytes: null,
            ingress_rate_limit_rps: null,
            delivery_circuit_breaker_threshold: 0,
            delivery_circuit_breaker_open_seconds: 60,
            fanout_target_urls: [],
          },
        ],
      })
      .mockResolvedValueOnce({}); // ROLLBACK

    const req = new Request('http://localhost:3000/api/endpoints/sync', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        version: 'hookguard/v1',
        dry_run: true,
        endpoints: [
          {
            slug: 'existing-hook',
            target_url: 'https://receiver.example.com/hook',
            ingress_provider: 'stripe',
            ingress_dedupe_window_sec: 3600,
          },
          {
            slug: 'discord-bot',
            target_url: 'https://bot.example.com/interactions',
            ingress_provider: 'discord',
          },
        ],
      }),
    });

    const res = await POST(req);
    const body = await res.json();
    expect(res.status).toBe(200);
    expect(body).toMatchObject({
      version: 'hookguard/v1',
      dry_run: true,
      summary: { created: 1, updated: 0, unchanged: 1 },
    });
  });
});
