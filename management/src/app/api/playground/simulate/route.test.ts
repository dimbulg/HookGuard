import { describe, expect, it, vi } from 'vitest';

vi.mock('@/lib/requestAuth', () => ({
  requirePermission: () => null,
  requireOrganizationID: () => '00000000-0000-0000-0000-000000000001',
}));

import { POST } from './route';

describe('POST /api/playground/simulate', () => {
  it('evaluates filter match and extracts event_type and idempotency_key', async () => {
    const req = new Request('http://localhost:3000/api/playground/simulate', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        provider: 'stripe',
        dedupe_window_sec: 3600,
        payload: {
          id: 'evt_sim_01',
          type: 'payment_intent.succeeded',
          data: { object: { currency: 'usd', amount: 5000 } },
        },
        filter_rules: {
          event_types: ['payment_intent.*'],
          conditions: [{ path: 'data.object.amount', op: 'gte', value: 1000 }],
        },
      }),
    });

    const res = await POST(req);
    const data = await res.json();
    expect(res.status).toBe(200);
    expect(data).toMatchObject({
      provider: 'stripe',
      event_type: 'payment_intent.succeeded',
      idempotency_key: 'evt_sim_01',
      dedupe_enabled: true,
      filter_matched: true,
      delivery_outcome: 'DELIVER',
    });
  });

  it('returns FILTERED when event does not match rule', async () => {
    const req = new Request('http://localhost:3000/api/playground/simulate', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        provider: 'github',
        headers: { 'X-GitHub-Event': 'ping', 'X-GitHub-Delivery': 'gh-deliv-1' },
        payload: { zen: 'Keep it logically awesome.' },
        filter_rules: { event_types: ['push', 'release'] },
      }),
    });
    const res = await POST(req);
    const data = await res.json();
    expect(res.status).toBe(200);
    expect(data).toMatchObject({
      event_type: 'ping',
      idempotency_key: 'gh-deliv-1',
      filter_matched: false,
      delivery_outcome: 'FILTERED',
    });
  });
});
