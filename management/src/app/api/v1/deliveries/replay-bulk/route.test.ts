import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { Mock } from 'vitest';

const replaySingleMock = vi.fn();
const auditMock = vi.fn();

process.env.MANAGEMENT_REPLAY_BULK_MAX_ITEMS = '50';
process.env.MANAGEMENT_REPLAY_BULK_MAX_CONCURRENCY = '5';

vi.mock('@/app/api/v1/deliveries/[id]/replay/route', () => ({
  POST: (...args: unknown[]) => replaySingleMock(...args),
}));

vi.mock('@/lib/requestAuth', () => ({
  requirePermission: () => null,
  requireOrganizationID: () => '00000000-0000-0000-0000-000000000001',
  getRequestAuthRole: () => 'admin',
  getRequestKeyID: () => 'test-key-id',
}));

vi.mock('@/lib/audit', () => ({
  recordAuditEventSafe: (...args: unknown[]) => auditMock(...args),
}));

import { POST } from './route';

const DELIVERY_ID_A = '00000000-0000-0000-0000-000000000111';
const DELIVERY_ID_B = '00000000-0000-0000-0000-000000000222';

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      'Content-Type': 'application/json',
    },
  });
}

function makeRequest(deliveryIDs: string[]): Request {
  return new Request('http://localhost:3000/api/v1/deliveries/replay-bulk', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({
      delivery_ids: deliveryIDs,
    }),
  });
}

describe('POST /api/v1/deliveries/replay-bulk', () => {
  beforeEach(() => {
    replaySingleMock.mockReset();
    auditMock.mockReset();
    auditMock.mockResolvedValue(undefined);
  });

  it('returns partial success instead of failing entire request when one replay throws', async () => {
    replaySingleMock.mockImplementation(async (_request: Request, ctx: { params: Promise<{ id: string }> }) => {
      const { id } = await ctx.params;
      if (id === DELIVERY_ID_A) {
        return jsonResponse(
          {
            delivery_id: 'replay-delivery-a',
            code: 'QUEUED',
          },
          202,
        );
      }
      throw new Error('unexpected worker crash');
    });

    const response = await POST(makeRequest([DELIVERY_ID_A, DELIVERY_ID_B]));
    const payload = await response.json();

    expect(response.status).toBe(207);
    expect(payload).toMatchObject({
      requested_count: 2,
      queued_count: 1,
      failed_count: 1,
    });
    const resultByDelivery = new Map<string, { status: number; error: string | null }>(
      (payload.results as Array<{ delivery_id: string; status: number; error: string | null }>).map(
        (entry) => [entry.delivery_id, { status: entry.status, error: entry.error }],
      ),
    );
    expect(resultByDelivery.get(DELIVERY_ID_A)).toEqual({
      status: 202,
      error: null,
    });
    expect(resultByDelivery.get(DELIVERY_ID_B)).toEqual({
      status: 500,
      error: 'unexpected worker crash',
    });

    expect(auditMock).toHaveBeenCalled();
    const lastAuditPayload = (auditMock as Mock).mock.calls.at(-1)?.[0] as {
      outcome: string;
      metadata: { requested_count: number; queued_count: number; failed_count: number };
    };
    expect(lastAuditPayload.outcome).toBe('success');
    expect(lastAuditPayload.metadata).toMatchObject({
      requested_count: 2,
      queued_count: 1,
      failed_count: 1,
    });
  });

  it('returns 500 summary when all bulk items fail with internal errors', async () => {
    replaySingleMock.mockRejectedValue(new Error('boom'));

    const response = await POST(makeRequest([DELIVERY_ID_A, DELIVERY_ID_B]));
    const payload = await response.json();

    expect(response.status).toBe(500);
    expect(payload).toMatchObject({
      requested_count: 2,
      queued_count: 0,
      failed_count: 2,
    });
    expect((payload.results as Array<{ status: number }>).every((entry) => entry.status === 500)).toBe(true);

    const lastAuditPayload = (auditMock as Mock).mock.calls.at(-1)?.[0] as {
      outcome: string;
      metadata: { failed_count: number };
    };
    expect(lastAuditPayload.outcome).toBe('error');
    expect(lastAuditPayload.metadata.failed_count).toBe(2);
  });
});
