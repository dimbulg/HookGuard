import { beforeEach, describe, expect, it, vi } from 'vitest';

const dbQueryMock = vi.fn();

vi.mock('@/lib/requestAuth', () => ({
  requirePermission: () => null,
  requireOrganizationID: () => '00000000-0000-0000-0000-000000000001',
  getRequestEndpointScope: () => null,
}));

vi.mock('@/lib/db', () => ({
  default: {
    query: (...args: unknown[]) => dbQueryMock(...args),
  },
}));

vi.mock('@/lib/encryption', () => ({
  decryptHeadersFromDB: (headers: unknown) => headers ?? {},
}));

vi.mock('@/lib/headerRedaction', () => ({
  redactHeadersForDisplay: (headers: unknown) => headers ?? {},
}));

vi.mock('@/lib/payloadPreview', () => ({
  buildPayloadPreview: () => ({
    payloadText: 'preview',
    payloadEncoding: 'utf8',
    payloadTruncated: false,
    payloadPreviewBytes: 7,
  }),
}));

import { GET } from './route';

const ENDPOINT_ID = '00000000-0000-0000-0000-0000000000aa';

function makeRequest(search: string): Request {
  return new Request(`http://localhost:3000/api/endpoints/${ENDPOINT_ID}/events${search}`, {
    method: 'GET',
  });
}

describe('GET /api/endpoints/[id]/events', () => {
  beforeEach(() => {
    dbQueryMock.mockReset();
  });

  it('returns 400 for unsupported status filter value', async () => {
    const response = await GET(makeRequest('?limit=20&status=unknown'), {
      params: Promise.resolve({ id: ENDPOINT_ID }),
    });
    const payload = await response.json();

    expect(response.status).toBe(400);
    expect(payload).toMatchObject({
      error: 'status must be one of all, failed, pending, successful, manual, filtered',
    });
    expect(dbQueryMock).not.toHaveBeenCalled();
  });

  it('passes validated status filter into SQL query params', async () => {
    dbQueryMock.mockResolvedValue({
      rows: [
        {
          id: '00000000-0000-0000-0000-000000000111',
          http_method: 'POST',
          headers: {
            'content-type': ['application/json'],
          },
          query_params: {},
          encryption_version: null,
          payload_size_bytes: 7,
          has_payload: true,
          payload_preview: Buffer.from('preview'),
          created_at: '2026-02-28T10:00:00.000Z',
          deliveries: [],
        },
      ],
    });

    const response = await GET(makeRequest('?limit=20&status=failed&include_payload_preview=true'), {
      params: Promise.resolve({ id: ENDPOINT_ID }),
    });
    const payload = await response.json();

    expect(response.status).toBe(200);
    expect(payload).toMatchObject({
      next_cursor: null,
      items: [
        expect.objectContaining({
          id: '00000000-0000-0000-0000-000000000111',
          payload_text: 'preview',
        }),
      ],
    });

    expect(dbQueryMock).toHaveBeenCalledTimes(1);
    const queryParams = dbQueryMock.mock.calls[0]?.[1] as unknown[];
    expect(queryParams[7]).toBe('failed');
    expect(queryParams[9]).toBe(true);
  });
});
