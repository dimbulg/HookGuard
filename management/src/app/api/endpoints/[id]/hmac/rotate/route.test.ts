import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { Mock } from 'vitest';

const queryMock = vi.fn();
const releaseMock = vi.fn();
const connectMock = vi.fn();
const auditMock = vi.fn();
const encryptSecretMock = vi.fn();

let permissionError: Response | null = null;
let endpointScope: string[] | null = null;

const ORG_ID = '00000000-0000-0000-0000-000000000001';
const ENDPOINT_ID = '00000000-0000-0000-0000-0000000000aa';

vi.mock('@/lib/requestAuth', () => ({
  requirePermission: () => permissionError,
  requireOrganizationID: () => ORG_ID,
  getRequestAuthRole: () => 'admin',
  getRequestKeyID: () => 'test-key-id',
  getRequestEndpointScope: () => endpointScope,
}));

vi.mock('@/lib/db', () => ({
  default: {
    connect: (...args: unknown[]) => connectMock(...args),
  },
}));

vi.mock('@/lib/audit', () => ({
  recordAuditEventSafe: (...args: unknown[]) => auditMock(...args),
}));

vi.mock('@/lib/endpointSecretCrypto', () => ({
  encryptEndpointSecret: (...args: unknown[]) => encryptSecretMock(...args),
}));

import { POST } from './route';

function makeRequest(body: Record<string, unknown>): Request {
  return new Request(`http://localhost:3000/api/endpoints/${ENDPOINT_ID}/hmac/rotate`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'x-forwarded-for': '203.0.113.42',
    },
    body: JSON.stringify(body),
  });
}

describe('POST /api/endpoints/[id]/hmac/rotate', () => {
  beforeEach(() => {
    queryMock.mockReset();
    releaseMock.mockReset();
    connectMock.mockReset();
    auditMock.mockReset();
    encryptSecretMock.mockReset();

    permissionError = null;
    endpointScope = null;

    connectMock.mockResolvedValue({
      query: (...args: unknown[]) => queryMock(...args),
      release: () => releaseMock(),
    });
    auditMock.mockResolvedValue(undefined);
    encryptSecretMock.mockImplementation((secret: string) => ({
      ciphertext: Buffer.from(`enc:${secret}`),
      nonce: Buffer.from('0123456789ab'),
      version: 'aes-gcm-v1',
    }));
  });

  it('returns 400 when grace_period_seconds is not an integer', async () => {
    const response = await POST(
      makeRequest({
        new_ingress_hmac_secret: 'next-secret',
        grace_period_seconds: '60',
      }),
      { params: Promise.resolve({ id: ENDPOINT_ID }) },
    );

    const payload = await response.json();
    expect(response.status).toBe(400);
    expect(payload).toMatchObject({
      error: 'grace_period_seconds must be an integer',
    });
    expect(connectMock).not.toHaveBeenCalled();
  });

  it('rotates encrypted HMAC secret and keeps previous key active during grace period', async () => {
    queryMock
      .mockResolvedValueOnce({}) // BEGIN
      .mockResolvedValueOnce({
        rowCount: 1,
        rows: [
          {
            id: ENDPOINT_ID,
            slug: 'orders-webhook',
            ingress_hmac_secret: null,
            ingress_hmac_secret_encrypted: Buffer.from('old-cipher'),
            ingress_hmac_secret_nonce: Buffer.from('old-nonce-1234'),
            ingress_hmac_secret_encryption_version: 'aes-gcm-v1',
            ingress_signature_header: 'X-HookGuard-Signature-256',
          },
        ],
      })
      .mockResolvedValueOnce({
        rows: [
          {
            id: ENDPOINT_ID,
            slug: 'orders-webhook',
            hmac_enabled: true,
            ingress_hmac_previous_active: true,
            ingress_hmac_secret_previous_expires_at: '2026-03-01T10:00:00.000Z',
          },
        ],
      })
      .mockResolvedValueOnce({}); // COMMIT

    const response = await POST(
      makeRequest({
        new_ingress_hmac_secret: 'next-secret',
        grace_period_seconds: 300,
      }),
      { params: Promise.resolve({ id: ENDPOINT_ID }) },
    );

    const payload = await response.json();
    expect(response.status).toBe(200);
    expect(payload).toMatchObject({
      id: ENDPOINT_ID,
      hmac_enabled: true,
      ingress_hmac_previous_active: true,
    });

    expect(queryMock).toHaveBeenCalledTimes(4);
    const updateParams = queryMock.mock.calls[2]?.[1] as unknown[];
    expect(updateParams[0]).toBe(ENDPOINT_ID);
    expect(updateParams[1]).toBe(ORG_ID);
    expect(updateParams[3]).toEqual(Buffer.from('enc:next-secret'));
    expect(updateParams[6]).toEqual(Buffer.from('old-cipher'));
    expect(updateParams[7]).toEqual(Buffer.from('old-nonce-1234'));
    expect(updateParams[8]).toBe('aes-gcm-v1');
    expect(updateParams[9]).toBeInstanceOf(Date);

    expect(encryptSecretMock).toHaveBeenCalledTimes(1);
    expect((auditMock as Mock).mock.calls.at(-1)?.[0]).toMatchObject({
      action: 'endpoint.hmac_rotate',
      outcome: 'success',
    });
  });

  it('revokes previous key immediately when grace_period_seconds is zero', async () => {
    queryMock
      .mockResolvedValueOnce({}) // BEGIN
      .mockResolvedValueOnce({
        rowCount: 1,
        rows: [
          {
            id: ENDPOINT_ID,
            slug: 'orders-webhook',
            ingress_hmac_secret: 'legacy-plaintext-secret',
            ingress_hmac_secret_encrypted: null,
            ingress_hmac_secret_nonce: null,
            ingress_hmac_secret_encryption_version: null,
            ingress_signature_header: null,
          },
        ],
      })
      .mockResolvedValueOnce({
        rows: [
          {
            id: ENDPOINT_ID,
            slug: 'orders-webhook',
            hmac_enabled: true,
            ingress_hmac_previous_active: false,
            ingress_hmac_secret_previous_expires_at: null,
          },
        ],
      })
      .mockResolvedValueOnce({}); // COMMIT

    const response = await POST(
      makeRequest({
        new_ingress_hmac_secret: 'next-secret',
        grace_period_seconds: 0,
      }),
      { params: Promise.resolve({ id: ENDPOINT_ID }) },
    );

    const payload = await response.json();
    expect(response.status).toBe(200);
    expect(payload).toMatchObject({
      id: ENDPOINT_ID,
      ingress_hmac_previous_active: false,
      ingress_hmac_secret_previous_expires_at: null,
    });

    const updateParams = queryMock.mock.calls[2]?.[1] as unknown[];
    expect(updateParams[6]).toBeNull();
    expect(updateParams[7]).toBeNull();
    expect(updateParams[8]).toBeNull();
    expect(updateParams[9]).toBeNull();

    // New secret + legacy plaintext migration encryption path.
    expect(encryptSecretMock).toHaveBeenCalledTimes(2);
  });
});
