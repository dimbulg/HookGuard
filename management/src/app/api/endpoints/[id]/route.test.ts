import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
    AUTH_ENDPOINT_SCOPE_HEADER,
    AUTH_ORGANIZATION_HEADER,
    AUTH_PERMISSIONS_HEADER,
    AUTH_ROLE_HEADER,
} from '@/lib/rbac';

const queryMock = vi.fn();
const connectMock = vi.fn();
const clientQueryMock = vi.fn();
const clientReleaseMock = vi.fn();
const auditMock = vi.fn();
const ssrfMock = vi.fn();

vi.mock('@/lib/db', () => ({
    default: {
        query: (...args: unknown[]) => queryMock(...args),
        connect: (...args: unknown[]) => connectMock(...args),
    },
}));

vi.mock('@/lib/audit', () => ({
    recordAuditEventSafe: (...args: unknown[]) => auditMock(...args),
}));

vi.mock('@/lib/ssrf', () => ({
    validateSSRFSafe: (...args: unknown[]) => ssrfMock(...args),
}));

import { DELETE, GET, PATCH } from '@/app/api/endpoints/[id]/route';

const ORG_ID = '00000000-0000-0000-0000-000000000000';
const ENDPOINT_ID = '00000000-0000-0000-0000-000000000001';

function authHeaders(extra: Record<string, string> = {}): Record<string, string> {
    return {
        [AUTH_ROLE_HEADER]: 'admin',
        [AUTH_ORGANIZATION_HEADER]: ORG_ID,
        [AUTH_PERMISSIONS_HEADER]: 'endpoints:read,endpoints:write',
        ...extra,
    };
}

describe('/api/endpoints/[id] route', () => {
    beforeEach(() => {
        queryMock.mockReset();
        connectMock.mockReset();
        clientQueryMock.mockReset();
        clientReleaseMock.mockReset();
        auditMock.mockReset();
        ssrfMock.mockReset();
        ssrfMock.mockResolvedValue({ ok: true });
        connectMock.mockResolvedValue({
            query: clientQueryMock,
            release: clientReleaseMock,
        });
    });

    afterEach(() => {
        vi.restoreAllMocks();
    });

    it('GET returns endpoint when found in tenant scope', async () => {
        queryMock.mockResolvedValueOnce({
            rowCount: 1,
            rows: [
                {
                    id: ENDPOINT_ID,
                    slug: 'stripe-prod',
                    target_url: 'https://api.example.com/webhooks/stripe',
                    is_active: true,
                    ingress_provider: 'stripe',
                    outbound_signing_enabled: true,
                },
            ],
        });

        const res = await GET(
            new Request(`http://localhost/api/endpoints/${ENDPOINT_ID}`, {
                headers: authHeaders(),
            }),
            { params: Promise.resolve({ id: ENDPOINT_ID }) },
        );

        expect(res.status).toBe(200);
        const body = await res.json();
        expect(body.slug).toBe('stripe-prod');
        expect(body.ingress_provider).toBe('stripe');
        expect(body.outbound_signing_enabled).toBe(true);
    });

    it('PATCH updates active state, target URL (SSRF-checked), and provider with audit event', async () => {
        queryMock.mockResolvedValueOnce({
            rowCount: 1,
            rows: [
                {
                    id: ENDPOINT_ID,
                    slug: 'stripe-prod',
                    target_url: 'https://api.example.com/webhooks/old',
                    is_active: true,
                    ingress_provider: 'generic',
                    ingress_signature_header: null,
                    delivery_circuit_breaker_threshold: 0,
                    delivery_circuit_breaker_open_seconds: 60,
                    hmac_enabled: false,
                },
            ],
        });

        clientQueryMock
            .mockResolvedValueOnce({}) // BEGIN
            .mockResolvedValueOnce({ rowCount: 1 }) // UPDATE
            .mockResolvedValueOnce({
                rowCount: 1,
                rows: [
                    {
                        id: ENDPOINT_ID,
                        slug: 'stripe-prod',
                        target_url: 'https://api.example.com/webhooks/new',
                        is_active: false,
                        ingress_provider: 'stripe',
                    },
                ],
            }) // SELECT refreshed
            .mockResolvedValueOnce({}); // COMMIT

        const res = await PATCH(
            new Request(`http://localhost/api/endpoints/${ENDPOINT_ID}`, {
                method: 'PATCH',
                headers: { ...authHeaders(), 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    target_url: 'https://api.example.com/webhooks/new',
                    is_active: false,
                    ingress_provider: 'stripe',
                }),
            }),
            { params: Promise.resolve({ id: ENDPOINT_ID }) },
        );

        expect(res.status).toBe(200);
        expect(ssrfMock).toHaveBeenCalledWith('https://api.example.com/webhooks/new');
        const body = await res.json();
        expect(body.is_active).toBe(false);
        expect(body.ingress_provider).toBe('stripe');
        expect(auditMock).toHaveBeenCalledWith(
            expect.objectContaining({
                action: 'endpoint.update',
                resourceId: ENDPOINT_ID,
                outcome: 'success',
            }),
        );
    });

    it('PATCH rejects SSRF-unsafe target URLs', async () => {
        queryMock.mockResolvedValueOnce({
            rowCount: 1,
            rows: [
                {
                    id: ENDPOINT_ID,
                    slug: 'stripe-prod',
                    target_url: 'https://api.example.com/webhooks',
                    is_active: true,
                    ingress_provider: 'generic',
                    ingress_signature_header: null,
                    delivery_circuit_breaker_threshold: 0,
                    delivery_circuit_breaker_open_seconds: 60,
                    hmac_enabled: false,
                },
            ],
        });
        ssrfMock.mockResolvedValueOnce({ ok: false, error: 'Target URL points to a blocked private host' });

        const res = await PATCH(
            new Request(`http://localhost/api/endpoints/${ENDPOINT_ID}`, {
                method: 'PATCH',
                headers: { ...authHeaders(), 'Content-Type': 'application/json' },
                body: JSON.stringify({ target_url: 'http://169.254.169.254/latest/meta-data' }),
            }),
            { params: Promise.resolve({ id: ENDPOINT_ID }) },
        );

        expect(res.status).toBe(400);
        expect(connectMock).not.toHaveBeenCalled();
    });

    it('DELETE blocks endpoint-scoped keys and deletes for full org admin with audit log', async () => {
        const deniedRes = await DELETE(
            new Request(`http://localhost/api/endpoints/${ENDPOINT_ID}`, {
                method: 'DELETE',
                headers: authHeaders({
                    [AUTH_ENDPOINT_SCOPE_HEADER]: 'stripe-prod',
                }),
            }),
            { params: Promise.resolve({ id: ENDPOINT_ID }) },
        );
        expect(deniedRes.status).toBe(403);

        queryMock.mockResolvedValueOnce({
            rowCount: 1,
            rows: [{ id: ENDPOINT_ID, slug: 'stripe-prod' }],
        });
        const okRes = await DELETE(
            new Request(`http://localhost/api/endpoints/${ENDPOINT_ID}`, {
                method: 'DELETE',
                headers: authHeaders(),
            }),
            { params: Promise.resolve({ id: ENDPOINT_ID }) },
        );
        expect(okRes.status).toBe(200);
        expect(await okRes.json()).toEqual({ deleted: true, id: ENDPOINT_ID, slug: 'stripe-prod' });
        expect(auditMock).toHaveBeenCalledWith(
            expect.objectContaining({
                action: 'endpoint.delete',
                outcome: 'success',
                resourceId: ENDPOINT_ID,
            }),
        );
    });
});
