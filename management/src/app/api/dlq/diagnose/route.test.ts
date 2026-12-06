import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
    AUTH_ORGANIZATION_HEADER,
    AUTH_PERMISSIONS_HEADER,
    AUTH_ROLE_HEADER,
} from '@/lib/rbac';

const queryMock = vi.fn();
const auditMock = vi.fn();

vi.mock('@/lib/db', () => ({
    default: {
        query: (...args: unknown[]) => queryMock(...args),
    },
}));

vi.mock('@/lib/audit', () => ({
    recordAuditEventSafe: (...args: unknown[]) => auditMock(...args),
}));

import { GET, POST } from '@/app/api/dlq/diagnose/route';

const ORG_ID = '00000000-0000-0000-0000-000000000000';
const DELIVERY_ID = '00000000-0000-0000-0000-000000000101';
const EVENT_ID = '00000000-0000-0000-0000-000000000201';

function authHeaders(): Record<string, string> {
    return {
        [AUTH_ROLE_HEADER]: 'admin',
        [AUTH_ORGANIZATION_HEADER]: ORG_ID,
        [AUTH_PERMISSIONS_HEADER]: 'events:read,events:payload:read',
    };
}

describe('/api/dlq/diagnose route', () => {
    const origKey = process.env.XAI_API_KEY;
    const origModel = process.env.XAI_MODEL;

    beforeEach(() => {
        queryMock.mockReset();
        auditMock.mockReset();
        delete process.env.XAI_API_KEY;
        delete process.env.XAI_MODEL;
    });

    afterEach(() => {
        if (origKey === undefined) delete process.env.XAI_API_KEY;
        else process.env.XAI_API_KEY = origKey;
        if (origModel === undefined) delete process.env.XAI_MODEL;
        else process.env.XAI_MODEL = origModel;
        vi.restoreAllMocks();
        vi.unstubAllGlobals();
    });

    it('GET reports disabled when XAI_API_KEY is absent and enabled when set', async () => {
        const resOff = await GET(new Request('http://localhost/api/dlq/diagnose', { headers: authHeaders() }));
        expect(resOff.status).toBe(200);
        expect(await resOff.json()).toEqual({ enabled: false, provider: 'xai', model: null });

        process.env.XAI_API_KEY = ['xai', 'test', 'configured'].join('-');
        process.env.XAI_MODEL = 'grok-3-mini';
        const resOn = await GET(new Request('http://localhost/api/dlq/diagnose', { headers: authHeaders() }));
        expect(resOn.status).toBe(200);
        expect(await resOn.json()).toEqual({ enabled: true, provider: 'xai', model: 'grok-3-mini' });
    });

    it('POST returns 503 AI_DIAGNOSTICS_DISABLED when XAI_API_KEY is unset', async () => {
        const res = await POST(
            new Request('http://localhost/api/dlq/diagnose', {
                method: 'POST',
                headers: { ...authHeaders(), 'Content-Type': 'application/json' },
                body: JSON.stringify({ delivery_id: DELIVERY_ID }),
            }),
        );
        expect(res.status).toBe(503);
        const data = await res.json();
        expect(data.code).toBe('AI_DIAGNOSTICS_DISABLED');
        expect(queryMock).not.toHaveBeenCalled();
    });

    it('POST queries scoped delivery, redacts secrets, calls xAI, and writes audit log', async () => {
        process.env.XAI_API_KEY = ['xai', 'route', 'mock'].join('-');
        queryMock.mockResolvedValueOnce({
            rowCount: 1,
            rows: [
                {
                    delivery_id: DELIVERY_ID,
                    event_id: EVENT_ID,
                    endpoint_slug: 'orders-sync',
                    target_url: 'https://receiver.example.com/hook',
                    http_method: 'POST',
                    status: 'FAILED',
                    response_status_code: 503,
                    response_time_ms: 2100,
                    response_body: 'Service Unavailable',
                    retry_count: 5,
                    headers: {
                        'content-type': ['application/json'],
                        authorization: ['Bearer secret-route-token-123456'],
                    },
                    query_params: {},
                    payload_size_bytes: 34,
                    has_payload: true,
                    payload: Buffer.from('{"event":"order.created","ok":1}'),
                    payload_nonce: null,
                    encryption_version: null,
                },
            ],
        });

        vi.stubGlobal(
            'fetch',
            vi.fn(async () =>
                new Response(
                    JSON.stringify({
                        model: 'grok-3-mini',
                        choices: [
                            {
                                message: {
                                    content: JSON.stringify({
                                        category: 'upstream_5xx',
                                        severity: 'high',
                                        summary: 'Target service returned HTTP 503.',
                                        root_cause: 'Downstream receiver was temporarily unavailable across 5 retries.',
                                        safe_to_replay: true,
                                        replay_guidance: 'Safe to replay once receiver health returns to 200.',
                                        remediation_steps: [
                                            'Check receiver service health.',
                                            'Replay this delivery from the DLQ inbox.',
                                        ],
                                    }),
                                },
                            },
                        ],
                    }),
                    { status: 200, headers: { 'Content-Type': 'application/json' } },
                ),
            ),
        );

        const res = await POST(
            new Request('http://localhost/api/dlq/diagnose', {
                method: 'POST',
                headers: { ...authHeaders(), 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    delivery_id: DELIVERY_ID,
                    dlq_reason: 'max_retries_exceeded_initial_delivery',
                    dlq_error: 'HTTP 503',
                }),
            }),
        );

        expect(res.status).toBe(200);
        const body = await res.json();
        expect(body.diagnosis.category).toBe('upstream_5xx');
        expect(body.diagnosis.safe_to_replay).toBe(true);
        expect(body.redaction.headers_redacted).toBe(1);
        expect(auditMock).toHaveBeenCalledWith(
            expect.objectContaining({
                action: 'dlq.diagnose',
                outcome: 'success',
                resourceId: DELIVERY_ID,
            }),
        );
    });
});
