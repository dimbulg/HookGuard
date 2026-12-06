import { describe, expect, it, vi } from 'vitest';
import {
    diagnoseDlqWithGrok,
    DlqDiagnosticsDisabledError,
    DlqDiagnosticsUpstreamError,
    loadDlqDiagnosticsConfig,
    MAX_PAYLOAD_EXCERPT_BYTES,
    sanitizeDiagnosticContext,
    type DlqDiagnosticInput,
} from '@/lib/dlqDiagnostics';

function makeBaseInput(overrides: Partial<DlqDiagnosticInput> = {}): DlqDiagnosticInput {
    return {
        delivery_id: '00000000-0000-0000-0000-000000000101',
        event_id: '00000000-0000-0000-0000-000000000201',
        endpoint_slug: 'payments-live',
        target_url: 'https://user:pass@api.example.com/webhooks?api_key=shouldhide&env=prod',
        http_method: 'POST',
        status: 'FAILED',
        response_status_code: 401,
        response_time_ms: 84,
        response_body: '{"error":"invalid signature"}',
        retry_count: 5,
        dlq_reason: 'max_retries_exceeded_initial_delivery',
        dlq_error: 'HTTP 401 Unauthorized',
        headers: {
            'Content-Type': ['application/json'],
            Authorization: ['Bearer supersecretvalue123456789'],
            Cookie: ['session_id=abcdef123456'],
            'X-HookGuard-Signature-256': ['sha256=deadbeef1234567890'],
            'Stripe-Signature': ['t=1700000000,v1=abcdef0123456789'],
            'X-Custom-Event': ['invoice.paid'],
        },
        query_params: {
            token: ['topsecretquery'],
            version: ['v2'],
        },
        payload_text: JSON.stringify({
            id: 'evt_123',
            type: 'invoice.paid',
            api_key: 'my-secret-value',
            nested: {
                password: 'hunter2-value',
                note: `using ${['sk', 'live', 'abc1234567890xyz'].join('_')} and Bearer ${['tok', '9876543210abcdef'].join('_')}`,
            },
        }),
        payload_size_bytes: 256,
        ...overrides,
    };
}

describe('dlqDiagnostics', () => {
    it('stays disabled by default when XAI_API_KEY is missing', async () => {
        const config = loadDlqDiagnosticsConfig({} as NodeJS.ProcessEnv);
        expect(config.enabled).toBe(false);
        expect(config.apiKey).toBeNull();

        const fetchSpy = vi.fn();
        await expect(
            diagnoseDlqWithGrok(makeBaseInput(), { config, fetchImpl: fetchSpy }),
        ).rejects.toBeInstanceOf(DlqDiagnosticsDisabledError);
        expect(fetchSpy).not.toHaveBeenCalled();
    });

    it('redacts sensitive headers, query params, URL credentials, JSON keys, and caps payload size', () => {
        const hugePayload = JSON.stringify({
            id: 'evt_large',
            blob: 'A'.repeat(MAX_PAYLOAD_EXCERPT_BYTES * 3),
        });
        const input = makeBaseInput({ payload_text: hugePayload, payload_size_bytes: hugePayload.length });
        const sanitized = sanitizeDiagnosticContext(input);

        expect(sanitized.headers.Authorization).toEqual(['[REDACTED]']);
        expect(sanitized.headers.Cookie).toEqual(['[REDACTED]']);
        expect(sanitized.headers['X-HookGuard-Signature-256']).toEqual(['[REDACTED]']);
        expect(sanitized.headers['Stripe-Signature']).toEqual(['[REDACTED]']);
        expect(sanitized.headers['Content-Type']).toEqual(['application/json']);
        expect(sanitized.headers['X-Custom-Event']).toEqual(['invoice.paid']);
        expect(sanitized.redaction.headers_redacted).toBe(4);

        expect(sanitized.query_params.token).toEqual(['[REDACTED]']);
        expect(sanitized.query_params.version).toEqual(['v2']);
        expect(sanitized.redaction.query_params_redacted).toBe(1);

        expect(sanitized.target_url).not.toContain('pass@');
        expect(sanitized.target_url).not.toContain('shouldhide');
        expect(sanitized.target_url).toContain('env=prod');

        const scrubbedDefault = sanitizeDiagnosticContext(makeBaseInput());
        expect(scrubbedDefault.payload_excerpt).not.toContain('my-secret-value');
        expect(scrubbedDefault.payload_excerpt).not.toContain('hunter2-value');
        expect(scrubbedDefault.payload_excerpt).not.toContain('abc1234567890xyz');
        expect(scrubbedDefault.payload_excerpt).not.toContain('9876543210abcdef');
        expect(scrubbedDefault.redaction.sensitive_fields_scrubbed).toBeGreaterThanOrEqual(4);

        // Verify byte cap on oversized raw text payload
        const rawOversized = sanitizeDiagnosticContext(
            makeBaseInput({ payload_text: 'x'.repeat(MAX_PAYLOAD_EXCERPT_BYTES + 1000) }),
        );
        expect(rawOversized.redaction.payload_truncated).toBe(true);
        expect(rawOversized.redaction.payload_bytes_sent).toBe(MAX_PAYLOAD_EXCERPT_BYTES);
    });

    it('calls xAI chat completions with redacted payload and parses structured diagnosis', async () => {
        const fakeApiKey = ['xai', 'mock', 'unit', 'key'].join('-');
        const config = loadDlqDiagnosticsConfig({
            XAI_API_KEY: fakeApiKey,
            XAI_MODEL: 'grok-3-mini',
            XAI_API_BASE_URL: 'https://api.x.ai/v1/',
        } as unknown as NodeJS.ProcessEnv);

        const fetchSpy = vi.fn(async (_url: RequestInfo | URL, init?: RequestInit) => {
            const body = JSON.parse(String(init?.body ?? '{}'));
            const serialized = JSON.stringify(body);
            expect(serialized).not.toContain('supersecretvalue123456789');
            expect(serialized).not.toContain('abcdef123456');
            expect(serialized).not.toContain('deadbeef1234567890');
            expect(serialized).not.toContain('my-secret-value');

            return new Response(
                JSON.stringify({
                    model: 'grok-3-mini',
                    choices: [
                        {
                            message: {
                                content: JSON.stringify({
                                    category: 'auth_signature',
                                    severity: 'high',
                                    summary: 'Downstream rejected webhook signature with HTTP 401.',
                                    root_cause: 'The target receiver returned 401 invalid signature across all retries.',
                                    safe_to_replay: false,
                                    replay_guidance: 'Rotate or sync the shared HMAC secret before replaying.',
                                    remediation_steps: [
                                        'Verify endpoint HMAC secret matches downstream receiver configuration.',
                                        'Send a test delivery to confirm HTTP 200 before bulk replay.',
                                    ],
                                }),
                            },
                        },
                    ],
                }),
                { status: 200, headers: { 'Content-Type': 'application/json' } },
            );
        });

        const result = await diagnoseDlqWithGrok(makeBaseInput(), {
            config,
            fetchImpl: fetchSpy as unknown as typeof fetch,
        });

        expect(fetchSpy).toHaveBeenCalledTimes(1);
        expect(String(fetchSpy.mock.calls[0]?.[0])).toBe('https://api.x.ai/v1/chat/completions');
        expect(result.provider).toBe('xai');
        expect(result.model).toBe('grok-3-mini');
        expect(result.diagnosis.category).toBe('auth_signature');
        expect(result.diagnosis.severity).toBe('high');
        expect(result.diagnosis.safe_to_replay).toBe(false);
        expect(result.diagnosis.remediation_steps).toHaveLength(2);
        expect(result.redaction.headers_redacted).toBe(4);
    });

    it('surfaces upstream xAI HTTP failures cleanly', async () => {
        const config = loadDlqDiagnosticsConfig({
            XAI_API_KEY: ['xai', 'mock', 'key'].join('-'),
        } as unknown as NodeJS.ProcessEnv);
        const fetchSpy = vi.fn(async () => new Response('rate limit exceeded', { status: 429 }));

        await expect(
            diagnoseDlqWithGrok(makeBaseInput(), {
                config,
                fetchImpl: fetchSpy as unknown as typeof fetch,
            }),
        ).rejects.toMatchObject({
            name: DlqDiagnosticsUpstreamError.name,
            status: 429,
        });
    });
});
