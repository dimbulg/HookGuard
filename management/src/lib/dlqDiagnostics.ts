import { isSensitiveHeaderName } from '@/lib/headerRedaction';

export const DEFAULT_XAI_MODEL = 'grok-3-mini';
export const DEFAULT_XAI_BASE_URL = 'https://api.x.ai/v1';
export const MAX_PAYLOAD_EXCERPT_BYTES = 2048;
export const MAX_RESPONSE_BODY_EXCERPT_BYTES = 1536;

const REDACTED = '[REDACTED]';

const EXTRA_SENSITIVE_HEADER_PATTERNS: RegExp[] = [
    /^stripe-signature$/i,
    /^x-shopify-hmac/i,
    /^x-hookguard-signature/i,
    /^x-webhook-signature/i,
    /^x-slack-signature/i,
    /^x-twilio-signature/i,
    /^svix-signature$/i,
    /^webhook-signature$/i,
    /signature/i,
    /hmac/i,
    /auth/i,
    /credential/i,
    /private/i,
];

const SENSITIVE_JSON_KEY_PATTERN =
    /(secret|token|password|passwd|api[-_]?key|authorization|cookie|signature|private[-_]?key|access[-_]?key|client[-_]?secret|card[-_]?number|cvv|cvc|ssn)/i;

const SECRET_VALUE_PATTERNS: RegExp[] = [
    /Bearer\s+[A-Za-z0-9._\-+/=]{8,}/gi,
    /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
    /\b(?:xai|sk_live|sk_test|pk_live|pk_test|ghp|gho|ghu|ghs|github_pat|xox[baprs])[-_][A-Za-z0-9_-]{10,}\b/g,
    /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
    /\bAIza[0-9A-Za-z_-]{20,}\b/g,
    /-----BEGIN [A-Z ]+PRIVATE KEY-----[\s\S]*?-----END [A-Z ]+PRIVATE KEY-----/g,
];

export type DiagnosisCategory =
    | 'upstream_5xx'
    | 'upstream_4xx'
    | 'auth_signature'
    | 'timeout_network'
    | 'payload_schema'
    | 'rate_limited'
    | 'ssrf_policy'
    | 'unknown';

export type DiagnosisSeverity = 'low' | 'medium' | 'high' | 'critical';

export interface DlqDiagnosisResult {
    category: DiagnosisCategory;
    severity: DiagnosisSeverity;
    summary: string;
    root_cause: string;
    safe_to_replay: boolean;
    replay_guidance: string;
    remediation_steps: string[];
}

export interface DlqDiagnosticsConfig {
    enabled: boolean;
    apiKey: string | null;
    model: string;
    baseUrl: string;
}

export interface DlqDiagnosticInput {
    delivery_id: string | null;
    event_id: string;
    endpoint_slug: string;
    target_url: string;
    http_method: string;
    status: string | null;
    response_status_code: number | null;
    response_time_ms: number | null;
    response_body: string | null;
    retry_count: number | null;
    dlq_reason: string | null;
    dlq_error: string | null;
    headers: Record<string, string[]>;
    query_params: Record<string, string[]>;
    payload_text: string | null;
    payload_size_bytes: number;
}

export interface RedactionReport {
    headers_redacted: number;
    query_params_redacted: number;
    sensitive_fields_scrubbed: number;
    payload_truncated: boolean;
    payload_bytes_sent: number;
    response_body_truncated: boolean;
}

export interface SanitizedDiagnosticContext {
    delivery_id: string | null;
    event_id: string;
    endpoint_slug: string;
    target_url: string;
    http_method: string;
    status: string | null;
    response_status_code: number | null;
    response_time_ms: number | null;
    retry_count: number | null;
    dlq_reason: string | null;
    dlq_error: string | null;
    headers: Record<string, string[]>;
    query_params: Record<string, string[]>;
    payload_size_bytes: number;
    payload_excerpt: string | null;
    response_body_excerpt: string | null;
    redaction: RedactionReport;
}

export class DlqDiagnosticsDisabledError extends Error {
    readonly code = 'AI_DIAGNOSTICS_DISABLED';
    constructor() {
        super(
            'AI DLQ diagnostics is disabled. Set XAI_API_KEY on the management service to enable Grok triage.',
        );
        this.name = 'DlqDiagnosticsDisabledError';
    }
}

export class DlqDiagnosticsUpstreamError extends Error {
    readonly status: number;
    constructor(message: string, status = 502) {
        super(message);
        this.name = 'DlqDiagnosticsUpstreamError';
        this.status = status;
    }
}

export function loadDlqDiagnosticsConfig(
    env: NodeJS.ProcessEnv = process.env,
): DlqDiagnosticsConfig {
    const apiKey = env.XAI_API_KEY?.trim() || null;
    const model = env.XAI_MODEL?.trim() || DEFAULT_XAI_MODEL;
    const rawBaseUrl = env.XAI_API_BASE_URL?.trim() || DEFAULT_XAI_BASE_URL;
    const baseUrl = rawBaseUrl.replace(/\/+$/, '');
    return {
        enabled: Boolean(apiKey),
        apiKey,
        model,
        baseUrl,
    };
}

export function isSensitiveHeaderForLLM(name: string): boolean {
    const normalized = name.trim();
    if (!normalized) {
        return false;
    }
    if (isSensitiveHeaderName(normalized)) {
        return true;
    }
    return EXTRA_SENSITIVE_HEADER_PATTERNS.some((pattern) => pattern.test(normalized));
}

function redactUrlCredentials(rawUrl: string): string {
    try {
        const parsed = new URL(rawUrl);
        if (parsed.username || parsed.password) {
            parsed.username = REDACTED;
            parsed.password = '';
        }
        for (const key of Array.from(parsed.searchParams.keys())) {
            if (SENSITIVE_JSON_KEY_PATTERN.test(key)) {
                parsed.searchParams.set(key, REDACTED);
            }
        }
        return parsed.toString();
    } catch {
        return rawUrl.slice(0, 512);
    }
}

function scrubFreeformText(text: string): { text: string; scrubCount: number } {
    let scrubCount = 0;
    let out = text;
    for (const pattern of SECRET_VALUE_PATTERNS) {
        out = out.replace(pattern, () => {
            scrubCount += 1;
            return REDACTED;
        });
    }
    return { text: out, scrubCount };
}

function scrubJsonValue(
    value: unknown,
    depth: number,
    counter: { count: number },
): unknown {
    if (depth > 8) {
        return '[TRUNCATED_DEPTH]';
    }
    if (value === null || value === undefined) {
        return value;
    }
    if (typeof value === 'string') {
        const scrubbed = scrubFreeformText(value);
        counter.count += scrubbed.scrubCount;
        return scrubbed.text.length > 512
            ? `${scrubbed.text.slice(0, 512)}...[truncated]`
            : scrubbed.text;
    }
    if (typeof value === 'number' || typeof value === 'boolean') {
        return value;
    }
    if (Array.isArray(value)) {
        return value.slice(0, 32).map((item) => scrubJsonValue(item, depth + 1, counter));
    }
    if (typeof value === 'object') {
        const input = value as Record<string, unknown>;
        const output: Record<string, unknown> = {};
        for (const [key, entry] of Object.entries(input).slice(0, 64)) {
            if (SENSITIVE_JSON_KEY_PATTERN.test(key)) {
                output[key] = REDACTED;
                counter.count += 1;
                continue;
            }
            output[key] = scrubJsonValue(entry, depth + 1, counter);
        }
        return output;
    }
    return String(value);
}

function truncateUtf8(value: string, maxBytes: number): { text: string; truncated: boolean; bytes: number } {
    const buf = Buffer.from(value, 'utf8');
    if (buf.length <= maxBytes) {
        return { text: value, truncated: false, bytes: buf.length };
    }
    const sliced = buf.subarray(0, maxBytes).toString('utf8');
    return {
        text: `${sliced}\n...[truncated to ${maxBytes} bytes]`,
        truncated: true,
        bytes: maxBytes,
    };
}

function sanitizeTextBlock(
    raw: string | null,
    maxBytes: number,
    counter: { count: number },
): { text: string | null; truncated: boolean; bytes: number } {
    if (!raw) {
        return { text: null, truncated: false, bytes: 0 };
    }

    let cleaned = raw;
    try {
        const parsed = JSON.parse(raw) as unknown;
        const scrubbed = scrubJsonValue(parsed, 0, counter);
        cleaned = JSON.stringify(scrubbed, null, 2);
    } catch {
        const scrubbed = scrubFreeformText(raw);
        counter.count += scrubbed.scrubCount;
        cleaned = scrubbed.text;
    }

    return truncateUtf8(cleaned, maxBytes);
}

export function sanitizeDiagnosticContext(
    input: DlqDiagnosticInput,
): SanitizedDiagnosticContext {
    let headersRedacted = 0;
    const sanitizedHeaders: Record<string, string[]> = {};
    const scrubCounter = { count: 0 };

    for (const [rawName, values] of Object.entries(input.headers ?? {})) {
        const name = rawName.trim();
        if (!name || !Array.isArray(values)) {
            continue;
        }
        if (isSensitiveHeaderForLLM(name)) {
            sanitizedHeaders[name] = [REDACTED];
            headersRedacted += 1;
            continue;
        }
        sanitizedHeaders[name] = values.slice(0, 8).map((value) => {
            const scrubbed = scrubFreeformText(String(value).slice(0, 256));
            scrubCounter.count += scrubbed.scrubCount;
            return scrubbed.text;
        });
    }

    let queryParamsRedacted = 0;
    const sanitizedQueryParams: Record<string, string[]> = {};
    for (const [rawKey, values] of Object.entries(input.query_params ?? {})) {
        const key = rawKey.trim();
        if (!key || !Array.isArray(values)) {
            continue;
        }
        if (SENSITIVE_JSON_KEY_PATTERN.test(key)) {
            sanitizedQueryParams[key] = [REDACTED];
            queryParamsRedacted += 1;
            continue;
        }
        sanitizedQueryParams[key] = values.slice(0, 8).map((value) => {
            const scrubbed = scrubFreeformText(String(value).slice(0, 256));
            scrubCounter.count += scrubbed.scrubCount;
            return scrubbed.text;
        });
    }

    const payload = sanitizeTextBlock(input.payload_text, MAX_PAYLOAD_EXCERPT_BYTES, scrubCounter);
    const responseBody = sanitizeTextBlock(
        input.response_body,
        MAX_RESPONSE_BODY_EXCERPT_BYTES,
        scrubCounter,
    );
    const dlqErrorScrubbed = input.dlq_error
        ? scrubFreeformText(input.dlq_error.slice(0, 1024))
        : null;
    if (dlqErrorScrubbed) {
        scrubCounter.count += dlqErrorScrubbed.scrubCount;
    }

    return {
        delivery_id: input.delivery_id,
        event_id: input.event_id,
        endpoint_slug: input.endpoint_slug,
        target_url: redactUrlCredentials(input.target_url),
        http_method: input.http_method,
        status: input.status,
        response_status_code: input.response_status_code,
        response_time_ms: input.response_time_ms,
        retry_count: input.retry_count,
        dlq_reason: input.dlq_reason,
        dlq_error: dlqErrorScrubbed ? dlqErrorScrubbed.text : null,
        headers: sanitizedHeaders,
        query_params: sanitizedQueryParams,
        payload_size_bytes: input.payload_size_bytes,
        payload_excerpt: payload.text,
        response_body_excerpt: responseBody.text,
        redaction: {
            headers_redacted: headersRedacted,
            query_params_redacted: queryParamsRedacted,
            sensitive_fields_scrubbed: scrubCounter.count,
            payload_truncated: payload.truncated,
            payload_bytes_sent: payload.bytes,
            response_body_truncated: responseBody.truncated,
        },
    };
}

const VALID_CATEGORIES = new Set<DiagnosisCategory>([
    'upstream_5xx',
    'upstream_4xx',
    'auth_signature',
    'timeout_network',
    'payload_schema',
    'rate_limited',
    'ssrf_policy',
    'unknown',
]);

const VALID_SEVERITIES = new Set<DiagnosisSeverity>(['low', 'medium', 'high', 'critical']);

function extractJsonObject(rawContent: string): Record<string, unknown> | null {
    const trimmed = rawContent.trim();
    const fencedMatch = trimmed.match(/```(?:json)?\s*([\s\S]*?)```/i);
    const candidate = fencedMatch ? fencedMatch[1].trim() : trimmed;
    try {
        const parsed = JSON.parse(candidate) as unknown;
        if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
            return parsed as Record<string, unknown>;
        }
    } catch {
        // Attempt substring parse between first { and last }
        const start = candidate.indexOf('{');
        const end = candidate.lastIndexOf('}');
        if (start >= 0 && end > start) {
            try {
                const parsed = JSON.parse(candidate.slice(start, end + 1)) as unknown;
                if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
                    return parsed as Record<string, unknown>;
                }
            } catch {
                return null;
            }
        }
    }
    return null;
}

function normalizeDiagnosis(rawContent: string): DlqDiagnosisResult {
    const parsed = extractJsonObject(rawContent);
    if (!parsed) {
        const fallbackText = rawContent.trim().slice(0, 600) || 'Unable to parse model diagnosis.';
        return {
            category: 'unknown',
            severity: 'medium',
            summary: 'Grok returned an unstructured triage note.',
            root_cause: fallbackText,
            safe_to_replay: false,
            replay_guidance: 'Inspect the downstream error before replaying this delivery.',
            remediation_steps: ['Review the target HTTP response body and endpoint configuration.'],
        };
    }

    const rawCategory = typeof parsed.category === 'string' ? parsed.category.trim().toLowerCase() : 'unknown';
    const category: DiagnosisCategory = VALID_CATEGORIES.has(rawCategory as DiagnosisCategory)
        ? (rawCategory as DiagnosisCategory)
        : 'unknown';

    const rawSeverity = typeof parsed.severity === 'string' ? parsed.severity.trim().toLowerCase() : 'medium';
    const severity: DiagnosisSeverity = VALID_SEVERITIES.has(rawSeverity as DiagnosisSeverity)
        ? (rawSeverity as DiagnosisSeverity)
        : 'medium';

    const summary =
        typeof parsed.summary === 'string' && parsed.summary.trim()
            ? parsed.summary.trim().slice(0, 280)
            : 'Webhook delivery failed and landed in the DLQ.';

    const rootCause =
        typeof parsed.root_cause === 'string' && parsed.root_cause.trim()
            ? parsed.root_cause.trim().slice(0, 1000)
            : summary;

    const safeToReplay = typeof parsed.safe_to_replay === 'boolean' ? parsed.safe_to_replay : false;

    const replayGuidance =
        typeof parsed.replay_guidance === 'string' && parsed.replay_guidance.trim()
            ? parsed.replay_guidance.trim().slice(0, 400)
            : safeToReplay
              ? 'Safe to replay once the transient downstream issue is resolved.'
              : 'Fix the underlying configuration or payload issue before replaying.';

    const steps = Array.isArray(parsed.remediation_steps)
        ? parsed.remediation_steps
              .filter((step): step is string => typeof step === 'string' && step.trim().length > 0)
              .map((step) => step.trim().slice(0, 280))
              .slice(0, 6)
        : [];

    return {
        category,
        severity,
        summary,
        root_cause: rootCause,
        safe_to_replay: safeToReplay,
        replay_guidance: replayGuidance,
        remediation_steps:
            steps.length > 0
                ? steps
                : ['Verify target endpoint availability and response logs before replaying.'],
    };
}

export interface DiagnoseWithGrokResponse {
    provider: 'xai';
    model: string;
    delivery_id: string | null;
    event_id: string;
    endpoint_slug: string;
    diagnosis: DlqDiagnosisResult;
    redaction: RedactionReport;
}

export async function diagnoseDlqWithGrok(
    input: DlqDiagnosticInput,
    options?: {
        config?: DlqDiagnosticsConfig;
        fetchImpl?: typeof fetch;
    },
): Promise<DiagnoseWithGrokResponse> {
    const config = options?.config ?? loadDlqDiagnosticsConfig();
    if (!config.enabled || !config.apiKey) {
        throw new DlqDiagnosticsDisabledError();
    }

    const sanitized = sanitizeDiagnosticContext(input);
    const fetchImpl = options?.fetchImpl ?? fetch;

    const systemPrompt = [
        'You are an expert SRE and webhook infrastructure engineer triaging a failed HookGuard DLQ delivery.',
        'Analyze ONLY the provided redacted delivery telemetry and return a strict JSON object with these exact keys:',
        '- category: one of "upstream_5xx", "upstream_4xx", "auth_signature", "timeout_network", "payload_schema", "rate_limited", "ssrf_policy", "unknown"',
        '- severity: one of "low", "medium", "high", "critical"',
        '- summary: concise 1-sentence headline (<= 160 chars)',
        '- root_cause: concrete technical explanation grounded in status code, error, headers, and payload',
        '- safe_to_replay: boolean (true only if replaying after transient recovery is safe without changing payload/auth)',
        '- replay_guidance: 1 concise sentence explaining whether/when to replay',
        '- remediation_steps: array of 2 to 4 concrete, actionable engineering steps',
        'Never invent secrets or values that were redacted as [REDACTED]. Return JSON only.',
    ].join('\n');

    const userPrompt = JSON.stringify(
        {
            endpoint_slug: sanitized.endpoint_slug,
            target_url: sanitized.target_url,
            http_method: sanitized.http_method,
            delivery_status: sanitized.status,
            response_status_code: sanitized.response_status_code,
            response_time_ms: sanitized.response_time_ms,
            retry_count: sanitized.retry_count,
            dlq_reason: sanitized.dlq_reason,
            dlq_error: sanitized.dlq_error,
            headers: sanitized.headers,
            query_params: sanitized.query_params,
            payload_size_bytes: sanitized.payload_size_bytes,
            payload_excerpt: sanitized.payload_excerpt,
            response_body_excerpt: sanitized.response_body_excerpt,
        },
        null,
        2,
    );

    const response = await fetchImpl(`${config.baseUrl}/chat/completions`, {
        method: 'POST',
        headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${config.apiKey}`,
        },
        body: JSON.stringify({
            model: config.model,
            temperature: 0.1,
            max_tokens: 700,
            response_format: { type: 'json_object' },
            messages: [
                { role: 'system', content: systemPrompt },
                { role: 'user', content: userPrompt },
            ],
        }),
        signal: AbortSignal.timeout(20_000),
    });

    if (!response.ok) {
        const errText = await response.text().catch(() => '');
        const snippet = errText.trim().slice(0, 240);
        throw new DlqDiagnosticsUpstreamError(
            `xAI API returned HTTP ${response.status}${snippet ? `: ${snippet}` : ''}`,
            response.status === 429 ? 429 : 502,
        );
    }

    const payload = (await response.json()) as {
        model?: unknown;
        choices?: Array<{ message?: { content?: unknown } }>;
    };
    const content = payload.choices?.[0]?.message?.content;
    if (typeof content !== 'string' || !content.trim()) {
        throw new DlqDiagnosticsUpstreamError('xAI API returned an empty diagnosis response', 502);
    }

    const resolvedModel =
        typeof payload.model === 'string' && payload.model.trim()
            ? payload.model.trim()
            : config.model;

    return {
        provider: 'xai',
        model: resolvedModel,
        delivery_id: sanitized.delivery_id,
        event_id: sanitized.event_id,
        endpoint_slug: sanitized.endpoint_slug,
        diagnosis: normalizeDiagnosis(content),
        redaction: sanitized.redaction,
    };
}
