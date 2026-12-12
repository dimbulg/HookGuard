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
    provider: 'xai' | 'openai' | 'openrouter' | 'openai-compatible';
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
    const genericKey = env.HOOKGUARD_AI_API_KEY?.trim() || null;
    const xaiKey = env.XAI_API_KEY?.trim() || null;
    const openaiKey = env.OPENAI_API_KEY?.trim() || null;
    const openrouterKey = env.OPENROUTER_API_KEY?.trim() || null;

    if (genericKey) {
        const providerRaw = (env.HOOKGUARD_AI_PROVIDER?.trim().toLowerCase() || 'openai-compatible');
        const provider: DlqDiagnosticsConfig['provider'] =
            providerRaw === 'xai' || providerRaw === 'openai' || providerRaw === 'openrouter'
                ? providerRaw
                : 'openai-compatible';
        const rawBaseUrl = env.HOOKGUARD_AI_BASE_URL?.trim() || 'https://api.openai.com/v1';
        const model = env.HOOKGUARD_AI_MODEL?.trim() || 'gpt-4o-mini';
        return {
            enabled: true,
            provider,
            apiKey: genericKey,
            model,
            baseUrl: rawBaseUrl.replace(/\/+$/, ''),
        };
    }

    if (xaiKey) {
        const model = env.XAI_MODEL?.trim() || DEFAULT_XAI_MODEL;
        const rawBaseUrl = env.XAI_API_BASE_URL?.trim() || DEFAULT_XAI_BASE_URL;
        return {
            enabled: true,
            provider: 'xai',
            apiKey: xaiKey,
            model,
            baseUrl: rawBaseUrl.replace(/\/+$/, ''),
        };
    }

    if (openaiKey) {
        const model = env.OPENAI_MODEL?.trim() || 'gpt-4o-mini';
        const rawBaseUrl = env.OPENAI_BASE_URL?.trim() || 'https://api.openai.com/v1';
        return {
            enabled: true,
            provider: 'openai',
            apiKey: openaiKey,
            model,
            baseUrl: rawBaseUrl.replace(/\/+$/, ''),
        };
    }

    if (openrouterKey) {
        const model = env.OPENROUTER_MODEL?.trim() || 'openai/gpt-4o-mini';
        const rawBaseUrl = env.OPENROUTER_BASE_URL?.trim() || 'https://openrouter.ai/api/v1';
        return {
            enabled: true,
            provider: 'openrouter',
            apiKey: openrouterKey,
            model,
            baseUrl: rawBaseUrl.replace(/\/+$/, ''),
        };
    }

    return {
        enabled: false,
        provider: 'xai',
        apiKey: null,
        model: env.XAI_MODEL?.trim() || DEFAULT_XAI_MODEL,
        baseUrl: (env.XAI_API_BASE_URL?.trim() || DEFAULT_XAI_BASE_URL).replace(/\/+$/, ''),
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
    provider: 'xai' | 'openai' | 'openrouter' | 'openai-compatible' | 'heuristic';
    model: string;
    delivery_id: string | null;
    event_id: string;
    endpoint_slug: string;
    diagnosis: DlqDiagnosisResult;
    redaction: RedactionReport;
}

/**
 * Deterministic, zero-key local SRE root-cause classifier. Runs 100% locally
 * with no external network requests so every self-hosted deployment gets instant
 * DLQ triage even when no external LLM API key is configured.
 */
export function diagnoseDlqHeuristic(input: DlqDiagnosticInput): DiagnoseWithGrokResponse {
    const sanitized = sanitizeDiagnosticContext(input);
    const status = sanitized.response_status_code;
    const errText = `${sanitized.dlq_reason ?? ''} ${sanitized.dlq_error ?? ''} ${sanitized.response_body_excerpt ?? ''}`.toLowerCase();

    let diagnosis: DlqDiagnosisResult;

    if (errText.includes('ssrf') || errText.includes('blocked private') || errText.includes('internal host')) {
        diagnosis = {
            category: 'ssrf_policy',
            severity: 'high',
            summary: 'Outbound delivery blocked by HookGuard SSRF egress protection.',
            root_cause: `Target URL (${sanitized.target_url}) resolved to a private, loopback, or restricted network range blocked by forwarder SSRF policy.`,
            safe_to_replay: false,
            replay_guidance: 'Update the endpoint target URL to a public host or explicitly allowlist the host before replaying.',
            remediation_steps: [
                'Verify the endpoint target_url points to the intended public webhook receiver.',
                'If delivering to an internal cluster service intentionally, add its hostname to FORWARDER_SSRF_ALLOWLIST_HOSTS.',
                'Send a single synthetic test delivery before replaying queued DLQ events.',
            ],
        };
    } else if (status === 401 || status === 403 || errText.includes('signature') || errText.includes('unauthorized') || errText.includes('forbidden')) {
        diagnosis = {
            category: 'auth_signature',
            severity: 'high',
            summary: `Downstream receiver rejected authentication or signature (HTTP ${status ?? '401/403'}).`,
            root_cause: `Target ${sanitized.target_url} rejected the delivery after ${sanitized.retry_count ?? 0} retries due to invalid credentials, signature mismatch, or missing auth headers.`,
            safe_to_replay: false,
            replay_guidance: 'Fix the shared signing secret or receiver authentication rules before replaying.',
            remediation_steps: [
                'Verify the endpoint outbound Standard Webhooks signing secret matches the downstream verifier.',
                'Check whether downstream expects specific headers or IP allowlisting.',
                'Use Endpoint Explorer -> Send Test Event to confirm HTTP 200 before replaying DLQ items.',
            ],
        };
    } else if (status === 429 || errText.includes('rate limit') || errText.includes('too many requests')) {
        diagnosis = {
            category: 'rate_limited',
            severity: 'medium',
            summary: 'Downstream receiver throttled deliveries with HTTP 429 Too Many Requests.',
            root_cause: `Target ${sanitized.target_url} exceeded its rate limit across ${sanitized.retry_count ?? 0} delivery attempts.`,
            safe_to_replay: true,
            replay_guidance: 'Safe to replay in small batches once target rate limits recover or per-endpoint RPS is lowered.',
            remediation_steps: [
                'Lower FORWARDER_ENDPOINT_RPS or endpoint ingress rate limit to match downstream capacity.',
                'Verify downstream rate-limit window has reset.',
                'Replay DLQ deliveries gradually rather than triggering a large bulk burst.',
            ],
        };
    } else if (status != null && status >= 500) {
        diagnosis = {
            category: 'upstream_5xx',
            severity: 'high',
            summary: `Downstream service failed with transient HTTP ${status} error.`,
            root_cause: `Target ${sanitized.target_url} returned HTTP ${status}${sanitized.response_time_ms != null ? ` in ${sanitized.response_time_ms}ms` : ''} across ${sanitized.retry_count ?? 0} retry attempts, exhausting automatic backoff.`,
            safe_to_replay: true,
            replay_guidance: 'Safe to replay once the downstream service is healthy and returns HTTP 2xx.',
            remediation_steps: [
                'Inspect downstream application logs and health checks for the failing timestamp window.',
                'Run a synthetic test delivery against this endpoint to verify HTTP 200 recovery.',
                'Replay the failed delivery from DLQ Inbox or via hookguard dlq replay.',
            ],
        };
    } else if (status === 400 || status === 422 || errText.includes('validation') || errText.includes('schema') || errText.includes('json')) {
        diagnosis = {
            category: 'payload_schema',
            severity: 'medium',
            summary: `Downstream rejected payload format or schema (HTTP ${status ?? '4xx'}).`,
            root_cause: `Target ${sanitized.target_url} returned HTTP ${status ?? '4xx'} indicating the request body or content type did not match the receiver contract.`,
            safe_to_replay: false,
            replay_guidance: 'Do not replay until the receiver accepts this payload schema or event version.',
            remediation_steps: [
                'Inspect the redacted payload excerpt and downstream response body for missing or mismatched fields.',
                'Check whether an upstream provider API version changed the webhook payload structure.',
                'Deploy a receiver schema fix, verify with Playground or test delivery, then replay.',
            ],
        };
    } else if (status != null && status >= 400 && status < 500) {
        diagnosis = {
            category: 'upstream_4xx',
            severity: 'medium',
            summary: `Downstream returned permanent client error HTTP ${status}.`,
            root_cause: `Target ${sanitized.target_url} responded with HTTP ${status} (for example, wrong route path or unsupported HTTP method ${sanitized.http_method}).`,
            safe_to_replay: false,
            replay_guidance: 'Verify target URL and HTTP method before replaying.',
            remediation_steps: [
                `Confirm ${sanitized.target_url} accepts HTTP ${sanitized.http_method} requests.`,
                'Update the endpoint target_url if the route moved or was renamed.',
                'Send a test delivery to verify 2xx status before replaying.',
            ],
        };
    } else if (
        status == null ||
        errText.includes('timeout') ||
        errText.includes('deadline exceeded') ||
        errText.includes('connection refused') ||
        errText.includes('no such host') ||
        errText.includes('eof') ||
        errText.includes('tls')
    ) {
        diagnosis = {
            category: 'timeout_network',
            severity: 'high',
            summary: 'Delivery failed due to network error, DNS lookup failure, or upstream timeout.',
            root_cause: `Forwarder could not receive an HTTP response from ${sanitized.target_url}${sanitized.response_time_ms != null ? ` (elapsed ${sanitized.response_time_ms}ms)` : ''}: ${sanitized.dlq_error ?? sanitized.response_body_excerpt ?? 'connection failure'}.`,
            safe_to_replay: true,
            replay_guidance: 'Safe to replay after verifying DNS, TLS certificate, and receiver response latency (<10s).',
            remediation_steps: [
                'Verify the target host is reachable and responds within the 10-second outbound timeout.',
                'Ensure the receiver acknowledges webhooks asynchronously (return 200/202 quickly before heavy work).',
                'Send a test delivery, then replay once connectivity is confirmed.',
            ],
        };
    } else {
        diagnosis = {
            category: 'unknown',
            severity: 'medium',
            summary: 'Webhook delivery exhausted retries and landed in the Dead-Letter Queue.',
            root_cause: sanitized.dlq_error || sanitized.dlq_reason || 'Review delivery attempt logs and downstream response body.',
            safe_to_replay: false,
            replay_guidance: 'Inspect the event payload and last delivery response before replaying.',
            remediation_steps: [
                'Open the event in Endpoint Explorer to inspect all delivery attempts and response headers.',
                'Configure an optional LLM API key (XAI_API_KEY, OPENAI_API_KEY, or HOOKGUARD_AI_API_KEY) for deeper payload triage.',
                'Verify target health with a single test delivery before replaying.',
            ],
        };
    }

    return {
        provider: 'heuristic',
        model: 'hookguard-sre-rules-v1',
        delivery_id: sanitized.delivery_id,
        event_id: sanitized.event_id,
        endpoint_slug: sanitized.endpoint_slug,
        diagnosis,
        redaction: sanitized.redaction,
    };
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
        provider: config.provider,
        model: resolvedModel,
        delivery_id: sanitized.delivery_id,
        event_id: sanitized.event_id,
        endpoint_slug: sanitized.endpoint_slug,
        diagnosis: normalizeDiagnosis(content),
        redaction: sanitized.redaction,
    };
}
