import { NextResponse } from 'next/server';
import pool from '@/lib/db';
import { randomBytes } from 'crypto';
import { isIP } from 'net';
import { validateSSRFSafe } from '@/lib/ssrf';
import { encryptEndpointSecret } from '@/lib/endpointSecretCrypto';
import { getProviderPreset, INGRESS_PROVIDERS, normalizeIngressProvider } from '@/lib/providers';
import { validateFilterRules, validateOutboundCustomHeaders } from '@/lib/filterRules';
import {
    getRequestEndpointScope,
    getRequestAuthRole,
    getRequestKeyID,
    requireOrganizationID,
    requirePermission,
} from '@/lib/requestAuth';
import { recordAuditEventSafe } from '@/lib/audit';
import { checkRateLimit } from '@/lib/rateLimit';

const DEFAULT_SIGNATURE_HEADER = 'X-HookGuard-Signature-256';
const SIGNATURE_HEADER_REGEX = /^[A-Za-z0-9-]{1,64}$/;
const CONTENT_TYPE_REGEX = /^[a-z0-9!#$&^_.+-]+\/([a-z0-9!#$&^_.+-]+|\*)$/i;
const METHOD_REGEX = /^[A-Z]{1,16}$/;
const MAX_ALLOWLIST_ITEMS = 64;
const MAX_FANOUT_TARGETS = 16;
const MAX_SECRET_BYTES = 512;
const MAX_INGRESS_MAX_PAYLOAD_BYTES = 10 * 1024 * 1024; // 10 MiB
const MIN_INGRESS_MAX_PAYLOAD_BYTES = 256;
const MAX_INGRESS_RATE_LIMIT_RPS = 100_000;
const MAX_DELIVERY_CIRCUIT_BREAKER_THRESHOLD = 10_000;
const MIN_DELIVERY_CIRCUIT_BREAKER_OPEN_SECONDS = 1;
const MAX_DELIVERY_CIRCUIT_BREAKER_OPEN_SECONDS = 86_400;
const MIN_TIMESTAMP_TOLERANCE_SEC = 5;
const MAX_TIMESTAMP_TOLERANCE_SEC = 86_400;
const MAX_DEDUPE_WINDOW_SEC = 86_400;
const MIN_DELIVERY_TIMEOUT_MS = 500;
const MAX_DELIVERY_TIMEOUT_MS = 30_000;
const CUSTOM_SLUG_REGEX = /^[a-zA-Z0-9_-]{3,32}$/;
const ED25519_HEX_REGEX = /^(?:0x)?(?:[0-9a-fA-F]{64}|[0-9a-fA-F]{128})$/;
const SUPPORTED_PROVIDERS_LIST = INGRESS_PROVIDERS.map((p) => p.id).join(', ');
const ENDPOINT_CREATE_LIMIT_WINDOW_MS = 60_000;
const ENDPOINT_CREATE_GLOBAL_PER_MINUTE = Number(process.env.MANAGEMENT_ENDPOINT_CREATE_GLOBAL_PER_MINUTE ?? 120);
const ENDPOINT_CREATE_ACTOR_PER_MINUTE = Number(process.env.MANAGEMENT_ENDPOINT_CREATE_ACTOR_PER_MINUTE ?? 30);

type ParsedList = {
    items: string[];
    error?: string;
};

function parseStringList(value: unknown, fieldName: string): ParsedList {
    if (value == null) {
        return { items: [] };
    }
    let rawItems: string[] = [];
    if (Array.isArray(value)) {
        for (const item of value) {
            if (typeof item !== 'string') {
                return { items: [], error: `${fieldName} must contain only strings` };
            }
            rawItems.push(item);
        }
    } else if (typeof value === 'string') {
        rawItems = value.split(/[\n,;]/g);
    } else {
        return { items: [], error: `${fieldName} must be a string or string[]` };
    }
    const seen = new Set<string>();
    const normalized: string[] = [];
    for (const raw of rawItems) {
        const trimmed = raw.trim();
        if (!trimmed) {
            continue;
        }
        if (seen.has(trimmed)) {
            continue;
        }
        seen.add(trimmed);
        normalized.push(trimmed);
    }
    if (normalized.length > MAX_ALLOWLIST_ITEMS) {
        return { items: [], error: `${fieldName} allows up to ${MAX_ALLOWLIST_ITEMS} entries` };
    }
    return { items: normalized };
}

function normalizeCIDROrIP(value: string): string | null {
    if (!value.includes('/')) {
        const version = isIP(value);
        if (version === 4) return `${value}/32`;
        if (version === 6) return `${value}/128`;
        return null;
    }
    const parts = value.split('/');
    if (parts.length !== 2) {
        return null;
    }
    const addr = parts[0].trim();
    const prefixRaw = parts[1].trim();
    const version = isIP(addr);
    if (version === 0) {
        return null;
    }
    const prefix = Number(prefixRaw);
    if (!Number.isInteger(prefix)) {
        return null;
    }
    const maxPrefix = version === 4 ? 32 : 128;
    if (prefix < 0 || prefix > maxPrefix) {
        return null;
    }
    return `${addr}/${prefix}`;
}

function normalizeContentType(value: string): string | null {
    const normalized = value.trim().toLowerCase();
    if (!normalized) {
        return null;
    }
    if (!CONTENT_TYPE_REGEX.test(normalized)) {
        return null;
    }
    return normalized;
}

function normalizeHTTPMethod(value: string): string | null {
    const normalized = value.trim().toUpperCase();
    if (!normalized) {
        return null;
    }
    if (!METHOD_REGEX.test(normalized)) {
        return null;
    }
    return normalized;
}

function parseOptionalPositiveInt(
    value: unknown,
    fieldName: string,
    min: number,
    max: number,
): { value: number | null; error?: string } {
    if (value == null || value === '') {
        return { value: null };
    }
    if (typeof value !== 'number' || !Number.isFinite(value) || !Number.isInteger(value)) {
        return { value: null, error: `${fieldName} must be an integer` };
    }
    const normalized = Math.trunc(value);
    if (normalized < min || normalized > max) {
        return {
            value: null,
            error: `${fieldName} must be between ${min} and ${max}`,
        };
    }
    return { value: normalized };
}

function parseOptionalNonNegativeInt(
    value: unknown,
    fieldName: string,
    max: number,
): { value: number | null; error?: string } {
    if (value == null || value === '') {
        return { value: null };
    }
    if (typeof value !== 'number' || !Number.isFinite(value) || !Number.isInteger(value)) {
        return { value: null, error: `${fieldName} must be an integer` };
    }
    const normalized = Math.trunc(value);
    if (normalized < 0 || normalized > max) {
        return { value: null, error: `${fieldName} must be between 0 and ${max}` };
    }
    return { value: normalized };
}

function getTargetHost(targetURL: string): string {
    try {
        return new URL(targetURL).host;
    } catch {
        return '';
    }
}

function getClientIP(request: Request): string {
    const forwardedFor = request.headers.get('x-forwarded-for');
    if (forwardedFor) {
        const first = forwardedFor.split(',')[0]?.trim();
        if (first) {
            return first;
        }
    }
    const realIP = request.headers.get('x-real-ip')?.trim();
    if (realIP) {
        return realIP;
    }
    return 'unknown';
}

function limitEnabled(limit: number): boolean {
    return Number.isFinite(limit) && limit > 0;
}

const endpointsSelectSQL = `
SELECT
    id,
    slug,
    target_url,
    is_active,
    created_at,
    ingress_signature_header,
    COALESCE(ingress_provider, 'generic') AS ingress_provider,
    COALESCE(ingress_timestamp_tolerance_sec, 300) AS ingress_timestamp_tolerance_sec,
    COALESCE(ingress_dedupe_window_sec, 0) AS ingress_dedupe_window_sec,
    delivery_filter_rules,
    delivery_timeout_ms,
    (outbound_signing_secret_encrypted IS NOT NULL) AS outbound_signing_enabled,
    COALESCE(outbound_custom_header_keys, ARRAY[]::TEXT[]) AS outbound_custom_header_keys,
    COALESCE(ingress_ip_allowlist, ARRAY[]::TEXT[]) AS ingress_ip_allowlist,
    COALESCE(ingress_content_type_allowlist, ARRAY[]::TEXT[]) AS ingress_content_type_allowlist,
    COALESCE(ingress_method_allowlist, ARRAY[]::TEXT[]) AS ingress_method_allowlist,
    ingress_max_payload_bytes,
    ingress_rate_limit_rps,
    COALESCE(
        (
            SELECT ARRAY_AGG(et.target_url ORDER BY et.created_at ASC, et.id ASC)
            FROM endpoint_targets et
            WHERE et.endpoint_id = endpoints.id
              AND et.is_active = TRUE
        ),
        ARRAY[]::TEXT[]
    ) AS fanout_target_urls,
    (
        1 + COALESCE(
            (
                SELECT COUNT(*)
                FROM endpoint_targets et_count
                WHERE et_count.endpoint_id = endpoints.id
                  AND et_count.is_active = TRUE
            ),
            0
        )
    )::INT AS fanout_target_count,
    CASE
        WHEN ingress_hmac_secret_previous_encrypted IS NOT NULL
          AND ingress_hmac_secret_previous_expires_at IS NOT NULL
          AND ingress_hmac_secret_previous_expires_at > NOW()
        THEN TRUE
        ELSE FALSE
    END AS ingress_hmac_previous_active,
    ingress_hmac_secret_previous_expires_at,
    delivery_circuit_breaker_threshold,
    delivery_circuit_breaker_open_seconds,
    CASE
        WHEN (ingress_hmac_secret IS NOT NULL AND ingress_hmac_secret <> '')
          OR ingress_hmac_secret_encrypted IS NOT NULL
        THEN TRUE
        ELSE FALSE
    END AS hmac_enabled
FROM endpoints
`;

export async function GET(request: Request) {
    const permissionError = requirePermission(request, 'endpoints:read');
    if (permissionError) {
        return permissionError;
    }
    const organizationID = requireOrganizationID(request);
    if (typeof organizationID !== 'string') {
        return organizationID;
    }
    const endpointScope = getRequestEndpointScope(request);

    try {
        if (endpointScope && endpointScope.length === 0) {
            return NextResponse.json([]);
        }
        const queryParams: Array<string | string[]> = [organizationID];
        let query = `${endpointsSelectSQL} WHERE organization_id = $1::uuid`;
        if (endpointScope) {
            queryParams.push(endpointScope);
            query += ' AND slug = ANY($2::text[])';
        }
        query += ' ORDER BY created_at DESC';
        const result = await pool.query(query, queryParams);
        return NextResponse.json(result.rows);
    } catch (error) {
        console.error('Failed to fetch endpoints:', error);
        return NextResponse.json({ error: 'Failed to fetch endpoints' }, { status: 500 });
    }
}

export async function POST(request: Request) {
    const permissionError = requirePermission(request, 'endpoints:write');
    if (permissionError) {
        return permissionError;
    }
    const organizationID = requireOrganizationID(request);
    if (typeof organizationID !== 'string') {
        return organizationID;
    }
    const endpointScope = getRequestEndpointScope(request);
    const actorRole = getRequestAuthRole(request);
    const actorKeyID = getRequestKeyID(request);
    const clientIP = getClientIP(request);

    try {
        if (endpointScope != null) {
            await recordAuditEventSafe({
                organizationId: organizationID,
                actorRole,
                actorKeyId: actorKeyID,
                action: 'endpoint.create',
                resourceType: 'endpoint',
                outcome: 'denied',
                metadata: {
                    reason: 'endpoint_scope_restricted',
                    endpoint_scope_entries: endpointScope.length,
                    client_ip: clientIP,
                },
            });
            return NextResponse.json(
                { error: 'Forbidden: scoped key cannot create new endpoints' },
                { status: 403 },
            );
        }

        if (limitEnabled(ENDPOINT_CREATE_GLOBAL_PER_MINUTE)) {
            const globalAllowed = await checkRateLimit(
                'management:endpoint-create:global',
                ENDPOINT_CREATE_GLOBAL_PER_MINUTE,
                ENDPOINT_CREATE_LIMIT_WINDOW_MS,
            );
            if (!globalAllowed) {
                await recordAuditEventSafe({
                    organizationId: organizationID,
                    actorRole,
                    actorKeyId: actorKeyID,
                    action: 'endpoint.create',
                    resourceType: 'endpoint',
                    outcome: 'denied',
                    metadata: {
                        reason: 'global_rate_limited',
                        client_ip: clientIP,
                    },
                });
                return NextResponse.json(
                    { error: 'Too many endpoint create requests' },
                    { status: 429, headers: { 'Retry-After': '60' } },
                );
            }
        }
        if (limitEnabled(ENDPOINT_CREATE_ACTOR_PER_MINUTE)) {
            const actorLimitKey = `management:endpoint-create:actor:${organizationID}:${actorKeyID ?? 'unknown'}:${clientIP}`;
            const actorAllowed = await checkRateLimit(
                actorLimitKey,
                ENDPOINT_CREATE_ACTOR_PER_MINUTE,
                ENDPOINT_CREATE_LIMIT_WINDOW_MS,
            );
            if (!actorAllowed) {
                await recordAuditEventSafe({
                    organizationId: organizationID,
                    actorRole,
                    actorKeyId: actorKeyID,
                    action: 'endpoint.create',
                    resourceType: 'endpoint',
                    outcome: 'denied',
                    metadata: {
                        reason: 'actor_rate_limited',
                        client_ip: clientIP,
                    },
                });
                return NextResponse.json(
                    { error: 'Too many endpoint create requests for this actor' },
                    { status: 429, headers: { 'Retry-After': '60' } },
                );
            }
        }

        const body = await request.json();
        const targetURL = typeof body?.target_url === 'string' ? body.target_url.trim() : '';

        // Validate target_url is present
        if (!targetURL) {
            return NextResponse.json({ error: 'target_url is required' }, { status: 400 });
        }

        // Validate URL and block private/internal addresses (including DNS rebinding)
        const ssrf = await validateSSRFSafe(targetURL);
        if (!ssrf.ok) {
            return NextResponse.json({ error: ssrf.error }, { status: 400 });
        }

        const parsedFanoutTargets = parseStringList(body?.fanout_target_urls, 'fanout_target_urls');
        if (parsedFanoutTargets.error) {
            return NextResponse.json({ error: parsedFanoutTargets.error }, { status: 400 });
        }
        if (parsedFanoutTargets.items.length > MAX_FANOUT_TARGETS) {
            return NextResponse.json(
                { error: `fanout_target_urls allows up to ${MAX_FANOUT_TARGETS} entries` },
                { status: 400 },
            );
        }
        const fanoutTargetURLs: string[] = [];
        const seenFanoutTargets = new Set<string>();
        for (const raw of parsedFanoutTargets.items) {
            const normalized = raw.trim();
            if (!normalized) {
                continue;
            }
            if (normalized === targetURL) {
                return NextResponse.json(
                    { error: 'fanout_target_urls must not duplicate target_url' },
                    { status: 400 },
                );
            }
            const fanoutSSRFSafety = await validateSSRFSafe(normalized);
            if (!fanoutSSRFSafety.ok) {
                return NextResponse.json(
                    { error: `fanout_target_urls entry rejected: ${fanoutSSRFSafety.error}` },
                    { status: 400 },
                );
            }
            if (seenFanoutTargets.has(normalized)) {
                continue;
            }
            seenFanoutTargets.add(normalized);
            fanoutTargetURLs.push(normalized);
        }

        const parsedProvider = normalizeIngressProvider(body?.ingress_provider);
        if (!parsedProvider) {
            return NextResponse.json(
                { error: `Invalid ingress_provider. Supported: ${SUPPORTED_PROVIDERS_LIST}` },
                { status: 400 },
            );
        }

        const requestedSlugRaw = body?.slug;
        let requestedSlug: string | null = null;
        if (requestedSlugRaw != null && requestedSlugRaw !== '') {
            if (typeof requestedSlugRaw !== 'string') {
                return NextResponse.json({ error: 'slug must be a string' }, { status: 400 });
            }
            const trimmedSlug = requestedSlugRaw.trim();
            if (!CUSTOM_SLUG_REGEX.test(trimmedSlug)) {
                return NextResponse.json(
                    { error: 'slug must be 3-32 characters matching [a-zA-Z0-9_-]' },
                    { status: 400 },
                );
            }
            requestedSlug = trimmedSlug;
        }

        const timestampToleranceParsed = parseOptionalPositiveInt(
            body?.ingress_timestamp_tolerance_sec,
            'ingress_timestamp_tolerance_sec',
            MIN_TIMESTAMP_TOLERANCE_SEC,
            MAX_TIMESTAMP_TOLERANCE_SEC,
        );
        if (timestampToleranceParsed.error) {
            return NextResponse.json({ error: timestampToleranceParsed.error }, { status: 400 });
        }
        const ingressTimestampToleranceSec = timestampToleranceParsed.value ?? 300;

        const dedupeWindowParsed = parseOptionalNonNegativeInt(
            body?.ingress_dedupe_window_sec,
            'ingress_dedupe_window_sec',
            MAX_DEDUPE_WINDOW_SEC,
        );
        if (dedupeWindowParsed.error) {
            return NextResponse.json({ error: dedupeWindowParsed.error }, { status: 400 });
        }
        const ingressDedupeWindowSec = dedupeWindowParsed.value ?? 0;

        const filterRulesParsed = validateFilterRules(body?.delivery_filter_rules);
        if (filterRulesParsed.error) {
            return NextResponse.json({ error: filterRulesParsed.error }, { status: 400 });
        }

        const deliveryTimeoutParsed = parseOptionalPositiveInt(
            body?.delivery_timeout_ms,
            'delivery_timeout_ms',
            MIN_DELIVERY_TIMEOUT_MS,
            MAX_DELIVERY_TIMEOUT_MS,
        );
        if (deliveryTimeoutParsed.error) {
            return NextResponse.json({ error: deliveryTimeoutParsed.error }, { status: 400 });
        }

        const customHeadersParsed = validateOutboundCustomHeaders(body?.outbound_custom_headers);
        if (customHeadersParsed.error) {
            return NextResponse.json({ error: customHeadersParsed.error }, { status: 400 });
        }

        const hmacSecretRaw = body?.ingress_hmac_secret;
        if (hmacSecretRaw != null && typeof hmacSecretRaw !== 'string') {
            return NextResponse.json({ error: 'ingress_hmac_secret must be a string' }, { status: 400 });
        }
        const hmacSecret = typeof hmacSecretRaw === 'string' ? hmacSecretRaw.trim() : '';
        if (hmacSecret.length > MAX_SECRET_BYTES) {
            return NextResponse.json(
                { error: `ingress_hmac_secret is too long (max ${MAX_SECRET_BYTES} characters)` },
                { status: 400 },
            );
        }
        if (parsedProvider === 'discord' && hmacSecret && !ED25519_HEX_REGEX.test(hmacSecret)) {
            return NextResponse.json(
                { error: 'Discord provider requires a 64-character hex Ed25519 public key (or 128-char hex keypair)' },
                { status: 400 },
            );
        }

        const outboundSecretRaw = body?.outbound_signing_secret;
        if (outboundSecretRaw != null && typeof outboundSecretRaw !== 'string') {
            return NextResponse.json({ error: 'outbound_signing_secret must be a string' }, { status: 400 });
        }
        const outboundSecret = typeof outboundSecretRaw === 'string' ? outboundSecretRaw.trim() : '';
        if (outboundSecret.length > MAX_SECRET_BYTES) {
            return NextResponse.json(
                { error: `outbound_signing_secret is too long (max ${MAX_SECRET_BYTES} characters)` },
                { status: 400 },
            );
        }

        const signatureHeaderRaw = body?.ingress_signature_header;
        if (signatureHeaderRaw != null && typeof signatureHeaderRaw !== 'string') {
            return NextResponse.json({ error: 'ingress_signature_header must be a string' }, { status: 400 });
        }
        const requestedSignatureHeader = typeof signatureHeaderRaw === 'string' ? signatureHeaderRaw.trim() : '';
        if (!hmacSecret && requestedSignatureHeader) {
            return NextResponse.json(
                { error: 'ingress_signature_header requires ingress_hmac_secret' },
                { status: 400 },
            );
        }

        let signatureHeader: string | null = null;
        let hmacSecretEncrypted: Buffer | null = null;
        let hmacSecretNonce: Buffer | null = null;
        let hmacSecretVersion: string | null = null;
        if (hmacSecret) {
            signatureHeader = requestedSignatureHeader || getProviderPreset(parsedProvider).defaultHeader || DEFAULT_SIGNATURE_HEADER;
            if (!SIGNATURE_HEADER_REGEX.test(signatureHeader)) {
                return NextResponse.json(
                    { error: 'ingress_signature_header must contain only letters, digits, and hyphen (max 64)' },
                    { status: 400 },
                );
            }
            try {
                const encrypted = encryptEndpointSecret(hmacSecret);
                hmacSecretEncrypted = encrypted.ciphertext;
                hmacSecretNonce = encrypted.nonce;
                hmacSecretVersion = encrypted.version;
            } catch (error) {
                console.error('Failed to encrypt ingress_hmac_secret:', error);
                return NextResponse.json(
                    { error: 'Server misconfigured: HOOKGUARD_ENCRYPTION_KEY is required for ingress_hmac_secret' },
                    { status: 500 },
                );
            }
        }

        let outboundSecretEncrypted: Buffer | null = null;
        let outboundSecretNonce: Buffer | null = null;
        let outboundSecretVersion: string | null = null;
        if (outboundSecret) {
            try {
                const encrypted = encryptEndpointSecret(outboundSecret);
                outboundSecretEncrypted = encrypted.ciphertext;
                outboundSecretNonce = encrypted.nonce;
                outboundSecretVersion = encrypted.version;
            } catch (error) {
                console.error('Failed to encrypt outbound_signing_secret:', error);
                return NextResponse.json(
                    { error: 'Server misconfigured: HOOKGUARD_ENCRYPTION_KEY is required for outbound_signing_secret' },
                    { status: 500 },
                );
            }
        }

        let outboundCustomHeadersEncrypted: Buffer | null = null;
        let outboundCustomHeadersNonce: Buffer | null = null;
        let outboundCustomHeadersVersion: string | null = null;
        if (customHeadersParsed.headers) {
            try {
                const encrypted = encryptEndpointSecret(JSON.stringify(customHeadersParsed.headers));
                outboundCustomHeadersEncrypted = encrypted.ciphertext;
                outboundCustomHeadersNonce = encrypted.nonce;
                outboundCustomHeadersVersion = encrypted.version;
            } catch (error) {
                console.error('Failed to encrypt outbound_custom_headers:', error);
                return NextResponse.json(
                    { error: 'Server misconfigured: HOOKGUARD_ENCRYPTION_KEY is required for outbound_custom_headers' },
                    { status: 500 },
                );
            }
        }

        const parsedIPAllowlist = parseStringList(body?.ingress_ip_allowlist, 'ingress_ip_allowlist');
        if (parsedIPAllowlist.error) {
            return NextResponse.json({ error: parsedIPAllowlist.error }, { status: 400 });
        }
        const ingressIPAllowlist: string[] = [];
        for (const entry of parsedIPAllowlist.items) {
            const normalized = normalizeCIDROrIP(entry);
            if (!normalized) {
                return NextResponse.json(
                    { error: `Invalid CIDR/IP in ingress_ip_allowlist: ${entry}` },
                    { status: 400 },
                );
            }
            ingressIPAllowlist.push(normalized);
        }

        const parsedContentTypeAllowlist = parseStringList(body?.ingress_content_type_allowlist, 'ingress_content_type_allowlist');
        if (parsedContentTypeAllowlist.error) {
            return NextResponse.json({ error: parsedContentTypeAllowlist.error }, { status: 400 });
        }
        const ingressContentTypeAllowlist: string[] = [];
        for (const entry of parsedContentTypeAllowlist.items) {
            const normalized = normalizeContentType(entry);
            if (!normalized) {
                return NextResponse.json(
                    { error: `Invalid MIME type in ingress_content_type_allowlist: ${entry}` },
                    { status: 400 },
                );
            }
            ingressContentTypeAllowlist.push(normalized);
        }

        const parsedMethodAllowlist = parseStringList(body?.ingress_method_allowlist, 'ingress_method_allowlist');
        if (parsedMethodAllowlist.error) {
            return NextResponse.json({ error: parsedMethodAllowlist.error }, { status: 400 });
        }
        const ingressMethodAllowlist: string[] = [];
        for (const entry of parsedMethodAllowlist.items) {
            const normalized = normalizeHTTPMethod(entry);
            if (!normalized) {
                return NextResponse.json(
                    { error: `Invalid HTTP method in ingress_method_allowlist: ${entry}` },
                    { status: 400 },
                );
            }
            ingressMethodAllowlist.push(normalized);
        }

        const ingressMaxPayloadParsed = parseOptionalPositiveInt(
            body?.ingress_max_payload_bytes,
            'ingress_max_payload_bytes',
            MIN_INGRESS_MAX_PAYLOAD_BYTES,
            MAX_INGRESS_MAX_PAYLOAD_BYTES,
        );
        if (ingressMaxPayloadParsed.error) {
            return NextResponse.json({ error: ingressMaxPayloadParsed.error }, { status: 400 });
        }

        const ingressRateLimitParsed = parseOptionalNonNegativeInt(
            body?.ingress_rate_limit_rps,
            'ingress_rate_limit_rps',
            MAX_INGRESS_RATE_LIMIT_RPS,
        );
        if (ingressRateLimitParsed.error) {
            return NextResponse.json({ error: ingressRateLimitParsed.error }, { status: 400 });
        }

        const deliveryCircuitBreakerThresholdParsed = parseOptionalNonNegativeInt(
            body?.delivery_circuit_breaker_threshold,
            'delivery_circuit_breaker_threshold',
            MAX_DELIVERY_CIRCUIT_BREAKER_THRESHOLD,
        );
        if (deliveryCircuitBreakerThresholdParsed.error) {
            return NextResponse.json({ error: deliveryCircuitBreakerThresholdParsed.error }, { status: 400 });
        }

        const deliveryCircuitBreakerOpenSecondsParsed = parseOptionalPositiveInt(
            body?.delivery_circuit_breaker_open_seconds,
            'delivery_circuit_breaker_open_seconds',
            MIN_DELIVERY_CIRCUIT_BREAKER_OPEN_SECONDS,
            MAX_DELIVERY_CIRCUIT_BREAKER_OPEN_SECONDS,
        );
        if (deliveryCircuitBreakerOpenSecondsParsed.error) {
            return NextResponse.json({ error: deliveryCircuitBreakerOpenSecondsParsed.error }, { status: 400 });
        }
        if (
            deliveryCircuitBreakerOpenSecondsParsed.value != null &&
            (deliveryCircuitBreakerThresholdParsed.value == null || deliveryCircuitBreakerThresholdParsed.value <= 0)
        ) {
            return NextResponse.json(
                { error: 'delivery_circuit_breaker_open_seconds requires delivery_circuit_breaker_threshold > 0' },
                { status: 400 },
            );
        }
        const deliveryCircuitBreakerThreshold = deliveryCircuitBreakerThresholdParsed.value ?? 0;
        const deliveryCircuitBreakerOpenSeconds = deliveryCircuitBreakerOpenSecondsParsed.value ?? 60;

        const actualUserId = organizationID;

        // Retry up to 3 times on random slug collision (unique constraint violation);
        // fail immediately with 409 if an explicitly requested custom slug already exists.
        const maxSlugAttempts = requestedSlug ? 1 : 3;
        for (let attempt = 0; attempt < maxSlugAttempts; attempt++) {
            const slug = requestedSlug ?? randomBytes(6).toString('base64url').substring(0, 8);
            const client = await pool.connect();
            try {
                await client.query('BEGIN');
                const result = await client.query(
                    `
                    INSERT INTO endpoints (
                        user_id,
                        organization_id,
                        slug,
                        target_url,
                        ingress_hmac_secret,
                        ingress_hmac_secret_encrypted,
                        ingress_hmac_secret_nonce,
                        ingress_hmac_secret_encryption_version,
                        ingress_signature_header,
                        ingress_provider,
                        ingress_timestamp_tolerance_sec,
                        ingress_dedupe_window_sec,
                        delivery_filter_rules,
                        delivery_timeout_ms,
                        outbound_signing_secret_encrypted,
                        outbound_signing_secret_nonce,
                        outbound_signing_secret_encryption_version,
                        outbound_custom_headers_encrypted,
                        outbound_custom_headers_nonce,
                        outbound_custom_headers_encryption_version,
                        outbound_custom_header_keys,
                        ingress_ip_allowlist,
                        ingress_content_type_allowlist,
                        ingress_method_allowlist,
                        ingress_max_payload_bytes,
                        ingress_rate_limit_rps,
                        delivery_circuit_breaker_threshold,
                        delivery_circuit_breaker_open_seconds
                    )
                    VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22, $23, $24, $25, $26, $27, $28)
                    RETURNING
                        id,
                        slug,
                        target_url,
                        is_active,
                        created_at,
                        ingress_signature_header,
                        COALESCE(ingress_provider, 'generic') AS ingress_provider,
                        COALESCE(ingress_timestamp_tolerance_sec, 300) AS ingress_timestamp_tolerance_sec,
                        COALESCE(ingress_dedupe_window_sec, 0) AS ingress_dedupe_window_sec,
                        delivery_filter_rules,
                        delivery_timeout_ms,
                        (outbound_signing_secret_encrypted IS NOT NULL) AS outbound_signing_enabled,
                        COALESCE(outbound_custom_header_keys, ARRAY[]::TEXT[]) AS outbound_custom_header_keys,
                        COALESCE(ingress_ip_allowlist, ARRAY[]::TEXT[]) AS ingress_ip_allowlist,
                        COALESCE(ingress_content_type_allowlist, ARRAY[]::TEXT[]) AS ingress_content_type_allowlist,
                        COALESCE(ingress_method_allowlist, ARRAY[]::TEXT[]) AS ingress_method_allowlist,
                        ingress_max_payload_bytes,
                        ingress_rate_limit_rps,
                        FALSE AS ingress_hmac_previous_active,
                        ingress_hmac_secret_previous_expires_at,
                        delivery_circuit_breaker_threshold,
                        delivery_circuit_breaker_open_seconds,
                        CASE
                            WHEN (ingress_hmac_secret IS NOT NULL AND ingress_hmac_secret <> '')
                              OR ingress_hmac_secret_encrypted IS NOT NULL
                            THEN TRUE
                            ELSE FALSE
                        END AS hmac_enabled
                    `,
                    [
                        actualUserId,
                        organizationID,
                        slug,
                        targetURL,
                        null,
                        hmacSecretEncrypted,
                        hmacSecretNonce,
                        hmacSecretVersion,
                        signatureHeader,
                        parsedProvider,
                        ingressTimestampToleranceSec,
                        ingressDedupeWindowSec,
                        filterRulesParsed.value ? JSON.stringify(filterRulesParsed.value) : null,
                        deliveryTimeoutParsed.value,
                        outboundSecretEncrypted,
                        outboundSecretNonce,
                        outboundSecretVersion,
                        outboundCustomHeadersEncrypted,
                        outboundCustomHeadersNonce,
                        outboundCustomHeadersVersion,
                        customHeadersParsed.keys,
                        ingressIPAllowlist,
                        ingressContentTypeAllowlist,
                        ingressMethodAllowlist,
                        ingressMaxPayloadParsed.value,
                        ingressRateLimitParsed.value,
                        deliveryCircuitBreakerThreshold,
                        deliveryCircuitBreakerOpenSeconds,
                    ],
                );
                const createdEndpoint = result.rows[0];
                const createdEndpointID = String(createdEndpoint?.id ?? '');
                if (!createdEndpointID) {
                    throw new Error('failed to create endpoint id');
                }

                for (const fanoutURL of fanoutTargetURLs) {
                    await client.query(
                        `
                        INSERT INTO endpoint_targets (endpoint_id, target_url, is_active)
                        VALUES ($1::uuid, $2, TRUE)
                        ON CONFLICT (endpoint_id, target_url) DO NOTHING
                        `,
                        [createdEndpointID, fanoutURL],
                    );
                }

                const fanoutResult = await client.query<{ target_url: string }>(
                    `
                    SELECT target_url
                    FROM endpoint_targets
                    WHERE endpoint_id = $1::uuid
                      AND is_active = TRUE
                    ORDER BY created_at ASC, id ASC
                    `,
                    [createdEndpointID],
                );
                const activeFanoutTargetURLs = fanoutResult.rows
                    .map((row) => String(row.target_url ?? '').trim())
                    .filter((value) => value.length > 0);

                await client.query('COMMIT');

                const responsePayload = {
                    ...createdEndpoint,
                    fanout_target_urls: activeFanoutTargetURLs,
                    fanout_target_count: 1 + activeFanoutTargetURLs.length,
                };

                await recordAuditEventSafe({
                    organizationId: organizationID,
                    actorRole,
                    actorKeyId: actorKeyID,
                    action: 'endpoint.create',
                    resourceType: 'endpoint',
                    resourceId: createdEndpointID,
                    outcome: 'success',
                    metadata: {
                        slug: createdEndpoint?.slug ?? null,
                        target_host: getTargetHost(targetURL),
                        hmac_enabled: Boolean(hmacSecret),
                        fanout_target_count: activeFanoutTargetURLs.length,
                        ingress_ip_allowlist_entries: ingressIPAllowlist.length,
                        ingress_content_type_allowlist_entries: ingressContentTypeAllowlist.length,
                        ingress_method_allowlist_entries: ingressMethodAllowlist.length,
                        ingress_max_payload_bytes: ingressMaxPayloadParsed.value,
                        ingress_rate_limit_rps: ingressRateLimitParsed.value,
                        delivery_circuit_breaker_threshold: deliveryCircuitBreakerThreshold,
                        delivery_circuit_breaker_open_seconds: deliveryCircuitBreakerOpenSeconds,
                    },
                });
                return NextResponse.json(responsePayload);
            } catch (err: unknown) {
                try {
                    await client.query('ROLLBACK');
                } catch {
                    // ignore rollback errors and return original error
                }
                // 23505 = unique_violation (slug collision)
                const pgErr = err as { code?: string };
                if (pgErr?.code === '23505') {
                    if (requestedSlug) {
                        return NextResponse.json(
                            { error: `Endpoint slug "${requestedSlug}" already exists` },
                            { status: 409 },
                        );
                    }
                    if (attempt < maxSlugAttempts - 1) {
                        continue;
                    }
                }
                throw err;
            } finally {
                client.release();
            }
        }
        return NextResponse.json({ error: 'Failed to generate unique slug' }, { status: 500 });
    } catch (error) {
        await recordAuditEventSafe({
            organizationId: organizationID,
            actorRole,
            actorKeyId: actorKeyID,
            action: 'endpoint.create',
            resourceType: 'endpoint',
            outcome: 'error',
            metadata: {
                error: error instanceof Error ? error.message : 'unknown_error',
            },
        });
        console.error('Failed to create endpoint:', error);
        return NextResponse.json({ error: 'Failed to create endpoint' }, { status: 500 });
    }
}
