import { NextResponse } from 'next/server';
import pool from '@/lib/db';
import { isIP } from 'net';
import { validateSSRFSafe } from '@/lib/ssrf';
import { encryptEndpointSecret } from '@/lib/endpointSecretCrypto';
import { getProviderPreset, INGRESS_PROVIDERS, normalizeIngressProvider } from '@/lib/providers';
import { validateFilterRules, validateOutboundCustomHeaders } from '@/lib/filterRules';
import {
    getRequestAuthRole,
    getRequestEndpointScope,
    getRequestKeyID,
    requireOrganizationID,
    requirePermission,
} from '@/lib/requestAuth';
import { recordAuditEventSafe } from '@/lib/audit';

const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const SIGNATURE_HEADER_REGEX = /^[A-Za-z0-9-]{1,64}$/;
const CONTENT_TYPE_REGEX = /^[a-z0-9!#$&^_.+-]+\/([a-z0-9!#$&^_.+-]+|\*)$/i;
const METHOD_REGEX = /^[A-Z]{1,16}$/;
const MAX_ALLOWLIST_ITEMS = 64;
const MAX_FANOUT_TARGETS = 16;
const MAX_SECRET_BYTES = 512;
const MIN_INGRESS_MAX_PAYLOAD_BYTES = 256;
const MAX_INGRESS_MAX_PAYLOAD_BYTES = 10 * 1024 * 1024;
const MAX_INGRESS_RATE_LIMIT_RPS = 100_000;
const MAX_DELIVERY_CIRCUIT_BREAKER_THRESHOLD = 10_000;
const MIN_DELIVERY_CIRCUIT_BREAKER_OPEN_SECONDS = 1;
const MAX_DELIVERY_CIRCUIT_BREAKER_OPEN_SECONDS = 86_400;
const MIN_TIMESTAMP_TOLERANCE_SEC = 5;
const MAX_TIMESTAMP_TOLERANCE_SEC = 86_400;
const MAX_DEDUPE_WINDOW_SEC = 86_400;
const MIN_DELIVERY_TIMEOUT_MS = 500;
const MAX_DELIVERY_TIMEOUT_MS = 30_000;
const ED25519_HEX_REGEX = /^(?:0x)?(?:[0-9a-fA-F]{64}|[0-9a-fA-F]{128})$/;
const SUPPORTED_PROVIDERS_LIST = INGRESS_PROVIDERS.map((p) => p.id).join(', ');

const ENDPOINT_SELECT_SQL = `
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

function parseStringList(value: unknown, fieldName: string): { items: string[]; error?: string } {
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
        if (!trimmed || seen.has(trimmed)) continue;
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
    if (parts.length !== 2) return null;
    const addr = parts[0].trim();
    const version = isIP(addr);
    if (version === 0) return null;
    const prefix = Number(parts[1].trim());
    if (!Number.isInteger(prefix)) return null;
    const maxPrefix = version === 4 ? 32 : 128;
    if (prefix < 0 || prefix > maxPrefix) return null;
    return `${addr}/${prefix}`;
}

function parseOptionalInt(
    value: unknown,
    fieldName: string,
    min: number,
    max: number,
): { value: number | null; error?: string } {
    if (value === null || value === '') {
        return { value: null };
    }
    if (typeof value !== 'number' || !Number.isFinite(value) || !Number.isInteger(value)) {
        return { value: null, error: `${fieldName} must be an integer` };
    }
    const n = Math.trunc(value);
    if (n < min || n > max) {
        return { value: null, error: `${fieldName} must be between ${min} and ${max}` };
    }
    return { value: n };
}

export async function GET(
    request: Request,
    context: { params: Promise<{ id: string }> },
) {
    const permissionError = requirePermission(request, 'endpoints:read');
    if (permissionError) return permissionError;

    const organizationID = requireOrganizationID(request);
    if (typeof organizationID !== 'string') return organizationID;

    const { id } = await context.params;
    if (!UUID_REGEX.test(id)) {
        return NextResponse.json({ error: 'Invalid endpoint id format' }, { status: 400 });
    }

    const endpointScope = getRequestEndpointScope(request);
    if (endpointScope && endpointScope.length === 0) {
        return NextResponse.json({ error: 'Endpoint not found' }, { status: 404 });
    }

    try {
        const result = await pool.query(
            `${ENDPOINT_SELECT_SQL}
             WHERE id = $1::uuid
               AND organization_id = $2::uuid
               AND ($3::text[] IS NULL OR slug = ANY($3::text[]))
             LIMIT 1`,
            [id, organizationID, endpointScope],
        );
        if (result.rowCount === 0) {
            return NextResponse.json({ error: 'Endpoint not found' }, { status: 404 });
        }
        return NextResponse.json(result.rows[0]);
    } catch (error) {
        console.error('Failed to fetch endpoint:', error);
        return NextResponse.json({ error: 'Failed to fetch endpoint' }, { status: 500 });
    }
}

export async function PATCH(
    request: Request,
    context: { params: Promise<{ id: string }> },
) {
    const permissionError = requirePermission(request, 'endpoints:write');
    if (permissionError) return permissionError;

    const organizationID = requireOrganizationID(request);
    if (typeof organizationID !== 'string') return organizationID;

    const { id } = await context.params;
    if (!UUID_REGEX.test(id)) {
        return NextResponse.json({ error: 'Invalid endpoint id format' }, { status: 400 });
    }

    const endpointScope = getRequestEndpointScope(request);
    const actorRole = getRequestAuthRole(request);
    const actorKeyID = getRequestKeyID(request);

    if (endpointScope && endpointScope.length === 0) {
        return NextResponse.json({ error: 'Endpoint not found' }, { status: 404 });
    }

    let body: Record<string, unknown>;
    try {
        const parsed = await request.json();
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
            return NextResponse.json({ error: 'Request body must be a JSON object' }, { status: 400 });
        }
        body = parsed as Record<string, unknown>;
    } catch {
        return NextResponse.json({ error: 'Invalid JSON request body' }, { status: 400 });
    }

    try {
        const existingResult = await pool.query(
            `SELECT id, slug, target_url, is_active, ingress_provider, ingress_signature_header,
                    delivery_circuit_breaker_threshold, delivery_circuit_breaker_open_seconds,
                    ((ingress_hmac_secret IS NOT NULL AND ingress_hmac_secret <> '') OR ingress_hmac_secret_encrypted IS NOT NULL) AS hmac_enabled
             FROM endpoints
             WHERE id = $1::uuid
               AND organization_id = $2::uuid
               AND ($3::text[] IS NULL OR slug = ANY($3::text[]))
             LIMIT 1`,
            [id, organizationID, endpointScope],
        );

        if (existingResult.rowCount === 0) {
            return NextResponse.json({ error: 'Endpoint not found' }, { status: 404 });
        }
        const existing = existingResult.rows[0];
        const setClauses: string[] = [];
        const params: unknown[] = [];
        const changedFields: string[] = [];

        const pushSet = (column: string, value: unknown) => {
            params.push(value);
            setClauses.push(`${column} = $${params.length}`);
        };

        let effectiveTargetURL = String(existing.target_url);
        if ('target_url' in body) {
            if (typeof body.target_url !== 'string' || !body.target_url.trim()) {
                return NextResponse.json({ error: 'target_url must be a non-empty string' }, { status: 400 });
            }
            const nextTarget = body.target_url.trim();
            const ssrf = await validateSSRFSafe(nextTarget);
            if (!ssrf.ok) {
                return NextResponse.json({ error: ssrf.error }, { status: 400 });
            }
            effectiveTargetURL = nextTarget;
            pushSet('target_url', nextTarget);
            changedFields.push('target_url');
        }

        if ('is_active' in body) {
            if (typeof body.is_active !== 'boolean') {
                return NextResponse.json({ error: 'is_active must be a boolean' }, { status: 400 });
            }
            pushSet('is_active', body.is_active);
            changedFields.push('is_active');
        }

        let effectiveProvider = String(existing.ingress_provider || 'generic');
        if ('ingress_provider' in body) {
            const parsedProvider = normalizeIngressProvider(body.ingress_provider);
            if (!parsedProvider) {
                return NextResponse.json(
                    { error: `Invalid ingress_provider. Supported: ${SUPPORTED_PROVIDERS_LIST}` },
                    { status: 400 },
                );
            }
            effectiveProvider = parsedProvider;
            pushSet('ingress_provider', parsedProvider);
            changedFields.push('ingress_provider');
            if (!('ingress_signature_header' in body) && existing.hmac_enabled) {
                pushSet('ingress_signature_header', getProviderPreset(parsedProvider).defaultHeader);
            }
        }

        if ('ingress_dedupe_window_sec' in body) {
            const parsed = parseOptionalInt(
                body.ingress_dedupe_window_sec,
                'ingress_dedupe_window_sec',
                0,
                MAX_DEDUPE_WINDOW_SEC,
            );
            if (parsed.error) return NextResponse.json({ error: parsed.error }, { status: 400 });
            pushSet('ingress_dedupe_window_sec', parsed.value ?? 0);
            changedFields.push('ingress_dedupe_window_sec');
        }

        if ('delivery_filter_rules' in body) {
            const parsed = validateFilterRules(body.delivery_filter_rules);
            if (parsed.error) return NextResponse.json({ error: parsed.error }, { status: 400 });
            pushSet('delivery_filter_rules', parsed.value ? JSON.stringify(parsed.value) : null);
            changedFields.push('delivery_filter_rules');
        }

        if ('delivery_timeout_ms' in body) {
            const parsed = parseOptionalInt(
                body.delivery_timeout_ms,
                'delivery_timeout_ms',
                MIN_DELIVERY_TIMEOUT_MS,
                MAX_DELIVERY_TIMEOUT_MS,
            );
            if (parsed.error) return NextResponse.json({ error: parsed.error }, { status: 400 });
            pushSet('delivery_timeout_ms', parsed.value);
            changedFields.push('delivery_timeout_ms');
        }

        if ('outbound_custom_headers' in body) {
            const parsed = validateOutboundCustomHeaders(body.outbound_custom_headers);
            if (parsed.error) return NextResponse.json({ error: parsed.error }, { status: 400 });
            if (!parsed.headers) {
                pushSet('outbound_custom_headers_encrypted', null);
                pushSet('outbound_custom_headers_nonce', null);
                pushSet('outbound_custom_headers_encryption_version', null);
                pushSet('outbound_custom_header_keys', []);
                changedFields.push('outbound_custom_headers_cleared');
            } else {
                try {
                    const encrypted = encryptEndpointSecret(JSON.stringify(parsed.headers));
                    pushSet('outbound_custom_headers_encrypted', encrypted.ciphertext);
                    pushSet('outbound_custom_headers_nonce', encrypted.nonce);
                    pushSet('outbound_custom_headers_encryption_version', encrypted.version);
                    pushSet('outbound_custom_header_keys', parsed.keys);
                    changedFields.push('outbound_custom_headers');
                } catch (err) {
                    console.error('Failed to encrypt outbound_custom_headers:', err);
                    return NextResponse.json(
                        { error: 'Server misconfigured: HOOKGUARD_ENCRYPTION_KEY is required for outbound_custom_headers' },
                        { status: 500 },
                    );
                }
            }
        }

        if ('ingress_timestamp_tolerance_sec' in body) {
            const parsed = parseOptionalInt(
                body.ingress_timestamp_tolerance_sec,
                'ingress_timestamp_tolerance_sec',
                MIN_TIMESTAMP_TOLERANCE_SEC,
                MAX_TIMESTAMP_TOLERANCE_SEC,
            );
            if (parsed.error) return NextResponse.json({ error: parsed.error }, { status: 400 });
            pushSet('ingress_timestamp_tolerance_sec', parsed.value ?? 300);
            changedFields.push('ingress_timestamp_tolerance_sec');
        }

        if ('ingress_signature_header' in body) {
            if (body.ingress_signature_header === null || body.ingress_signature_header === '') {
                pushSet('ingress_signature_header', null);
            } else if (typeof body.ingress_signature_header === 'string') {
                const header = body.ingress_signature_header.trim();
                if (!SIGNATURE_HEADER_REGEX.test(header)) {
                    return NextResponse.json(
                        { error: 'ingress_signature_header must contain only letters, digits, and hyphen (max 64)' },
                        { status: 400 },
                    );
                }
                pushSet('ingress_signature_header', header);
            } else {
                return NextResponse.json({ error: 'ingress_signature_header must be a string or null' }, { status: 400 });
            }
            changedFields.push('ingress_signature_header');
        }

        if ('ingress_hmac_secret' in body) {
            if (body.ingress_hmac_secret === null || body.ingress_hmac_secret === '') {
                pushSet('ingress_hmac_secret', null);
                pushSet('ingress_hmac_secret_encrypted', null);
                pushSet('ingress_hmac_secret_nonce', null);
                pushSet('ingress_hmac_secret_encryption_version', null);
                pushSet('ingress_hmac_secret_previous_encrypted', null);
                pushSet('ingress_hmac_secret_previous_nonce', null);
                pushSet('ingress_hmac_secret_previous_encryption_version', null);
                pushSet('ingress_hmac_secret_previous_expires_at', null);
                changedFields.push('ingress_hmac_secret_cleared');
            } else if (typeof body.ingress_hmac_secret === 'string') {
                const secret = body.ingress_hmac_secret.trim();
                if (secret.length > MAX_SECRET_BYTES) {
                    return NextResponse.json(
                        { error: `ingress_hmac_secret is too long (max ${MAX_SECRET_BYTES} characters)` },
                        { status: 400 },
                    );
                }
                if (effectiveProvider === 'discord' && !ED25519_HEX_REGEX.test(secret)) {
                    return NextResponse.json(
                        { error: 'Discord provider requires a 64-character hex Ed25519 public key (or 128-char hex keypair)' },
                        { status: 400 },
                    );
                }
                try {
                    const encrypted = encryptEndpointSecret(secret);
                    pushSet('ingress_hmac_secret', null);
                    pushSet('ingress_hmac_secret_encrypted', encrypted.ciphertext);
                    pushSet('ingress_hmac_secret_nonce', encrypted.nonce);
                    pushSet('ingress_hmac_secret_encryption_version', encrypted.version);
                    if (!('ingress_signature_header' in body) && !existing.ingress_signature_header) {
                        pushSet('ingress_signature_header', getProviderPreset(effectiveProvider).defaultHeader);
                    }
                    changedFields.push('ingress_hmac_secret');
                } catch (err) {
                    console.error('Failed to encrypt ingress_hmac_secret:', err);
                    return NextResponse.json(
                        { error: 'Server misconfigured: HOOKGUARD_ENCRYPTION_KEY is required for ingress_hmac_secret' },
                        { status: 500 },
                    );
                }
            } else {
                return NextResponse.json({ error: 'ingress_hmac_secret must be a string or null' }, { status: 400 });
            }
        }

        if ('outbound_signing_secret' in body) {
            if (body.outbound_signing_secret === null || body.outbound_signing_secret === '') {
                pushSet('outbound_signing_secret_encrypted', null);
                pushSet('outbound_signing_secret_nonce', null);
                pushSet('outbound_signing_secret_encryption_version', null);
                changedFields.push('outbound_signing_secret_cleared');
            } else if (typeof body.outbound_signing_secret === 'string') {
                const secret = body.outbound_signing_secret.trim();
                if (secret.length > MAX_SECRET_BYTES) {
                    return NextResponse.json(
                        { error: `outbound_signing_secret is too long (max ${MAX_SECRET_BYTES} characters)` },
                        { status: 400 },
                    );
                }
                try {
                    const encrypted = encryptEndpointSecret(secret);
                    pushSet('outbound_signing_secret_encrypted', encrypted.ciphertext);
                    pushSet('outbound_signing_secret_nonce', encrypted.nonce);
                    pushSet('outbound_signing_secret_encryption_version', encrypted.version);
                    changedFields.push('outbound_signing_secret');
                } catch (err) {
                    console.error('Failed to encrypt outbound_signing_secret:', err);
                    return NextResponse.json(
                        { error: 'Server misconfigured: HOOKGUARD_ENCRYPTION_KEY is required for outbound_signing_secret' },
                        { status: 500 },
                    );
                }
            } else {
                return NextResponse.json({ error: 'outbound_signing_secret must be a string or null' }, { status: 400 });
            }
        }

        if ('ingress_ip_allowlist' in body) {
            const parsed = parseStringList(body.ingress_ip_allowlist, 'ingress_ip_allowlist');
            if (parsed.error) return NextResponse.json({ error: parsed.error }, { status: 400 });
            const ips: string[] = [];
            for (const entry of parsed.items) {
                const normalized = normalizeCIDROrIP(entry);
                if (!normalized) {
                    return NextResponse.json({ error: `Invalid CIDR/IP in ingress_ip_allowlist: ${entry}` }, { status: 400 });
                }
                ips.push(normalized);
            }
            pushSet('ingress_ip_allowlist', ips);
            changedFields.push('ingress_ip_allowlist');
        }

        if ('ingress_content_type_allowlist' in body) {
            const parsed = parseStringList(body.ingress_content_type_allowlist, 'ingress_content_type_allowlist');
            if (parsed.error) return NextResponse.json({ error: parsed.error }, { status: 400 });
            const types: string[] = [];
            for (const entry of parsed.items) {
                const normalized = entry.trim().toLowerCase();
                if (!CONTENT_TYPE_REGEX.test(normalized)) {
                    return NextResponse.json({ error: `Invalid MIME type in ingress_content_type_allowlist: ${entry}` }, { status: 400 });
                }
                types.push(normalized);
            }
            pushSet('ingress_content_type_allowlist', types);
            changedFields.push('ingress_content_type_allowlist');
        }

        if ('ingress_method_allowlist' in body) {
            const parsed = parseStringList(body.ingress_method_allowlist, 'ingress_method_allowlist');
            if (parsed.error) return NextResponse.json({ error: parsed.error }, { status: 400 });
            const methods: string[] = [];
            for (const entry of parsed.items) {
                const normalized = entry.trim().toUpperCase();
                if (!METHOD_REGEX.test(normalized)) {
                    return NextResponse.json({ error: `Invalid HTTP method in ingress_method_allowlist: ${entry}` }, { status: 400 });
                }
                methods.push(normalized);
            }
            pushSet('ingress_method_allowlist', methods);
            changedFields.push('ingress_method_allowlist');
        }

        if ('ingress_max_payload_bytes' in body) {
            const parsed = parseOptionalInt(
                body.ingress_max_payload_bytes,
                'ingress_max_payload_bytes',
                MIN_INGRESS_MAX_PAYLOAD_BYTES,
                MAX_INGRESS_MAX_PAYLOAD_BYTES,
            );
            if (parsed.error) return NextResponse.json({ error: parsed.error }, { status: 400 });
            pushSet('ingress_max_payload_bytes', parsed.value);
            changedFields.push('ingress_max_payload_bytes');
        }

        if ('ingress_rate_limit_rps' in body) {
            const parsed = parseOptionalInt(
                body.ingress_rate_limit_rps,
                'ingress_rate_limit_rps',
                0,
                MAX_INGRESS_RATE_LIMIT_RPS,
            );
            if (parsed.error) return NextResponse.json({ error: parsed.error }, { status: 400 });
            pushSet('ingress_rate_limit_rps', parsed.value);
            changedFields.push('ingress_rate_limit_rps');
        }

        let effectiveCBThreshold = Number(existing.delivery_circuit_breaker_threshold ?? 0);
        if ('delivery_circuit_breaker_threshold' in body) {
            const parsed = parseOptionalInt(
                body.delivery_circuit_breaker_threshold,
                'delivery_circuit_breaker_threshold',
                0,
                MAX_DELIVERY_CIRCUIT_BREAKER_THRESHOLD,
            );
            if (parsed.error) return NextResponse.json({ error: parsed.error }, { status: 400 });
            effectiveCBThreshold = parsed.value ?? 0;
            pushSet('delivery_circuit_breaker_threshold', effectiveCBThreshold);
            changedFields.push('delivery_circuit_breaker_threshold');
        }

        if ('delivery_circuit_breaker_open_seconds' in body) {
            const parsed = parseOptionalInt(
                body.delivery_circuit_breaker_open_seconds,
                'delivery_circuit_breaker_open_seconds',
                MIN_DELIVERY_CIRCUIT_BREAKER_OPEN_SECONDS,
                MAX_DELIVERY_CIRCUIT_BREAKER_OPEN_SECONDS,
            );
            if (parsed.error) return NextResponse.json({ error: parsed.error }, { status: 400 });
            if (parsed.value != null && effectiveCBThreshold <= 0) {
                return NextResponse.json(
                    { error: 'delivery_circuit_breaker_open_seconds requires delivery_circuit_breaker_threshold > 0' },
                    { status: 400 },
                );
            }
            pushSet('delivery_circuit_breaker_open_seconds', parsed.value ?? 60);
            changedFields.push('delivery_circuit_breaker_open_seconds');
        }

        let nextFanoutTargets: string[] | null = null;
        if ('fanout_target_urls' in body) {
            const parsed = parseStringList(body.fanout_target_urls, 'fanout_target_urls');
            if (parsed.error) return NextResponse.json({ error: parsed.error }, { status: 400 });
            if (parsed.items.length > MAX_FANOUT_TARGETS) {
                return NextResponse.json(
                    { error: `fanout_target_urls allows up to ${MAX_FANOUT_TARGETS} entries` },
                    { status: 400 },
                );
            }
            const validated: string[] = [];
            for (const rawURL of parsed.items) {
                if (rawURL === effectiveTargetURL) {
                    return NextResponse.json(
                        { error: 'fanout_target_urls must not duplicate target_url' },
                        { status: 400 },
                    );
                }
                const ssrf = await validateSSRFSafe(rawURL);
                if (!ssrf.ok) {
                    return NextResponse.json(
                        { error: `fanout_target_urls entry rejected: ${ssrf.error}` },
                        { status: 400 },
                    );
                }
                validated.push(rawURL);
            }
            nextFanoutTargets = validated;
            changedFields.push('fanout_target_urls');
        }

        if (setClauses.length === 0 && nextFanoutTargets === null) {
            return NextResponse.json({ error: 'No updatable fields provided' }, { status: 400 });
        }

        const client = await pool.connect();
        try {
            await client.query('BEGIN');
            if (setClauses.length > 0) {
                params.push(id, organizationID);
                await client.query(
                    `UPDATE endpoints
                     SET ${setClauses.join(', ')}
                     WHERE id = $${params.length - 1}::uuid
                       AND organization_id = $${params.length}::uuid`,
                    params,
                );
            }

            if (nextFanoutTargets !== null) {
                await client.query(
                    `UPDATE endpoint_targets SET is_active = FALSE WHERE endpoint_id = $1::uuid`,
                    [id],
                );
                for (const fanoutURL of nextFanoutTargets) {
                    await client.query(
                        `INSERT INTO endpoint_targets (endpoint_id, target_url, is_active)
                         VALUES ($1::uuid, $2, TRUE)
                         ON CONFLICT (endpoint_id, target_url)
                         DO UPDATE SET is_active = TRUE`,
                        [id, fanoutURL],
                    );
                }
            }

            const refreshed = await client.query(
                `${ENDPOINT_SELECT_SQL}
                 WHERE id = $1::uuid
                   AND organization_id = $2::uuid
                 LIMIT 1`,
                [id, organizationID],
            );
            await client.query('COMMIT');

            const updated = refreshed.rows[0];
            await recordAuditEventSafe({
                organizationId: organizationID,
                actorRole,
                actorKeyId: actorKeyID,
                action: 'endpoint.update',
                resourceType: 'endpoint',
                resourceId: id,
                outcome: 'success',
                metadata: {
                    slug: existing.slug,
                    changed_fields: changedFields,
                },
            });

            return NextResponse.json(updated);
        } catch (err) {
            try {
                await client.query('ROLLBACK');
            } catch {
                // ignore rollback failure
            }
            throw err;
        } finally {
            client.release();
        }
    } catch (error) {
        console.error('Failed to update endpoint:', error);
        return NextResponse.json({ error: 'Failed to update endpoint' }, { status: 500 });
    }
}

export async function DELETE(
    request: Request,
    context: { params: Promise<{ id: string }> },
) {
    const permissionError = requirePermission(request, 'endpoints:write');
    if (permissionError) return permissionError;

    const organizationID = requireOrganizationID(request);
    if (typeof organizationID !== 'string') return organizationID;

    const { id } = await context.params;
    if (!UUID_REGEX.test(id)) {
        return NextResponse.json({ error: 'Invalid endpoint id format' }, { status: 400 });
    }

    const endpointScope = getRequestEndpointScope(request);
    const actorRole = getRequestAuthRole(request);
    const actorKeyID = getRequestKeyID(request);

    if (endpointScope != null) {
        await recordAuditEventSafe({
            organizationId: organizationID,
            actorRole,
            actorKeyId: actorKeyID,
            action: 'endpoint.delete',
            resourceType: 'endpoint',
            resourceId: id,
            outcome: 'denied',
            metadata: { reason: 'endpoint_scope_restricted' },
        });
        return NextResponse.json(
            { error: 'Forbidden: scoped key cannot delete endpoints' },
            { status: 403 },
        );
    }

    try {
        const result = await pool.query(
            `DELETE FROM endpoints
             WHERE id = $1::uuid
               AND organization_id = $2::uuid
             RETURNING id::text AS id, slug`,
            [id, organizationID],
        );

        if (result.rowCount === 0) {
            return NextResponse.json({ error: 'Endpoint not found' }, { status: 404 });
        }

        const deleted = result.rows[0];
        await recordAuditEventSafe({
            organizationId: organizationID,
            actorRole,
            actorKeyId: actorKeyID,
            action: 'endpoint.delete',
            resourceType: 'endpoint',
            resourceId: deleted.id,
            outcome: 'success',
            metadata: { slug: deleted.slug },
        });

        return NextResponse.json({ deleted: true, id: deleted.id, slug: deleted.slug });
    } catch (error) {
        console.error('Failed to delete endpoint:', error);
        return NextResponse.json({ error: 'Failed to delete endpoint' }, { status: 500 });
    }
}
