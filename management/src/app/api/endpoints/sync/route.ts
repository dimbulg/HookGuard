import { NextResponse } from 'next/server';
import { isIP } from 'net';
import pool from '@/lib/db';
import { validateSSRFSafe } from '@/lib/ssrf';
import { encryptEndpointSecret } from '@/lib/endpointSecretCrypto';
import { getProviderPreset, INGRESS_PROVIDERS, normalizeIngressProvider } from '@/lib/providers';
import {
    type EndpointFilterRules,
    validateFilterRules,
    validateOutboundCustomHeaders,
} from '@/lib/filterRules';
import {
    getRequestAuthRole,
    getRequestEndpointScope,
    getRequestKeyID,
    requireOrganizationID,
    requirePermission,
} from '@/lib/requestAuth';
import { recordAuditEventSafe } from '@/lib/audit';
import { checkRateLimit } from '@/lib/rateLimit';

const MAX_SYNC_ENDPOINTS = 100;
const MAX_FANOUT_TARGETS = 16;
const MAX_ALLOWLIST_ITEMS = 64;
const MAX_SECRET_BYTES = 512;
const SLUG_REGEX = /^[a-zA-Z0-9_-]{3,32}$/;
const SIGNATURE_HEADER_REGEX = /^[A-Za-z0-9-]{1,64}$/;
const CONTENT_TYPE_REGEX = /^[a-z0-9!#$&^_.+-]+\/([a-z0-9!#$&^_.+-]+|\*)$/i;
const METHOD_REGEX = /^[A-Z]{1,16}$/;
const ED25519_HEX_REGEX = /^(?:0x)?(?:[0-9a-fA-F]{64}|[0-9a-fA-F]{128})$/;
const SUPPORTED_PROVIDERS = INGRESS_PROVIDERS.map((p) => p.id).join(', ');

type NormalizedSyncEndpoint = {
    slug: string;
    target_url: string;
    fanout_target_urls: string[];
    is_active: boolean;
    ingress_provider: string;
    ingress_signature_header: string | null;
    ingress_timestamp_tolerance_sec: number;
    ingress_dedupe_window_sec: number;
    delivery_filter_rules: EndpointFilterRules | null;
    delivery_timeout_ms: number | null;
    ingress_ip_allowlist: string[];
    ingress_content_type_allowlist: string[];
    ingress_method_allowlist: string[];
    ingress_max_payload_bytes: number | null;
    ingress_rate_limit_rps: number | null;
    delivery_circuit_breaker_threshold: number;
    delivery_circuit_breaker_open_seconds: number;
    ingress_hmac_secret?: string | null;
    outbound_signing_secret?: string | null;
    outbound_custom_headers?: Record<string, string> | null;
    outbound_custom_header_keys?: string[];
};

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

function parseIntInRange(
    raw: unknown,
    field: string,
    min: number,
    max: number,
    fallback: number | null,
): { value: number | null; error?: string } {
    if (raw === undefined || raw === null || raw === '') {
        return { value: fallback };
    }
    if (typeof raw !== 'number' || !Number.isFinite(raw) || !Number.isInteger(raw)) {
        return { value: null, error: `${field} must be an integer` };
    }
    const n = Math.trunc(raw);
    if (n < min || n > max) {
        return { value: null, error: `${field} must be between ${min} and ${max}` };
    }
    return { value: n };
}

function parseStringArray(raw: unknown, field: string): { items: string[]; error?: string } {
    if (raw === undefined || raw === null) return { items: [] };
    if (!Array.isArray(raw)) return { items: [], error: `${field} must be an array of strings` };
    const out: string[] = [];
    const seen = new Set<string>();
    for (const entry of raw) {
        if (typeof entry !== 'string') return { items: [], error: `${field} must contain only strings` };
        const trimmed = entry.trim();
        if (!trimmed || seen.has(trimmed)) continue;
        seen.add(trimmed);
        out.push(trimmed);
    }
    if (out.length > MAX_ALLOWLIST_ITEMS) {
        return { items: [], error: `${field} allows up to ${MAX_ALLOWLIST_ITEMS} entries` };
    }
    return { items: out };
}

function sameStringArray(a: string[], b: string[]): boolean {
    if (a.length !== b.length) return false;
    return a.every((v, i) => v === b[i]);
}

export async function POST(request: Request) {
    const permissionError = requirePermission(request, 'endpoints:write');
    if (permissionError) return permissionError;

    const organizationID = requireOrganizationID(request);
    if (typeof organizationID !== 'string') return organizationID;

    const endpointScope = getRequestEndpointScope(request);
    const actorRole = getRequestAuthRole(request);
    const actorKeyID = getRequestKeyID(request);

    if (endpointScope != null) {
        return NextResponse.json(
            { error: 'Forbidden: scoped key cannot run GitOps endpoint sync' },
            { status: 403 },
        );
    }

    const allowed = await checkRateLimit(`management:endpoint-sync:${organizationID}`, 30, 60_000);
    if (!allowed) {
        return NextResponse.json(
            { error: 'Too many endpoint sync requests' },
            { status: 429, headers: { 'Retry-After': '60' } },
        );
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

    if (body.version !== undefined && body.version !== 'hookguard/v1') {
        return NextResponse.json(
            { error: 'Unsupported manifest version (expected "hookguard/v1")' },
            { status: 400 },
        );
    }
    const dryRun = Boolean(body.dry_run);
    if (!Array.isArray(body.endpoints) || body.endpoints.length === 0) {
        return NextResponse.json(
            { error: 'endpoints must be a non-empty array' },
            { status: 400 },
        );
    }
    if (body.endpoints.length > MAX_SYNC_ENDPOINTS) {
        return NextResponse.json(
            { error: `endpoints allows at most ${MAX_SYNC_ENDPOINTS} entries per sync` },
            { status: 400 },
        );
    }

    const normalizedList: NormalizedSyncEndpoint[] = [];
    const seenSlugs = new Set<string>();

    for (let idx = 0; idx < body.endpoints.length; idx += 1) {
        const raw = body.endpoints[idx];
        if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
            return NextResponse.json({ error: `endpoints[${idx}] must be an object` }, { status: 400 });
        }
        const item = raw as Record<string, unknown>;
        const slug = typeof item.slug === 'string' ? item.slug.trim() : '';
        if (!SLUG_REGEX.test(slug)) {
            return NextResponse.json(
                { error: `endpoints[${idx}].slug must be 3-32 chars matching [a-zA-Z0-9_-]` },
                { status: 400 },
            );
        }
        if (seenSlugs.has(slug)) {
            return NextResponse.json(
                { error: `Duplicate slug "${slug}" in sync manifest` },
                { status: 400 },
            );
        }
        seenSlugs.add(slug);

        const targetURL = typeof item.target_url === 'string' ? item.target_url.trim() : '';
        if (!targetURL) {
            return NextResponse.json({ error: `endpoints[${idx}].target_url is required` }, { status: 400 });
        }
        const ssrf = await validateSSRFSafe(targetURL);
        if (!ssrf.ok) {
            return NextResponse.json(
                { error: `endpoints[${idx}].target_url rejected: ${ssrf.error}` },
                { status: 400 },
            );
        }

        const fanoutParsed = parseStringArray(item.fanout_target_urls, `endpoints[${idx}].fanout_target_urls`);
        if (fanoutParsed.error) return NextResponse.json({ error: fanoutParsed.error }, { status: 400 });
        if (fanoutParsed.items.length > MAX_FANOUT_TARGETS) {
            return NextResponse.json(
                { error: `endpoints[${idx}].fanout_target_urls allows at most ${MAX_FANOUT_TARGETS} entries` },
                { status: 400 },
            );
        }
        for (const fUrl of fanoutParsed.items) {
            if (fUrl === targetURL) {
                return NextResponse.json(
                    { error: `endpoints[${idx}].fanout_target_urls must not duplicate target_url` },
                    { status: 400 },
                );
            }
            const fSsrf = await validateSSRFSafe(fUrl);
            if (!fSsrf.ok) {
                return NextResponse.json(
                    { error: `endpoints[${idx}].fanout_target_urls entry rejected: ${fSsrf.error}` },
                    { status: 400 },
                );
            }
        }

        const provider = normalizeIngressProvider(item.ingress_provider);
        if (!provider) {
            return NextResponse.json(
                { error: `endpoints[${idx}].ingress_provider invalid. Supported: ${SUPPORTED_PROVIDERS}` },
                { status: 400 },
            );
        }

        const tol = parseIntInRange(item.ingress_timestamp_tolerance_sec, `endpoints[${idx}].ingress_timestamp_tolerance_sec`, 5, 86_400, 300);
        if (tol.error) return NextResponse.json({ error: tol.error }, { status: 400 });

        const dedupe = parseIntInRange(item.ingress_dedupe_window_sec, `endpoints[${idx}].ingress_dedupe_window_sec`, 0, 86_400, 0);
        if (dedupe.error) return NextResponse.json({ error: dedupe.error }, { status: 400 });

        const filterRules = validateFilterRules(item.delivery_filter_rules);
        if (filterRules.error) return NextResponse.json({ error: `endpoints[${idx}]: ${filterRules.error}` }, { status: 400 });

        const timeoutMs = parseIntInRange(item.delivery_timeout_ms, `endpoints[${idx}].delivery_timeout_ms`, 500, 30_000, null);
        if (timeoutMs.error) return NextResponse.json({ error: timeoutMs.error }, { status: 400 });

        const maxBytes = parseIntInRange(item.ingress_max_payload_bytes, `endpoints[${idx}].ingress_max_payload_bytes`, 256, 10 * 1024 * 1024, null);
        if (maxBytes.error) return NextResponse.json({ error: maxBytes.error }, { status: 400 });

        const rps = parseIntInRange(item.ingress_rate_limit_rps, `endpoints[${idx}].ingress_rate_limit_rps`, 0, 100_000, null);
        if (rps.error) return NextResponse.json({ error: rps.error }, { status: 400 });

        const cbThreshold = parseIntInRange(item.delivery_circuit_breaker_threshold, `endpoints[${idx}].delivery_circuit_breaker_threshold`, 0, 10_000, 0);
        if (cbThreshold.error) return NextResponse.json({ error: cbThreshold.error }, { status: 400 });

        const cbOpen = parseIntInRange(item.delivery_circuit_breaker_open_seconds, `endpoints[${idx}].delivery_circuit_breaker_open_seconds`, 1, 86_400, 60);
        if (cbOpen.error) return NextResponse.json({ error: cbOpen.error }, { status: 400 });

        const ipListRaw = parseStringArray(item.ingress_ip_allowlist, `endpoints[${idx}].ingress_ip_allowlist`);
        if (ipListRaw.error) return NextResponse.json({ error: ipListRaw.error }, { status: 400 });
        const ipList: string[] = [];
        for (const ipEntry of ipListRaw.items) {
            const norm = normalizeCIDROrIP(ipEntry);
            if (!norm) {
                return NextResponse.json({ error: `endpoints[${idx}]: invalid CIDR/IP ${ipEntry}` }, { status: 400 });
            }
            ipList.push(norm);
        }

        const ctListRaw = parseStringArray(item.ingress_content_type_allowlist, `endpoints[${idx}].ingress_content_type_allowlist`);
        if (ctListRaw.error) return NextResponse.json({ error: ctListRaw.error }, { status: 400 });
        const ctList: string[] = [];
        for (const ct of ctListRaw.items) {
            const norm = ct.toLowerCase();
            if (!CONTENT_TYPE_REGEX.test(norm)) {
                return NextResponse.json({ error: `endpoints[${idx}]: invalid MIME type ${ct}` }, { status: 400 });
            }
            ctList.push(norm);
        }

        const methodListRaw = parseStringArray(item.ingress_method_allowlist, `endpoints[${idx}].ingress_method_allowlist`);
        if (methodListRaw.error) return NextResponse.json({ error: methodListRaw.error }, { status: 400 });
        const methodList: string[] = [];
        for (const m of methodListRaw.items) {
            const norm = m.toUpperCase();
            if (!METHOD_REGEX.test(norm)) {
                return NextResponse.json({ error: `endpoints[${idx}]: invalid HTTP method ${m}` }, { status: 400 });
            }
            methodList.push(norm);
        }

        let sigHeader: string | null = null;
        if (typeof item.ingress_signature_header === 'string' && item.ingress_signature_header.trim()) {
            const h = item.ingress_signature_header.trim();
            if (!SIGNATURE_HEADER_REGEX.test(h)) {
                return NextResponse.json({ error: `endpoints[${idx}]: invalid ingress_signature_header` }, { status: 400 });
            }
            sigHeader = h;
        }

        const spec: NormalizedSyncEndpoint = {
            slug,
            target_url: targetURL,
            fanout_target_urls: fanoutParsed.items,
            is_active: item.is_active === undefined ? true : Boolean(item.is_active),
            ingress_provider: provider,
            ingress_signature_header: sigHeader,
            ingress_timestamp_tolerance_sec: tol.value ?? 300,
            ingress_dedupe_window_sec: dedupe.value ?? 0,
            delivery_filter_rules: filterRules.value,
            delivery_timeout_ms: timeoutMs.value,
            ingress_ip_allowlist: ipList,
            ingress_content_type_allowlist: ctList,
            ingress_method_allowlist: methodList,
            ingress_max_payload_bytes: maxBytes.value,
            ingress_rate_limit_rps: rps.value,
            delivery_circuit_breaker_threshold: cbThreshold.value ?? 0,
            delivery_circuit_breaker_open_seconds: cbOpen.value ?? 60,
        };

        if ('ingress_hmac_secret' in item) {
            if (item.ingress_hmac_secret === null || item.ingress_hmac_secret === '') {
                spec.ingress_hmac_secret = null;
            } else if (typeof item.ingress_hmac_secret === 'string') {
                const sec = item.ingress_hmac_secret.trim();
                if (sec.length > MAX_SECRET_BYTES) {
                    return NextResponse.json({ error: `endpoints[${idx}].ingress_hmac_secret too long` }, { status: 400 });
                }
                if (provider === 'discord' && !ED25519_HEX_REGEX.test(sec)) {
                    return NextResponse.json(
                        { error: `endpoints[${idx}]: Discord provider requires 64-char or 128-char hex Ed25519 key` },
                        { status: 400 },
                    );
                }
                spec.ingress_hmac_secret = sec;
                if (!spec.ingress_signature_header) {
                    spec.ingress_signature_header = getProviderPreset(provider).defaultHeader;
                }
            } else {
                return NextResponse.json({ error: `endpoints[${idx}].ingress_hmac_secret must be string or null` }, { status: 400 });
            }
        }

        if ('outbound_signing_secret' in item) {
            if (item.outbound_signing_secret === null || item.outbound_signing_secret === '') {
                spec.outbound_signing_secret = null;
            } else if (typeof item.outbound_signing_secret === 'string') {
                const sec = item.outbound_signing_secret.trim();
                if (sec.length > MAX_SECRET_BYTES) {
                    return NextResponse.json({ error: `endpoints[${idx}].outbound_signing_secret too long` }, { status: 400 });
                }
                spec.outbound_signing_secret = sec;
            } else {
                return NextResponse.json({ error: `endpoints[${idx}].outbound_signing_secret must be string or null` }, { status: 400 });
            }
        }

        if ('outbound_custom_headers' in item) {
            const parsedHeaders = validateOutboundCustomHeaders(item.outbound_custom_headers);
            if (parsedHeaders.error) {
                return NextResponse.json({ error: `endpoints[${idx}]: ${parsedHeaders.error}` }, { status: 400 });
            }
            spec.outbound_custom_headers = parsedHeaders.headers;
            spec.outbound_custom_header_keys = parsedHeaders.keys;
        }

        normalizedList.push(spec);
    }

    const slugs = normalizedList.map((e) => e.slug);
    const client = await pool.connect();
    try {
        await client.query('BEGIN');

        const existingRes = await client.query(
            `
            SELECT
                id::text,
                organization_id::text,
                slug,
                target_url,
                is_active,
                COALESCE(ingress_provider, 'generic') AS ingress_provider,
                ingress_signature_header,
                COALESCE(ingress_timestamp_tolerance_sec, 300) AS ingress_timestamp_tolerance_sec,
                COALESCE(ingress_dedupe_window_sec, 0) AS ingress_dedupe_window_sec,
                delivery_filter_rules,
                delivery_timeout_ms,
                COALESCE(ingress_ip_allowlist, ARRAY[]::TEXT[]) AS ingress_ip_allowlist,
                COALESCE(ingress_content_type_allowlist, ARRAY[]::TEXT[]) AS ingress_content_type_allowlist,
                COALESCE(ingress_method_allowlist, ARRAY[]::TEXT[]) AS ingress_method_allowlist,
                ingress_max_payload_bytes,
                ingress_rate_limit_rps,
                delivery_circuit_breaker_threshold,
                delivery_circuit_breaker_open_seconds,
                COALESCE(
                    (
                        SELECT ARRAY_AGG(et.target_url ORDER BY et.created_at ASC, et.id ASC)
                        FROM endpoint_targets et
                        WHERE et.endpoint_id = endpoints.id AND et.is_active = TRUE
                    ),
                    ARRAY[]::TEXT[]
                ) AS fanout_target_urls
            FROM endpoints
            WHERE slug = ANY($1::text[])
            `,
            [slugs],
        );

        const existingBySlug = new Map<string, Record<string, unknown>>();
        for (const row of existingRes.rows) {
            if (String(row.organization_id) !== organizationID) {
                await client.query('ROLLBACK');
                return NextResponse.json(
                    { error: `Slug "${row.slug}" is already claimed by another organization` },
                    { status: 409 },
                );
            }
            existingBySlug.set(String(row.slug), row);
        }

        const changes: Array<{ slug: string; action: 'create' | 'update' | 'unchanged'; id?: string }> = [];
        let created = 0;
        let updated = 0;
        let unchanged = 0;

        for (const spec of normalizedList) {
            const cur = existingBySlug.get(spec.slug);
            if (!cur) {
                created += 1;
                if (dryRun) {
                    changes.push({ slug: spec.slug, action: 'create' });
                    continue;
                }

                let hmacEnc: Buffer | null = null;
                let hmacNonce: Buffer | null = null;
                let hmacVer: string | null = null;
                if (spec.ingress_hmac_secret) {
                    const enc = encryptEndpointSecret(spec.ingress_hmac_secret);
                    hmacEnc = enc.ciphertext;
                    hmacNonce = enc.nonce;
                    hmacVer = enc.version;
                }
                let outEnc: Buffer | null = null;
                let outNonce: Buffer | null = null;
                let outVer: string | null = null;
                if (spec.outbound_signing_secret) {
                    const enc = encryptEndpointSecret(spec.outbound_signing_secret);
                    outEnc = enc.ciphertext;
                    outNonce = enc.nonce;
                    outVer = enc.version;
                }
                let hdrEnc: Buffer | null = null;
                let hdrNonce: Buffer | null = null;
                let hdrVer: string | null = null;
                let hdrKeys: string[] = [];
                if (spec.outbound_custom_headers) {
                    const enc = encryptEndpointSecret(JSON.stringify(spec.outbound_custom_headers));
                    hdrEnc = enc.ciphertext;
                    hdrNonce = enc.nonce;
                    hdrVer = enc.version;
                    hdrKeys = spec.outbound_custom_header_keys ?? [];
                }

                const ins = await client.query<{ id: string }>(
                    `
                    INSERT INTO endpoints (
                        user_id, organization_id, slug, target_url, is_active,
                        ingress_provider, ingress_signature_header, ingress_timestamp_tolerance_sec,
                        ingress_dedupe_window_sec, delivery_filter_rules, delivery_timeout_ms,
                        ingress_hmac_secret_encrypted, ingress_hmac_secret_nonce, ingress_hmac_secret_encryption_version,
                        outbound_signing_secret_encrypted, outbound_signing_secret_nonce, outbound_signing_secret_encryption_version,
                        outbound_custom_headers_encrypted, outbound_custom_headers_nonce, outbound_custom_headers_encryption_version, outbound_custom_header_keys,
                        ingress_ip_allowlist, ingress_content_type_allowlist, ingress_method_allowlist,
                        ingress_max_payload_bytes, ingress_rate_limit_rps,
                        delivery_circuit_breaker_threshold, delivery_circuit_breaker_open_seconds
                    )
                    VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25,$26,$27,$28)
                    RETURNING id::text AS id
                    `,
                    [
                        organizationID, organizationID, spec.slug, spec.target_url, spec.is_active,
                        spec.ingress_provider, spec.ingress_signature_header, spec.ingress_timestamp_tolerance_sec,
                        spec.ingress_dedupe_window_sec,
                        spec.delivery_filter_rules ? JSON.stringify(spec.delivery_filter_rules) : null,
                        spec.delivery_timeout_ms,
                        hmacEnc, hmacNonce, hmacVer,
                        outEnc, outNonce, outVer,
                        hdrEnc, hdrNonce, hdrVer, hdrKeys,
                        spec.ingress_ip_allowlist, spec.ingress_content_type_allowlist, spec.ingress_method_allowlist,
                        spec.ingress_max_payload_bytes, spec.ingress_rate_limit_rps,
                        spec.delivery_circuit_breaker_threshold, spec.delivery_circuit_breaker_open_seconds,
                    ],
                );
                const newId = ins.rows[0]?.id;
                for (const fanoutURL of spec.fanout_target_urls) {
                    await client.query(
                        `INSERT INTO endpoint_targets (endpoint_id, target_url, is_active) VALUES ($1::uuid, $2, TRUE) ON CONFLICT (endpoint_id, target_url) DO NOTHING`,
                        [newId, fanoutURL],
                    );
                }
                changes.push({ slug: spec.slug, action: 'create', id: newId });
                continue;
            }

            const existingFilterJSON = JSON.stringify(cur.delivery_filter_rules ?? null);
            const nextFilterJSON = JSON.stringify(spec.delivery_filter_rules ?? null);
            const hasSecretMutation =
                spec.ingress_hmac_secret !== undefined ||
                spec.outbound_signing_secret !== undefined ||
                spec.outbound_custom_headers !== undefined;

            const isUnchanged =
                !hasSecretMutation &&
                String(cur.target_url) === spec.target_url &&
                Boolean(cur.is_active) === spec.is_active &&
                String(cur.ingress_provider) === spec.ingress_provider &&
                (cur.ingress_signature_header ?? null) === spec.ingress_signature_header &&
                Number(cur.ingress_timestamp_tolerance_sec ?? 300) === spec.ingress_timestamp_tolerance_sec &&
                Number(cur.ingress_dedupe_window_sec ?? 0) === spec.ingress_dedupe_window_sec &&
                existingFilterJSON === nextFilterJSON &&
                (cur.delivery_timeout_ms ?? null) === spec.delivery_timeout_ms &&
                sameStringArray((cur.ingress_ip_allowlist as string[]) ?? [], spec.ingress_ip_allowlist) &&
                sameStringArray((cur.ingress_content_type_allowlist as string[]) ?? [], spec.ingress_content_type_allowlist) &&
                sameStringArray((cur.ingress_method_allowlist as string[]) ?? [], spec.ingress_method_allowlist) &&
                (cur.ingress_max_payload_bytes ?? null) === spec.ingress_max_payload_bytes &&
                (cur.ingress_rate_limit_rps ?? null) === spec.ingress_rate_limit_rps &&
                Number(cur.delivery_circuit_breaker_threshold ?? 0) === spec.delivery_circuit_breaker_threshold &&
                Number(cur.delivery_circuit_breaker_open_seconds ?? 60) === spec.delivery_circuit_breaker_open_seconds &&
                sameStringArray((cur.fanout_target_urls as string[]) ?? [], spec.fanout_target_urls);

            if (isUnchanged) {
                unchanged += 1;
                changes.push({ slug: spec.slug, action: 'unchanged', id: String(cur.id) });
                continue;
            }

            updated += 1;
            if (dryRun) {
                changes.push({ slug: spec.slug, action: 'update', id: String(cur.id) });
                continue;
            }

            const sets: string[] = [];
            const vals: unknown[] = [];
            const addSet = (col: string, val: unknown) => {
                vals.push(val);
                sets.push(`${col} = $${vals.length}`);
            };
            addSet('target_url', spec.target_url);
            addSet('is_active', spec.is_active);
            addSet('ingress_provider', spec.ingress_provider);
            addSet('ingress_signature_header', spec.ingress_signature_header);
            addSet('ingress_timestamp_tolerance_sec', spec.ingress_timestamp_tolerance_sec);
            addSet('ingress_dedupe_window_sec', spec.ingress_dedupe_window_sec);
            addSet('delivery_filter_rules', spec.delivery_filter_rules ? JSON.stringify(spec.delivery_filter_rules) : null);
            addSet('delivery_timeout_ms', spec.delivery_timeout_ms);
            addSet('ingress_ip_allowlist', spec.ingress_ip_allowlist);
            addSet('ingress_content_type_allowlist', spec.ingress_content_type_allowlist);
            addSet('ingress_method_allowlist', spec.ingress_method_allowlist);
            addSet('ingress_max_payload_bytes', spec.ingress_max_payload_bytes);
            addSet('ingress_rate_limit_rps', spec.ingress_rate_limit_rps);
            addSet('delivery_circuit_breaker_threshold', spec.delivery_circuit_breaker_threshold);
            addSet('delivery_circuit_breaker_open_seconds', spec.delivery_circuit_breaker_open_seconds);

            if (spec.ingress_hmac_secret !== undefined) {
                if (!spec.ingress_hmac_secret) {
                    addSet('ingress_hmac_secret', null);
                    addSet('ingress_hmac_secret_encrypted', null);
                    addSet('ingress_hmac_secret_nonce', null);
                    addSet('ingress_hmac_secret_encryption_version', null);
                } else {
                    const enc = encryptEndpointSecret(spec.ingress_hmac_secret);
                    addSet('ingress_hmac_secret', null);
                    addSet('ingress_hmac_secret_encrypted', enc.ciphertext);
                    addSet('ingress_hmac_secret_nonce', enc.nonce);
                    addSet('ingress_hmac_secret_encryption_version', enc.version);
                }
            }
            if (spec.outbound_signing_secret !== undefined) {
                if (!spec.outbound_signing_secret) {
                    addSet('outbound_signing_secret_encrypted', null);
                    addSet('outbound_signing_secret_nonce', null);
                    addSet('outbound_signing_secret_encryption_version', null);
                } else {
                    const enc = encryptEndpointSecret(spec.outbound_signing_secret);
                    addSet('outbound_signing_secret_encrypted', enc.ciphertext);
                    addSet('outbound_signing_secret_nonce', enc.nonce);
                    addSet('outbound_signing_secret_encryption_version', enc.version);
                }
            }
            if (spec.outbound_custom_headers !== undefined) {
                if (!spec.outbound_custom_headers) {
                    addSet('outbound_custom_headers_encrypted', null);
                    addSet('outbound_custom_headers_nonce', null);
                    addSet('outbound_custom_headers_encryption_version', null);
                    addSet('outbound_custom_header_keys', []);
                } else {
                    const enc = encryptEndpointSecret(JSON.stringify(spec.outbound_custom_headers));
                    addSet('outbound_custom_headers_encrypted', enc.ciphertext);
                    addSet('outbound_custom_headers_nonce', enc.nonce);
                    addSet('outbound_custom_headers_encryption_version', enc.version);
                    addSet('outbound_custom_header_keys', spec.outbound_custom_header_keys ?? []);
                }
            }

            vals.push(String(cur.id), organizationID);
            await client.query(
                `UPDATE endpoints SET ${sets.join(', ')} WHERE id = $${vals.length - 1}::uuid AND organization_id = $${vals.length}::uuid`,
                vals,
            );
            await client.query(`UPDATE endpoint_targets SET is_active = FALSE WHERE endpoint_id = $1::uuid`, [String(cur.id)]);
            for (const fanoutURL of spec.fanout_target_urls) {
                await client.query(
                    `INSERT INTO endpoint_targets (endpoint_id, target_url, is_active) VALUES ($1::uuid, $2, TRUE) ON CONFLICT (endpoint_id, target_url) DO UPDATE SET is_active = TRUE`,
                    [String(cur.id), fanoutURL],
                );
            }
            changes.push({ slug: spec.slug, action: 'update', id: String(cur.id) });
        }

        if (dryRun) {
            await client.query('ROLLBACK');
        } else {
            await client.query('COMMIT');
            await recordAuditEventSafe({
                organizationId: organizationID,
                actorRole,
                actorKeyId: actorKeyID,
                action: 'endpoints.gitops_sync',
                resourceType: 'endpoint',
                outcome: 'success',
                metadata: {
                    created,
                    updated,
                    unchanged,
                    total: normalizedList.length,
                },
            });
        }

        return NextResponse.json({
            version: 'hookguard/v1',
            dry_run: dryRun,
            summary: { created, updated, unchanged },
            changes,
        });
    } catch (error) {
        try {
            await client.query('ROLLBACK');
        } catch {
            // ignore rollback error
        }
        console.error('Failed to sync endpoints:', error);
        return NextResponse.json({ error: 'Failed to sync endpoints' }, { status: 500 });
    } finally {
        client.release();
    }
}
