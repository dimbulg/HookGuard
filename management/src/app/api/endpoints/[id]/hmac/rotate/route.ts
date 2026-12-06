import { NextResponse } from 'next/server';
import pool from '@/lib/db';
import { encryptEndpointSecret } from '@/lib/endpointSecretCrypto';
import { recordAuditEventSafe } from '@/lib/audit';
import {
    getRequestAuthRole,
    getRequestEndpointScope,
    getRequestKeyID,
    requireOrganizationID,
    requirePermission,
} from '@/lib/requestAuth';

const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const SIGNATURE_HEADER_REGEX = /^[A-Za-z0-9-]{1,64}$/;
const DEFAULT_SIGNATURE_HEADER = 'X-HookGuard-Signature-256';
const MAX_SECRET_BYTES = 512;
const MAX_GRACE_SECONDS = 7 * 24 * 60 * 60; // 7 days
const DEFAULT_GRACE_SECONDS = clampGraceSeconds(
    Number(process.env.MANAGEMENT_HMAC_ROTATION_DEFAULT_GRACE_SECONDS ?? 3600),
);

type RotateBody = {
    new_ingress_hmac_secret?: unknown;
    grace_period_seconds?: unknown;
    ingress_signature_header?: unknown;
};

type EndpointRow = {
    id: string;
    slug: string;
    ingress_hmac_secret: string | null;
    ingress_hmac_secret_encrypted: Buffer | null;
    ingress_hmac_secret_nonce: Buffer | null;
    ingress_hmac_secret_encryption_version: string | null;
    ingress_signature_header: string | null;
};

function clampGraceSeconds(value: number): number {
    if (!Number.isFinite(value)) {
        return 3600;
    }
    const normalized = Math.trunc(value);
    if (normalized < 0) {
        return 0;
    }
    if (normalized > MAX_GRACE_SECONDS) {
        return MAX_GRACE_SECONDS;
    }
    return normalized;
}

function parseGraceSeconds(value: unknown): { value: number; error?: string } {
    if (value == null || value === '') {
        return { value: DEFAULT_GRACE_SECONDS };
    }
    if (typeof value !== 'number' || !Number.isFinite(value) || !Number.isInteger(value)) {
        return { value: DEFAULT_GRACE_SECONDS, error: 'grace_period_seconds must be an integer' };
    }
    const normalized = Math.trunc(value);
    if (normalized < 0 || normalized > MAX_GRACE_SECONDS) {
        return { value: DEFAULT_GRACE_SECONDS, error: `grace_period_seconds must be between 0 and ${MAX_GRACE_SECONDS}` };
    }
    return { value: normalized };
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

export async function POST(
    request: Request,
    { params }: { params: Promise<{ id: string }> },
) {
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
    const resolvedParams = await params;
    const endpointID = resolvedParams.id;

    if (endpointScope && endpointScope.length === 0) {
        await recordAuditEventSafe({
            organizationId: organizationID,
            actorRole,
            actorKeyId: actorKeyID,
            action: 'endpoint.hmac_rotate',
            resourceType: 'endpoint',
            resourceId: endpointID,
            outcome: 'denied',
            metadata: {
                reason: 'endpoint_scope_empty',
                client_ip: clientIP,
            },
        });
        return NextResponse.json({ error: 'Endpoint not found' }, { status: 404 });
    }

    if (!UUID_REGEX.test(endpointID)) {
        await recordAuditEventSafe({
            organizationId: organizationID,
            actorRole,
            actorKeyId: actorKeyID,
            action: 'endpoint.hmac_rotate',
            resourceType: 'endpoint',
            resourceId: endpointID,
            outcome: 'denied',
            metadata: {
                reason: 'invalid_endpoint_id',
                client_ip: clientIP,
            },
        });
        return NextResponse.json({ error: 'Invalid endpoint ID format' }, { status: 400 });
    }

    let body: RotateBody;
    try {
        body = (await request.json()) as RotateBody;
    } catch {
        return NextResponse.json({ error: 'Request body must be valid JSON' }, { status: 400 });
    }

    const newSecret = typeof body.new_ingress_hmac_secret === 'string'
        ? body.new_ingress_hmac_secret.trim()
        : '';
    if (!newSecret) {
        return NextResponse.json({ error: 'new_ingress_hmac_secret is required' }, { status: 400 });
    }
    if (newSecret.length > MAX_SECRET_BYTES) {
        return NextResponse.json(
            { error: `new_ingress_hmac_secret is too long (max ${MAX_SECRET_BYTES} characters)` },
            { status: 400 },
        );
    }

    const signatureHeaderRaw = typeof body.ingress_signature_header === 'string'
        ? body.ingress_signature_header.trim()
        : '';
    if (body.ingress_signature_header != null && typeof body.ingress_signature_header !== 'string') {
        return NextResponse.json({ error: 'ingress_signature_header must be a string' }, { status: 400 });
    }
    if (signatureHeaderRaw && !SIGNATURE_HEADER_REGEX.test(signatureHeaderRaw)) {
        return NextResponse.json(
            { error: 'ingress_signature_header must contain only letters, digits, and hyphen (max 64)' },
            { status: 400 },
        );
    }

    const parsedGrace = parseGraceSeconds(body.grace_period_seconds);
    if (parsedGrace.error) {
        return NextResponse.json({ error: parsedGrace.error }, { status: 400 });
    }
    const graceSeconds = parsedGrace.value;

    const client = await pool.connect();
    try {
        await client.query('BEGIN');

        const endpointResult = await client.query<EndpointRow>(
            `
            SELECT
                id::text,
                slug,
                ingress_hmac_secret,
                ingress_hmac_secret_encrypted,
                ingress_hmac_secret_nonce,
                ingress_hmac_secret_encryption_version,
                ingress_signature_header
            FROM endpoints
            WHERE id = $1::uuid
              AND organization_id = $2::uuid
              AND ($3::text[] IS NULL OR slug = ANY($3::text[]))
            FOR UPDATE
            `,
            [endpointID, organizationID, endpointScope],
        );

        if (endpointResult.rowCount === 0) {
            await client.query('ROLLBACK');
            await recordAuditEventSafe({
                organizationId: organizationID,
                actorRole,
                actorKeyId: actorKeyID,
                action: 'endpoint.hmac_rotate',
                resourceType: 'endpoint',
                resourceId: endpointID,
                outcome: 'denied',
                metadata: {
                    reason: 'endpoint_not_found',
                    client_ip: clientIP,
                },
            });
            return NextResponse.json({ error: 'Endpoint not found' }, { status: 404 });
        }

        const endpoint = endpointResult.rows[0];
        const resolvedSignatureHeader = signatureHeaderRaw
            || endpoint.ingress_signature_header?.trim()
            || DEFAULT_SIGNATURE_HEADER;

        const encryptedNew = encryptEndpointSecret(newSecret);

        let previousEncrypted: Buffer | null = null;
        let previousNonce: Buffer | null = null;
        let previousVersion: string | null = null;
        let previousWasPresent = false;

        const currentEncrypted = endpoint.ingress_hmac_secret_encrypted;
        const currentNonce = endpoint.ingress_hmac_secret_nonce;
        const currentVersion = endpoint.ingress_hmac_secret_encryption_version?.trim() || null;
        const currentPlaintext = endpoint.ingress_hmac_secret?.trim() || '';

        if (currentEncrypted && currentNonce && currentVersion) {
            previousEncrypted = currentEncrypted;
            previousNonce = currentNonce;
            previousVersion = currentVersion;
            previousWasPresent = true;
        } else if (currentPlaintext) {
            const encryptedPrevious = encryptEndpointSecret(currentPlaintext);
            previousEncrypted = encryptedPrevious.ciphertext;
            previousNonce = encryptedPrevious.nonce;
            previousVersion = encryptedPrevious.version;
            previousWasPresent = true;
        }

        let previousExpiresAt: Date | null = null;
        if (previousWasPresent && graceSeconds > 0) {
            previousExpiresAt = new Date(Date.now() + graceSeconds * 1000);
        } else {
            previousEncrypted = null;
            previousNonce = null;
            previousVersion = null;
        }

        const updated = await client.query(
            `
            UPDATE endpoints
            SET ingress_hmac_secret = NULL,
                ingress_hmac_secret_encrypted = $4,
                ingress_hmac_secret_nonce = $5,
                ingress_hmac_secret_encryption_version = $6,
                ingress_hmac_secret_previous_encrypted = $7,
                ingress_hmac_secret_previous_nonce = $8,
                ingress_hmac_secret_previous_encryption_version = $9,
                ingress_hmac_secret_previous_expires_at = $10,
                ingress_signature_header = $11
            WHERE id = $1::uuid
              AND organization_id = $2::uuid
              AND ($3::text[] IS NULL OR slug = ANY($3::text[]))
            RETURNING
                id,
                slug,
                target_url,
                is_active,
                created_at,
                ingress_signature_header,
                COALESCE(ingress_ip_allowlist, ARRAY[]::TEXT[]) AS ingress_ip_allowlist,
                COALESCE(ingress_content_type_allowlist, ARRAY[]::TEXT[]) AS ingress_content_type_allowlist,
                COALESCE(ingress_method_allowlist, ARRAY[]::TEXT[]) AS ingress_method_allowlist,
                ingress_max_payload_bytes,
                ingress_rate_limit_rps,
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
            `,
            [
                endpointID,
                organizationID,
                endpointScope,
                encryptedNew.ciphertext,
                encryptedNew.nonce,
                encryptedNew.version,
                previousEncrypted,
                previousNonce,
                previousVersion,
                previousExpiresAt,
                resolvedSignatureHeader,
            ],
        );

        await client.query('COMMIT');

        await recordAuditEventSafe({
            organizationId: organizationID,
            actorRole,
            actorKeyId: actorKeyID,
            action: 'endpoint.hmac_rotate',
            resourceType: 'endpoint',
            resourceId: endpointID,
            outcome: 'success',
            metadata: {
                slug: endpoint.slug,
                grace_period_seconds: graceSeconds,
                previous_secret_active: Boolean(previousExpiresAt),
                previous_secret_expires_at: previousExpiresAt?.toISOString() ?? null,
                signature_header: resolvedSignatureHeader,
                client_ip: clientIP,
            },
        });

        return NextResponse.json(updated.rows[0]);
    } catch (error) {
        try {
            await client.query('ROLLBACK');
        } catch {
            // ignore rollback errors; original error is returned
        }

        await recordAuditEventSafe({
            organizationId: organizationID,
            actorRole,
            actorKeyId: actorKeyID,
            action: 'endpoint.hmac_rotate',
            resourceType: 'endpoint',
            resourceId: endpointID,
            outcome: 'error',
            metadata: {
                error: error instanceof Error ? error.message : 'unknown_error',
                client_ip: clientIP,
            },
        });
        console.error('Failed to rotate endpoint HMAC secret:', error);
        return NextResponse.json(
            { error: 'Failed to rotate endpoint HMAC secret. Ensure HOOKGUARD_ENCRYPTION_KEY is configured.' },
            { status: 500 },
        );
    } finally {
        client.release();
    }
}
