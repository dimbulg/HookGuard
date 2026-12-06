import { NextResponse } from 'next/server';
import pool from '@/lib/db';
import { randomUUID } from 'crypto';
import { enqueueStreamEvent, enforceReplayAdmission, ReplayAdmissionError } from '@/lib/streamQueue';
import {
    getRequestEndpointScope,
    getRequestAuthRole,
    getRequestKeyID,
    requireOrganizationID,
    requirePermission,
} from '@/lib/requestAuth';
import { recordAuditEventSafe } from '@/lib/audit';
import { checkRateLimit } from '@/lib/rateLimit';

const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const AES_GCM_NONCE_SIZE = 12;
const AES_GCM_TAG_SIZE = 16;
const REPLAY_API_LIMIT_WINDOW_MS = 60_000;
const REPLAY_API_GLOBAL_PER_MINUTE = Number(process.env.MANAGEMENT_REPLAY_API_GLOBAL_PER_MINUTE ?? 300);
const REPLAY_API_ACTOR_PER_MINUTE = Number(process.env.MANAGEMENT_REPLAY_API_ACTOR_PER_MINUTE ?? 120);

type ReplayQueueEvent = {
    delivery_id: string;
    event_id: string;
    slug: string;
    received_at: string;
    is_manual: boolean;
};

function parsePayloadSize(value: unknown): number | null {
    const parsed = Number(value);
    if (!Number.isFinite(parsed) || parsed < 0) {
        return null;
    }
    return Math.trunc(parsed);
}

function parseByteCount(value: unknown): number {
    const parsed = Number(value);
    if (!Number.isFinite(parsed) || parsed < 0) {
        return 0;
    }
    return Math.trunc(parsed);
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

export async function POST(
    request: Request,
    { params }: { params: Promise<{ id: string }> }
) {
    const permissionError = requirePermission(request, 'deliveries:replay');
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
    let deliveryId = 'unknown';

    try {
        if (limitEnabled(REPLAY_API_GLOBAL_PER_MINUTE)) {
            const globalAllowed = await checkRateLimit(
                'management:replay-api:global',
                REPLAY_API_GLOBAL_PER_MINUTE,
                REPLAY_API_LIMIT_WINDOW_MS,
            );
            if (!globalAllowed) {
                await recordAuditEventSafe({
                    organizationId: organizationID,
                    actorRole,
                    actorKeyId: actorKeyID,
                    action: 'delivery.replay',
                    resourceType: 'delivery',
                    resourceId: deliveryId,
                    outcome: 'denied',
                    metadata: {
                        reason: 'global_api_rate_limited',
                        client_ip: clientIP,
                    },
                });
                return NextResponse.json(
                    { error: 'Too many replay requests' },
                    { status: 429, headers: { 'Retry-After': '60' } },
                );
            }
        }
        if (limitEnabled(REPLAY_API_ACTOR_PER_MINUTE)) {
            const actorLimitKey = `management:replay-api:actor:${organizationID}:${actorKeyID ?? 'unknown'}:${clientIP}`;
            const actorAllowed = await checkRateLimit(
                actorLimitKey,
                REPLAY_API_ACTOR_PER_MINUTE,
                REPLAY_API_LIMIT_WINDOW_MS,
            );
            if (!actorAllowed) {
                await recordAuditEventSafe({
                    organizationId: organizationID,
                    actorRole,
                    actorKeyId: actorKeyID,
                    action: 'delivery.replay',
                    resourceType: 'delivery',
                    resourceId: deliveryId,
                    outcome: 'denied',
                    metadata: {
                        reason: 'actor_api_rate_limited',
                        client_ip: clientIP,
                    },
                });
                return NextResponse.json(
                    { error: 'Too many replay requests for this actor' },
                    { status: 429, headers: { 'Retry-After': '60' } },
                );
            }
        }

        const resolvedParams = await params;
        deliveryId = resolvedParams.id;
        if (endpointScope && endpointScope.length === 0) {
            await recordAuditEventSafe({
                organizationId: organizationID,
                actorRole,
                actorKeyId: actorKeyID,
                action: 'delivery.replay',
                resourceType: 'delivery',
                resourceId: deliveryId,
                outcome: 'denied',
                metadata: {
                    reason: 'endpoint_scope_empty',
                },
            });
            return NextResponse.json({ error: 'Delivery not found or endpoint is inactive' }, { status: 404 });
        }

        if (!UUID_REGEX.test(deliveryId)) {
            await recordAuditEventSafe({
                organizationId: organizationID,
                actorRole,
                actorKeyId: actorKeyID,
                action: 'delivery.replay',
                resourceType: 'delivery',
                resourceId: deliveryId,
                outcome: 'denied',
                metadata: {
                    reason: 'invalid_delivery_id',
                },
            });
            return NextResponse.json({ error: 'Invalid delivery ID format' }, { status: 400 });
        }

        const result = await pool.query(
            `SELECT d.event_id::text AS event_id,
                    e.payload_size_bytes,
                    COALESCE(OCTET_LENGTH(COALESCE(p.payload, e.payload)), 0) AS stored_payload_bytes,
                    (COALESCE(p.payload, e.payload) IS NOT NULL) AS has_payload,
                    COALESCE(OCTET_LENGTH(COALESCE(p.payload_nonce, e.payload_nonce)), 0) AS payload_nonce_bytes,
                    COALESCE(p.encryption_version, e.encryption_version) AS encryption_version,
                    ep.slug,
                    ep.id AS endpoint_id
             FROM deliveries d
             JOIN events e ON e.id = d.event_id
             LEFT JOIN event_payloads p ON p.event_id = e.id AND p.created_at = e.created_at
             JOIN endpoints ep ON ep.id = e.endpoint_id
             WHERE d.id = $1
               AND ep.is_active = true
               AND ep.organization_id = $2::uuid
               AND ($3::text[] IS NULL OR ep.slug = ANY($3::text[]))`,
            [deliveryId, organizationID, endpointScope]
        );
        if (result.rowCount === 0) {
            await recordAuditEventSafe({
                organizationId: organizationID,
                actorRole,
                actorKeyId: actorKeyID,
                action: 'delivery.replay',
                resourceType: 'delivery',
                resourceId: deliveryId,
                outcome: 'denied',
                metadata: {
                    reason: 'delivery_not_found_or_inactive_endpoint',
                },
            });
            return NextResponse.json({ error: 'Delivery not found or endpoint is inactive' }, { status: 404 });
        }

        const {
            event_id,
            payload_size_bytes,
            stored_payload_bytes,
            has_payload,
            payload_nonce_bytes,
            encryption_version,
            slug,
            endpoint_id,
        } = result.rows[0];

        if (!UUID_REGEX.test(String(event_id ?? ''))) {
            await recordAuditEventSafe({
                organizationId: organizationID,
                actorRole,
                actorKeyId: actorKeyID,
                action: 'delivery.replay',
                resourceType: 'delivery',
                resourceId: deliveryId,
                outcome: 'error',
                metadata: {
                    reason: 'corrupted_event_metadata',
                },
            });
            return NextResponse.json({ error: 'Stored event metadata is corrupted' }, { status: 500 });
        }

        await enforceReplayAdmission(String(endpoint_id));

        const parsedPayloadSize = parsePayloadSize(payload_size_bytes);
        if (parsedPayloadSize == null) {
            await recordAuditEventSafe({
                organizationId: organizationID,
                actorRole,
                actorKeyId: actorKeyID,
                action: 'delivery.replay',
                resourceType: 'delivery',
                resourceId: deliveryId,
                outcome: 'error',
                metadata: {
                    reason: 'corrupted_payload_metadata',
                },
            });
            return NextResponse.json({ error: 'Stored payload metadata is corrupted' }, { status: 500 });
        }

        const hasStoredPayload = Boolean(has_payload);
        const storedPayloadBytes = parseByteCount(stored_payload_bytes);
        const payloadNonceBytes = parseByteCount(payload_nonce_bytes);
        const trimmedVersion = String(encryption_version ?? '').trim();
        const isEncryptedPayload = trimmedVersion.length > 0;

        if (!hasStoredPayload) {
            if (isEncryptedPayload || parsedPayloadSize > 0) {
                await recordAuditEventSafe({
                    organizationId: organizationID,
                    actorRole,
                    actorKeyId: actorKeyID,
                    action: 'delivery.replay',
                    resourceType: 'delivery',
                    resourceId: deliveryId,
                    outcome: 'denied',
                    metadata: {
                        reason: 'payload_not_retained',
                    },
                });
                return NextResponse.json(
                    { error: 'Replay unavailable: original payload is no longer retained' },
                    { status: 410 },
                );
            }
        }

        if (isEncryptedPayload) {
            if (hasStoredPayload && storedPayloadBytes < AES_GCM_TAG_SIZE) {
                await recordAuditEventSafe({
                    organizationId: organizationID,
                    actorRole,
                    actorKeyId: actorKeyID,
                    action: 'delivery.replay',
                    resourceType: 'delivery',
                    resourceId: deliveryId,
                    outcome: 'error',
                    metadata: {
                        reason: 'encrypted_payload_corrupted',
                    },
                });
                return NextResponse.json(
                    { error: 'Stored encrypted payload is corrupted' },
                    { status: 500 },
                );
            }
            if (hasStoredPayload && payloadNonceBytes === 0) {
                await recordAuditEventSafe({
                    organizationId: organizationID,
                    actorRole,
                    actorKeyId: actorKeyID,
                    action: 'delivery.replay',
                    resourceType: 'delivery',
                    resourceId: deliveryId,
                    outcome: 'denied',
                    metadata: {
                        reason: 'encrypted_payload_nonce_missing',
                    },
                });
                return NextResponse.json(
                    { error: 'Replay unavailable: encrypted payload nonce is missing' },
                    { status: 410 },
                );
            }
            if (payloadNonceBytes > 0 && payloadNonceBytes !== AES_GCM_NONCE_SIZE) {
                await recordAuditEventSafe({
                    organizationId: organizationID,
                    actorRole,
                    actorKeyId: actorKeyID,
                    action: 'delivery.replay',
                    resourceType: 'delivery',
                    resourceId: deliveryId,
                    outcome: 'error',
                    metadata: {
                        reason: 'encrypted_payload_nonce_corrupted',
                    },
                });
                return NextResponse.json(
                    { error: 'Stored encrypted payload nonce is corrupted' },
                    { status: 500 },
                );
            }
        } else if (hasStoredPayload && storedPayloadBytes !== parsedPayloadSize) {
            await recordAuditEventSafe({
                organizationId: organizationID,
                actorRole,
                actorKeyId: actorKeyID,
                action: 'delivery.replay',
                resourceType: 'delivery',
                resourceId: deliveryId,
                outcome: 'error',
                metadata: {
                    reason: 'stored_payload_metadata_mismatch',
                },
            });
            return NextResponse.json(
                { error: 'Stored payload is inconsistent with metadata' },
                { status: 500 },
            );
        }

        const queueEvent: ReplayQueueEvent = {
            delivery_id: randomUUID(),
            event_id: String(event_id),
            slug: String(slug),
            received_at: new Date().toISOString(),
            is_manual: true,
        };

        await enqueueStreamEvent(JSON.stringify(queueEvent));

        await recordAuditEventSafe({
            organizationId: organizationID,
            actorRole,
            actorKeyId: actorKeyID,
            action: 'delivery.replay',
            resourceType: 'delivery',
            resourceId: deliveryId,
            outcome: 'success',
            metadata: {
                event_id: String(event_id),
                replay_delivery_id: queueEvent.delivery_id,
                endpoint_id: String(endpoint_id),
            },
        });

        return NextResponse.json(
            {
                message: 'Replay queued',
                delivery_id: queueEvent.delivery_id,
                status: 'QUEUED',
            },
            { status: 202 }
        );
    } catch (error) {
        if (error instanceof ReplayAdmissionError) {
            await recordAuditEventSafe({
                organizationId: organizationID,
                actorRole,
                actorKeyId: actorKeyID,
                action: 'delivery.replay',
                resourceType: 'delivery',
                resourceId: deliveryId,
                outcome: 'denied',
                metadata: {
                    reason: error.code,
                    status: error.status,
                },
            });
            return NextResponse.json(
                {
                    error: error.message,
                    code: error.code,
                },
                {
                    status: error.status,
                    headers: {
                        'Retry-After': String(error.retryAfterSeconds),
                    },
                },
            );
        }
        await recordAuditEventSafe({
            organizationId: organizationID,
            actorRole,
            actorKeyId: actorKeyID,
            action: 'delivery.replay',
            resourceType: 'delivery',
            resourceId: deliveryId,
            outcome: 'error',
            metadata: {
                error: error instanceof Error ? error.message : 'unknown_error',
            },
        });
        console.error('Replay error:', error);
        return NextResponse.json({ error: 'Failed to queue replay' }, { status: 500 });
    }
}
