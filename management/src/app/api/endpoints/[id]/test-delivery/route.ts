import { randomUUID } from 'crypto';
import { NextResponse } from 'next/server';
import pool from '@/lib/db';
import { recordAuditEventSafe } from '@/lib/audit';
import { checkRateLimit } from '@/lib/rateLimit';
import {
    getRequestAuthRole,
    getRequestEndpointScope,
    getRequestKeyID,
    requireOrganizationID,
    requirePermission,
} from '@/lib/requestAuth';
import { enqueueStreamEvent, enforceReplayAdmission, ReplayAdmissionError } from '@/lib/streamQueue';

const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const ALLOWED_HTTP_METHODS = new Set(['POST', 'PUT', 'PATCH']);
const TEST_API_LIMIT_WINDOW_MS = 60_000;
const TEST_API_GLOBAL_PER_MINUTE = Number(process.env.MANAGEMENT_ENDPOINT_TEST_GLOBAL_PER_MINUTE ?? 180);
const TEST_API_ACTOR_PER_MINUTE = Number(process.env.MANAGEMENT_ENDPOINT_TEST_ACTOR_PER_MINUTE ?? 60);
const TEST_PAYLOAD_MAX_BYTES = clampTestPayloadBytes(
    Number(process.env.MANAGEMENT_ENDPOINT_TEST_MAX_PAYLOAD_BYTES ?? 16 * 1024),
);

type QueueEvent = {
    delivery_id: string;
    event_id: string;
    slug: string;
    http_method: string;
    payload_size: number;
    received_at: string;
    is_manual: boolean;
};

function clampTestPayloadBytes(value: number): number {
    if (!Number.isFinite(value)) {
        return 16 * 1024;
    }
    const normalized = Math.trunc(value);
    if (normalized < 1024) {
        return 1024;
    }
    if (normalized > 256 * 1024) {
        return 256 * 1024;
    }
    return normalized;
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

function normalizeRequestedMethod(value: unknown): string | null {
    if (value == null) {
        return 'POST';
    }
    if (typeof value !== 'string') {
        return null;
    }
    const normalized = value.trim().toUpperCase();
    if (!ALLOWED_HTTP_METHODS.has(normalized)) {
        return null;
    }
    return normalized;
}

function buildTestPayload(slug: string, payloadOverride: unknown, triggeredAt: string): string {
    const envelope: Record<string, unknown> = {
        type: 'hookguard.test',
        source: 'management_ui',
        endpoint_slug: slug,
        triggered_at: triggeredAt,
        note: 'Synthetic webhook generated from management endpoint test flow',
    };
    if (payloadOverride !== undefined) {
        envelope.payload = payloadOverride;
    }
    return JSON.stringify(envelope);
}

type ParsedBody = {
    httpMethod: string;
    payloadOverride: unknown;
};

function parseRequestBody(rawBody: unknown): ParsedBody | { error: string } {
    if (rawBody == null) {
        return { httpMethod: 'POST', payloadOverride: undefined };
    }
    if (typeof rawBody !== 'object' || Array.isArray(rawBody)) {
        return { error: 'Request body must be a JSON object' };
    }
    const body = rawBody as { http_method?: unknown; payload?: unknown };
    const httpMethod = normalizeRequestedMethod(body.http_method);
    if (!httpMethod) {
        return { error: 'http_method must be one of POST, PUT, PATCH' };
    }
    return {
        httpMethod,
        payloadOverride: body.payload,
    };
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

    let endpointID = 'unknown';
    let endpointSlug = 'unknown';
    let eventID = '';
    const receivedAt = new Date().toISOString();

    try {
        if (limitEnabled(TEST_API_GLOBAL_PER_MINUTE)) {
            const globalAllowed = await checkRateLimit(
                'management:endpoint-test:global',
                TEST_API_GLOBAL_PER_MINUTE,
                TEST_API_LIMIT_WINDOW_MS,
            );
            if (!globalAllowed) {
                await recordAuditEventSafe({
                    organizationId: organizationID,
                    actorRole,
                    actorKeyId: actorKeyID,
                    action: 'endpoint.test_delivery',
                    resourceType: 'endpoint',
                    resourceId: endpointID,
                    outcome: 'denied',
                    metadata: {
                        reason: 'global_api_rate_limited',
                        client_ip: clientIP,
                    },
                });
                return NextResponse.json(
                    { error: 'Too many endpoint test requests' },
                    { status: 429, headers: { 'Retry-After': '60' } },
                );
            }
        }

        if (limitEnabled(TEST_API_ACTOR_PER_MINUTE)) {
            const actorLimitKey = `management:endpoint-test:actor:${organizationID}:${actorKeyID ?? 'unknown'}:${clientIP}`;
            const actorAllowed = await checkRateLimit(
                actorLimitKey,
                TEST_API_ACTOR_PER_MINUTE,
                TEST_API_LIMIT_WINDOW_MS,
            );
            if (!actorAllowed) {
                await recordAuditEventSafe({
                    organizationId: organizationID,
                    actorRole,
                    actorKeyId: actorKeyID,
                    action: 'endpoint.test_delivery',
                    resourceType: 'endpoint',
                    resourceId: endpointID,
                    outcome: 'denied',
                    metadata: {
                        reason: 'actor_api_rate_limited',
                        client_ip: clientIP,
                    },
                });
                return NextResponse.json(
                    { error: 'Too many endpoint test requests for this actor' },
                    { status: 429, headers: { 'Retry-After': '60' } },
                );
            }
        }

        const resolvedParams = await params;
        endpointID = resolvedParams.id;
        if (endpointScope && endpointScope.length === 0) {
            await recordAuditEventSafe({
                organizationId: organizationID,
                actorRole,
                actorKeyId: actorKeyID,
                action: 'endpoint.test_delivery',
                resourceType: 'endpoint',
                resourceId: endpointID,
                outcome: 'denied',
                metadata: {
                    reason: 'endpoint_scope_empty',
                },
            });
            return NextResponse.json({ error: 'Endpoint not found' }, { status: 404 });
        }
        if (!UUID_REGEX.test(endpointID)) {
            await recordAuditEventSafe({
                organizationId: organizationID,
                actorRole,
                actorKeyId: actorKeyID,
                action: 'endpoint.test_delivery',
                resourceType: 'endpoint',
                resourceId: endpointID,
                outcome: 'denied',
                metadata: {
                    reason: 'invalid_endpoint_id',
                },
            });
            return NextResponse.json({ error: 'Invalid endpoint ID format' }, { status: 400 });
        }

        const endpointResult = await pool.query<{
            id: string;
            slug: string;
            is_active: boolean;
        }>(
            `SELECT id::text, slug, is_active
             FROM endpoints
             WHERE id = $1::uuid
               AND organization_id = $2::uuid
               AND ($3::text[] IS NULL OR slug = ANY($3::text[]))`,
            [endpointID, organizationID, endpointScope],
        );
        if (endpointResult.rowCount === 0) {
            await recordAuditEventSafe({
                organizationId: organizationID,
                actorRole,
                actorKeyId: actorKeyID,
                action: 'endpoint.test_delivery',
                resourceType: 'endpoint',
                resourceId: endpointID,
                outcome: 'denied',
                metadata: {
                    reason: 'endpoint_not_found',
                },
            });
            return NextResponse.json({ error: 'Endpoint not found' }, { status: 404 });
        }

        endpointSlug = endpointResult.rows[0].slug;
        if (!endpointResult.rows[0].is_active) {
            await recordAuditEventSafe({
                organizationId: organizationID,
                actorRole,
                actorKeyId: actorKeyID,
                action: 'endpoint.test_delivery',
                resourceType: 'endpoint',
                resourceId: endpointID,
                outcome: 'denied',
                metadata: {
                    reason: 'endpoint_inactive',
                    slug: endpointSlug,
                },
            });
            return NextResponse.json(
                { error: 'Endpoint is inactive. Enable it before sending test delivery.' },
                { status: 409 },
            );
        }

        await enforceReplayAdmission(endpointID);

        const rawBodyText = await request.text();
        let parsedRawBody: unknown = null;
        if (rawBodyText.trim().length > 0) {
            try {
                parsedRawBody = JSON.parse(rawBodyText);
            } catch {
                return NextResponse.json({ error: 'Request body must be valid JSON' }, { status: 400 });
            }
        }
        const parsedBody = parseRequestBody(parsedRawBody);
        if ('error' in parsedBody) {
            return NextResponse.json({ error: parsedBody.error }, { status: 400 });
        }

        let payloadJSON = '';
        try {
            payloadJSON = buildTestPayload(endpointSlug, parsedBody.payloadOverride, receivedAt);
        } catch {
            return NextResponse.json(
                { error: 'payload must be JSON-serializable' },
                { status: 400 },
            );
        }
        const payloadBytes = Buffer.byteLength(payloadJSON, 'utf8');
        if (payloadBytes > TEST_PAYLOAD_MAX_BYTES) {
            return NextResponse.json(
                { error: `Test payload exceeds maximum size (${TEST_PAYLOAD_MAX_BYTES} bytes)` },
                { status: 400 },
            );
        }

        eventID = randomUUID();
        const payloadBuffer = Buffer.from(payloadJSON, 'utf8');
        const deliveryID = eventID;
        const headersForEvent = JSON.stringify({
            'content-type': ['application/json'],
            'x-hookguard-test': ['true'],
            'x-hookguard-origin': ['management-ui'],
        });

        await pool.query(
            `INSERT INTO events (
                id,
                endpoint_id,
                http_method,
                headers,
                query_params,
                payload,
                payload_nonce,
                encryption_version,
                payload_size_bytes,
                created_at
            )
            VALUES (
                $1::uuid,
                $2::uuid,
                $3,
                $4::jsonb,
                $5::jsonb,
                $6,
                NULL,
                NULL,
                $7,
                $8::timestamptz
            )`,
            [
                eventID,
                endpointID,
                parsedBody.httpMethod,
                headersForEvent,
                '{}',
                payloadBuffer,
                payloadBytes,
                receivedAt,
            ],
        );

        const queueEvent: QueueEvent = {
            delivery_id: deliveryID,
            event_id: eventID,
            slug: endpointSlug,
            http_method: parsedBody.httpMethod,
            payload_size: payloadBytes,
            received_at: receivedAt,
            is_manual: true,
        };

        let queued = true;
        let queueErrorMessage: string | null = null;
        try {
            await enqueueStreamEvent(JSON.stringify(queueEvent));
        } catch (error) {
            queued = false;
            queueErrorMessage = error instanceof Error ? error.message : 'unknown_queue_publish_error';
            console.error('Failed to queue endpoint test delivery, durable record persisted for recovery:', error);
        }

        await recordAuditEventSafe({
            organizationId: organizationID,
            actorRole,
            actorKeyId: actorKeyID,
            action: 'endpoint.test_delivery',
            resourceType: 'endpoint',
            resourceId: endpointID,
            outcome: queued ? 'success' : 'error',
            metadata: {
                slug: endpointSlug,
                event_id: eventID,
                delivery_id: deliveryID,
                queued,
                queue_error: queueErrorMessage,
                payload_size_bytes: payloadBytes,
                http_method: parsedBody.httpMethod,
            },
        });

        if (!queued) {
            return NextResponse.json(
                {
                    message: 'Test delivery persisted. Queue publish failed; ingress recovery will re-enqueue automatically.',
                    event_id: eventID,
                    delivery_id: deliveryID,
                    status: 'PERSISTED_PENDING_RECOVERY',
                },
                { status: 202 },
            );
        }

        return NextResponse.json(
            {
                message: 'Test delivery queued',
                event_id: eventID,
                delivery_id: deliveryID,
                status: 'QUEUED',
            },
            { status: 202 },
        );
    } catch (error) {
        if (error instanceof ReplayAdmissionError) {
            await recordAuditEventSafe({
                organizationId: organizationID,
                actorRole,
                actorKeyId: actorKeyID,
                action: 'endpoint.test_delivery',
                resourceType: 'endpoint',
                resourceId: endpointID,
                outcome: 'denied',
                metadata: {
                    reason: error.code,
                    status: error.status,
                    slug: endpointSlug,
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
            action: 'endpoint.test_delivery',
            resourceType: 'endpoint',
            resourceId: endpointID,
            outcome: 'error',
            metadata: {
                slug: endpointSlug,
                event_id: eventID || null,
                error: error instanceof Error ? error.message : 'unknown_error',
            },
        });
        console.error('Failed to create endpoint test delivery:', error);
        return NextResponse.json({ error: 'Failed to send test delivery' }, { status: 500 });
    }
}
