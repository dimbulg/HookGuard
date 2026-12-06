import { NextResponse } from 'next/server';
import pool from '@/lib/db';
import { decryptHeadersFromDB, decryptPayloadFromDB } from '@/lib/encryption';
import { getRequestEndpointScope, requireOrganizationID, requirePermission } from '@/lib/requestAuth';

const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const SAFE_CONTENT_TYPE_REGEX = /^[A-Za-z0-9!#$%&'*+.^_`|~/-]+(?:\s*;\s*[A-Za-z0-9!#$%&'*+.^_`|~/-]+=([A-Za-z0-9!#$%&'*+.^_`|~/-]+|\"[^\"]*\"))*$/;

function sanitizeFileName(value: string): string {
    const trimmed = value.trim();
    if (!trimmed) {
        return 'payload.bin';
    }
    return trimmed.replace(/[^a-zA-Z0-9._-]/g, '_');
}

function sanitizeContentType(value: string | null): string {
    if (!value) {
        return 'application/octet-stream';
    }
    const trimmed = value.trim();
    if (!trimmed) {
        return 'application/octet-stream';
    }
    if (trimmed.includes('\r') || trimmed.includes('\n')) {
        return 'application/octet-stream';
    }
    if (!SAFE_CONTENT_TYPE_REGEX.test(trimmed)) {
        return 'application/octet-stream';
    }
    return trimmed;
}

export async function GET(
    request: Request,
    { params }: { params: Promise<{ id: string }> },
) {
    const permissionError = requirePermission(request, 'events:payload:read');
    if (permissionError) {
        return permissionError;
    }
    const organizationID = requireOrganizationID(request);
    if (typeof organizationID !== 'string') {
        return organizationID;
    }
    const endpointScope = getRequestEndpointScope(request);

    try {
        const { id: eventId } = await params;
        if (!UUID_REGEX.test(eventId)) {
            return NextResponse.json({ error: 'Invalid event ID format' }, { status: 400 });
        }
        if (endpointScope && endpointScope.length === 0) {
            return NextResponse.json({ error: 'Event not found' }, { status: 404 });
        }

        const result = await pool.query(
            `SELECT
                e.id::text AS event_id,
                e.headers,
                (COALESCE(p.payload, e.payload) IS NOT NULL) AS has_payload,
                COALESCE(p.payload, e.payload) AS payload,
                COALESCE(p.payload_nonce, e.payload_nonce) AS payload_nonce,
                COALESCE(p.encryption_version, e.encryption_version) AS encryption_version
            FROM events e
            JOIN endpoints ep ON ep.id = e.endpoint_id
            LEFT JOIN event_payloads p ON p.event_id = e.id AND p.created_at = e.created_at
            WHERE e.id = $1::uuid
              AND ep.organization_id = $2::uuid
              AND ($3::text[] IS NULL OR ep.slug = ANY($3::text[]))
            LIMIT 1`,
            [eventId, organizationID, endpointScope],
        );

        if (result.rowCount === 0) {
            return NextResponse.json({ error: 'Event not found' }, { status: 404 });
        }

        const row = result.rows[0];
        let payload: Buffer | null = null;
        let contentType: string | null = null;
        try {
            payload = decryptPayloadFromDB(
                row.payload instanceof Buffer ? row.payload : null,
                row.payload_nonce instanceof Buffer ? row.payload_nonce : null,
                row.encryption_version ?? null,
            );
            const decryptedHeaders = decryptHeadersFromDB(
                row.headers,
                row.encryption_version ?? null,
            );
            const contentTypeValues = decryptedHeaders['content-type'];
            if (
                Array.isArray(contentTypeValues) &&
                contentTypeValues.length > 0 &&
                typeof contentTypeValues[0] === 'string' &&
                contentTypeValues[0].trim()
            ) {
                contentType = contentTypeValues[0];
            }
        } catch (error) {
            console.error('Failed to decrypt event payload for download:', error);
            return NextResponse.json(
                {
                    error: 'Encrypted payload unavailable: configure HOOKGUARD_ENCRYPTION_KEY in management',
                },
                { status: 503 },
            );
        }

        const hasPayload = Boolean(row.has_payload);
        if (!payload && !hasPayload) {
            return NextResponse.json(
                { error: 'Payload not retained' },
                { status: 410 },
            );
        }
        if (!payload && hasPayload) {
            payload = Buffer.alloc(0);
        }

        const fileName = sanitizeFileName(`hookguard-event-${row.event_id}.bin`);
        const safeContentType = sanitizeContentType(contentType);
        const payloadBytes = payload ?? Buffer.alloc(0);

        return new NextResponse(new Uint8Array(payloadBytes), {
            status: 200,
            headers: {
                'Content-Type': safeContentType,
                'Content-Length': String(payloadBytes.length),
                'Content-Disposition': `attachment; filename="${fileName}"`,
                'X-Content-Type-Options': 'nosniff',
                'Cache-Control': 'private, no-store',
            },
        });
    } catch (error) {
        console.error('Failed to download event payload:', error);
        return NextResponse.json({ error: 'Failed to download payload' }, { status: 500 });
    }
}
