import { NextResponse } from 'next/server';
import pool from '@/lib/db';
import { decryptHeadersFromDB, decryptPayloadFromDB } from '@/lib/encryption';
import { buildPayloadPreview } from '@/lib/payloadPreview';
import { getRequestEndpointScope, requireOrganizationID, requirePermission } from '@/lib/requestAuth';

const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const DEFAULT_MAX_BYTES = 16 * 1024;
const MIN_MAX_BYTES = 256;
const MAX_MAX_BYTES = 256 * 1024;

function clampMaxBytes(rawValue: string | null): number {
    if (!rawValue) {
        return DEFAULT_MAX_BYTES;
    }
    const parsed = Number.parseInt(rawValue, 10);
    if (!Number.isFinite(parsed)) {
        return DEFAULT_MAX_BYTES;
    }
    if (parsed < MIN_MAX_BYTES) {
        return MIN_MAX_BYTES;
    }
    if (parsed > MAX_MAX_BYTES) {
        return MAX_MAX_BYTES;
    }
    return parsed;
}

function readContentType(headers: Record<string, string[]>): string | null {
    const values = headers['content-type'];
    if (!Array.isArray(values) || values.length === 0) {
        return null;
    }
    const first = values[0];
    if (typeof first !== 'string') {
        return null;
    }
    const trimmed = first.trim();
    return trimmed.length > 0 ? trimmed.slice(0, 128) : null;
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

        const url = new URL(request.url);
        const maxBytes = clampMaxBytes(url.searchParams.get('max_bytes'));

        const result = await pool.query(
            `SELECT
                e.id::text AS event_id,
                e.headers,
                e.payload_size_bytes,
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
        const payloadSizeBytesRaw = Number(row.payload_size_bytes);
        const payloadSizeBytes = Number.isFinite(payloadSizeBytesRaw)
            ? Math.max(0, Math.trunc(payloadSizeBytesRaw))
            : 0;

        const hasPayload = Boolean(row.has_payload);
        if (!hasPayload) {
            return NextResponse.json({ error: 'Payload not retained' }, { status: 410 });
        }

        let decryptedPayload: Buffer | null;
        let headers: Record<string, string[]>;
        try {
            const encryptionVersion =
                typeof row.encryption_version === 'string' ? row.encryption_version : null;
            decryptedPayload = decryptPayloadFromDB(
                row.payload instanceof Buffer ? row.payload : null,
                row.payload_nonce instanceof Buffer ? row.payload_nonce : null,
                encryptionVersion,
            );
            headers = decryptHeadersFromDB(row.headers, encryptionVersion);
        } catch (error) {
            console.error('[events.preview] failed to decrypt payload:', error);
            return NextResponse.json(
                {
                    error: 'Encrypted payload unavailable: configure HOOKGUARD_ENCRYPTION_KEY in management',
                },
                { status: 503 },
            );
        }

        if (!decryptedPayload) {
            return NextResponse.json({ error: 'Payload not retained' }, { status: 410 });
        }

        const previewSlice =
            decryptedPayload.length > maxBytes
                ? decryptedPayload.subarray(0, maxBytes)
                : decryptedPayload;
        const preview = buildPayloadPreview(previewSlice, payloadSizeBytes || decryptedPayload.length, true);

        return NextResponse.json({
            event_id: row.event_id,
            payload_size_bytes: payloadSizeBytes || decryptedPayload.length,
            max_bytes: maxBytes,
            payload_text: preview.payloadText,
            payload_encoding: preview.payloadEncoding,
            payload_truncated: preview.payloadTruncated,
            payload_preview_bytes: preview.payloadPreviewBytes,
            content_type: readContentType(headers),
            download_url: `/api/events/${row.event_id}/payload`,
        });
    } catch (error) {
        console.error('[events.preview] failed to fetch payload preview:', error);
        return NextResponse.json({ error: 'Failed to fetch payload preview' }, { status: 500 });
    }
}
