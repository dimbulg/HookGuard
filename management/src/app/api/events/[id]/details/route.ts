import { NextResponse } from 'next/server';
import pool from '@/lib/db';
import { decryptHeadersFromDB } from '@/lib/encryption';
import { redactHeadersForDisplay } from '@/lib/headerRedaction';
import { buildPayloadPreview, type PayloadPreview } from '@/lib/payloadPreview';
import {
    getRequestEndpointScope,
    requireOrganizationID,
    requirePermission,
    requestHasPermission,
} from '@/lib/requestAuth';

const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const DEFAULT_PREVIEW_BYTES = 16 * 1024;
const MIN_PREVIEW_BYTES = 256;
const MAX_PREVIEW_BYTES = 64 * 1024;

function clampPreviewBytes(rawValue: string | null): number {
    if (!rawValue) {
        return DEFAULT_PREVIEW_BYTES;
    }
    const parsed = Number.parseInt(rawValue, 10);
    if (!Number.isFinite(parsed)) {
        return DEFAULT_PREVIEW_BYTES;
    }
    if (parsed < MIN_PREVIEW_BYTES) {
        return MIN_PREVIEW_BYTES;
    }
    if (parsed > MAX_PREVIEW_BYTES) {
        return MAX_PREVIEW_BYTES;
    }
    return parsed;
}

function normalizeDeliveries(raw: unknown): unknown[] {
    return Array.isArray(raw) ? raw : [];
}

export async function GET(
    request: Request,
    { params }: { params: Promise<{ id: string }> },
) {
    const permissionError = requirePermission(request, 'events:read');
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
        const previewBytes = clampPreviewBytes(url.searchParams.get('preview_bytes'));
        const canReadPayload = requestHasPermission(request, 'events:payload:read');

        const result = await pool.query(
            `SELECT
                e.id,
                e.http_method,
                e.idempotency_key,
                e.headers,
                e.query_params,
                COALESCE(p.encryption_version, e.encryption_version) AS encryption_version,
                e.payload_size_bytes,
                (COALESCE(p.payload, e.payload) IS NOT NULL) AS has_payload,
                CASE
                    WHEN $4::boolean = true
                     AND COALESCE(p.encryption_version, e.encryption_version) IS NULL
                    THEN SUBSTRING(COALESCE(p.payload, e.payload) FROM 1 FOR $5::int)
                    ELSE NULL::bytea
                END AS payload_preview,
                e.created_at,
                ep.id::text AS endpoint_id,
                ep.slug,
                ep.target_url,
                COALESCE(
                    (
                        SELECT json_agg(
                            json_build_object(
                                'id', d.id,
                                'target_id', d.target_id,
                                'target_url', COALESCE(d.target_url, ep.target_url),
                                'status', d.status,
                                'response_status_code', d.response_status_code,
                                'response_time_ms', d.response_time_ms,
                                'response_body', d.response_body,
                                'is_manual', d.is_manual,
                                'retry_count', d.retry_count,
                                'next_retry_at', d.next_retry_at,
                                'created_at', d.created_at
                            )
                            ORDER BY d.created_at DESC
                        )
                        FROM deliveries d
                        WHERE d.event_id = e.id
                    ),
                    '[]'::json
                ) AS deliveries
            FROM events e
            JOIN endpoints ep ON ep.id = e.endpoint_id
            LEFT JOIN event_payloads p ON p.event_id = e.id AND p.created_at = e.created_at
            WHERE e.id = $1::uuid
              AND ep.organization_id = $2::uuid
              AND ($3::text[] IS NULL OR ep.slug = ANY($3::text[]))
            LIMIT 1`,
            [eventId, organizationID, endpointScope, canReadPayload, previewBytes + 1],
        );

        if (result.rowCount === 0) {
            return NextResponse.json({ error: 'Event not found' }, { status: 404 });
        }

        const row = result.rows[0];

        const payloadSizeBytes = Number.isFinite(Number(row.payload_size_bytes))
            ? Math.max(0, Math.trunc(Number(row.payload_size_bytes)))
            : 0;
        const hasPayload = Boolean(row.has_payload);
        const encryptionVersion = String(row.encryption_version ?? '').trim();

        let headers: Record<string, string[]> = {};
        try {
            headers = redactHeadersForDisplay(
                decryptHeadersFromDB(row.headers, encryptionVersion || null),
            );
        } catch (error) {
            console.error('[events.details] failed to decrypt headers', error);
            headers = {};
        }

        let payloadPreview: PayloadPreview | null = null;
        if (canReadPayload) {
            if (encryptionVersion) {
                payloadPreview = {
                    payloadText: hasPayload
                        ? '[encrypted payload preview unavailable: use download endpoint]'
                        : null,
                    payloadEncoding: 'unavailable',
                    payloadTruncated: hasPayload && payloadSizeBytes > 0,
                    payloadPreviewBytes: 0,
                };
            } else {
                payloadPreview = buildPayloadPreview(
                    row.payload_preview instanceof Buffer ? row.payload_preview : null,
                    payloadSizeBytes,
                    hasPayload,
                );
            }
        }

        return NextResponse.json({
            id: row.id,
            endpoint_id: row.endpoint_id,
            endpoint_slug: row.slug,
            endpoint_target_url: row.target_url,
            http_method: row.http_method,
            idempotency_key: row.idempotency_key ?? null,
            headers,
            query_params:
                row.query_params && typeof row.query_params === 'object' ? row.query_params : {},
            payload_size_bytes: payloadSizeBytes,
            payload_retained: hasPayload,
            payload_encrypted: Boolean(encryptionVersion),
            payload_preview: payloadPreview,
            payload_preview_permission_required: !canReadPayload,
            payload_download_url: `/api/events/${row.id}/payload`,
            created_at: row.created_at,
            deliveries: normalizeDeliveries(row.deliveries),
        });
    } catch (error) {
        console.error('[events.details] failed to fetch event details:', error);
        return NextResponse.json({ error: 'Failed to fetch event details' }, { status: 500 });
    }
}
