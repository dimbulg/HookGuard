import { NextResponse } from 'next/server';
import pool from '@/lib/db';
import { decryptHeadersFromDB, decryptPayloadFromDB } from '@/lib/encryption';
import { redactHeadersForDisplay } from '@/lib/headerRedaction';
import { buildPayloadPreview } from '@/lib/payloadPreview';
import {
    getRequestEndpointScope,
    requireOrganizationID,
    requirePermission,
    requestHasPermission,
} from '@/lib/requestAuth';

const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const DEFAULT_PREVIEW_BYTES = 8 * 1024;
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
    return Math.min(MAX_PREVIEW_BYTES, Math.max(MIN_PREVIEW_BYTES, parsed));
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
        const { id: deliveryId } = await params;
        if (!UUID_REGEX.test(deliveryId)) {
            return NextResponse.json({ error: 'Invalid delivery ID format' }, { status: 400 });
        }
        if (endpointScope && endpointScope.length === 0) {
            return NextResponse.json({ error: 'Delivery not found' }, { status: 404 });
        }

        const url = new URL(request.url);
        const previewBytes = clampPreviewBytes(url.searchParams.get('preview_bytes'));
        const canReadPayload = requestHasPermission(request, 'events:payload:read');

        const result = await pool.query(
            `SELECT
                d.id::text AS delivery_id,
                d.event_id::text AS event_id,
                d.target_id::text AS target_id,
                COALESCE(d.target_url, ep.target_url) AS target_url,
                d.status,
                d.response_status_code,
                d.response_time_ms,
                d.response_body,
                d.is_manual,
                d.retry_count,
                d.next_retry_at,
                d.created_at,
                ep.id::text AS endpoint_id,
                ep.slug AS endpoint_slug,
                ep.is_active AS endpoint_active,
                e.http_method,
                e.headers,
                e.query_params,
                e.payload_size_bytes,
                e.created_at AS event_created_at,
                (COALESCE(p.payload, e.payload) IS NOT NULL) AS has_payload,
                COALESCE(p.payload, e.payload) AS payload,
                COALESCE(p.payload_nonce, e.payload_nonce) AS payload_nonce,
                COALESCE(p.encryption_version, e.encryption_version) AS encryption_version
            FROM deliveries d
            JOIN events e ON e.id = d.event_id
            JOIN endpoints ep ON ep.id = e.endpoint_id
            LEFT JOIN event_payloads p ON p.event_id = e.id AND p.created_at = e.created_at
            WHERE d.id = $1::uuid
              AND ep.organization_id = $2::uuid
              AND ($3::text[] IS NULL OR ep.slug = ANY($3::text[]))
            LIMIT 1`,
            [deliveryId, organizationID, endpointScope],
        );

        if (result.rowCount === 0) {
            return NextResponse.json({ error: 'Delivery not found' }, { status: 404 });
        }

        const row = result.rows[0];
        const encryptionVersion =
            typeof row.encryption_version === 'string' && row.encryption_version.trim()
                ? row.encryption_version.trim()
                : null;

        let headers: Record<string, string[]> = {};
        try {
            headers = redactHeadersForDisplay(decryptHeadersFromDB(row.headers, encryptionVersion));
        } catch {
            headers = {};
        }

        let payloadPreview = null;
        const payloadSizeBytes = Math.max(0, Number(row.payload_size_bytes ?? 0) || 0);
        if (canReadPayload && row.has_payload) {
            try {
                const decrypted = decryptPayloadFromDB(
                    row.payload instanceof Buffer ? row.payload : null,
                    row.payload_nonce instanceof Buffer ? row.payload_nonce : null,
                    encryptionVersion,
                );
                if (decrypted) {
                    const slice =
                        decrypted.length > previewBytes
                            ? decrypted.subarray(0, previewBytes)
                            : decrypted;
                    payloadPreview = buildPayloadPreview(slice, payloadSizeBytes || decrypted.length, true);
                }
            } catch {
                payloadPreview = null;
            }
        }

        return NextResponse.json({
            id: row.delivery_id,
            event_id: row.event_id,
            endpoint_id: row.endpoint_id,
            endpoint_slug: row.endpoint_slug,
            endpoint_active: Boolean(row.endpoint_active),
            target_id: row.target_id ?? null,
            target_url: row.target_url,
            status: row.status,
            response_status_code: row.response_status_code ?? null,
            response_time_ms: row.response_time_ms ?? null,
            response_body: row.response_body ?? null,
            is_manual: Boolean(row.is_manual),
            retry_count: Number(row.retry_count ?? 0) || 0,
            next_retry_at: row.next_retry_at ?? null,
            created_at: row.created_at,
            event: {
                id: row.event_id,
                http_method: row.http_method,
                headers,
                query_params: row.query_params ?? {},
                payload_size_bytes: payloadSizeBytes,
                payload_retained: Boolean(row.has_payload),
                payload_encrypted: Boolean(encryptionVersion),
                payload_preview: payloadPreview,
                created_at: row.event_created_at,
            },
        });
    } catch (error) {
        console.error('[deliveries.get] failed to inspect delivery:', error);
        return NextResponse.json({ error: 'Failed to inspect delivery' }, { status: 500 });
    }
}
