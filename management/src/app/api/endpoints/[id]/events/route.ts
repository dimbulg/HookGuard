import { NextResponse } from 'next/server';
import pool from '@/lib/db';
import { buildPayloadPreview, type PayloadPreview } from '@/lib/payloadPreview';
import { getRequestEndpointScope, requireOrganizationID, requirePermission } from '@/lib/requestAuth';

const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const DEFAULT_LIMIT = 20;
const MAX_LIMIT = 100;
const DEFAULT_INCLUDE_PAYLOAD_PREVIEW = false;
const PAYLOAD_PREVIEW_MAX_BYTES = 16 * 1024;
const SEARCH_MAX_CHARS = 128;
const EVENT_STATUS_FILTERS = new Set([
    'all',
    'failed',
    'pending',
    'successful',
    'manual',
    'filtered',
]);

type EventStatusFilter = 'all' | 'failed' | 'pending' | 'successful' | 'manual' | 'filtered';

type DeliverySummary = {
    total: number;
    success: number;
    failed: number;
    filtered: number;
    pending: number;
    manual: number;
    last_status: string | null;
    last_response_status_code: number | null;
    last_attempt_at: string | null;
};

function parsePositiveInt(value: string | null, fallback: number, max: number): number {
    if (!value) {
        return fallback;
    }
    const parsed = Number(value);
    if (!Number.isFinite(parsed) || parsed <= 0) {
        return fallback;
    }
    return Math.min(Math.trunc(parsed), max);
}

function parseCursorCreatedAt(value: string | null): Date | null {
    if (!value) {
        return null;
    }
    const parsed = new Date(value);
    if (Number.isNaN(parsed.getTime())) {
        return null;
    }
    return parsed;
}

function parseOptionalISODate(value: string | null): Date | null {
    if (!value) {
        return null;
    }
    const parsed = new Date(value);
    if (Number.isNaN(parsed.getTime())) {
        return null;
    }
    return parsed;
}

function parseStatusFilter(value: string | null): EventStatusFilter | null {
    const normalized = (value ?? 'all').trim().toLowerCase();
    if (!EVENT_STATUS_FILTERS.has(normalized)) {
        return null;
    }
    return normalized as EventStatusFilter;
}

function parseBoolean(value: string | null, fallback: boolean): boolean {
    if (!value) {
        return fallback;
    }
    const normalized = value.trim().toLowerCase();
    if (['1', 'true', 'yes', 'on'].includes(normalized)) {
        return true;
    }
    if (['0', 'false', 'no', 'off'].includes(normalized)) {
        return false;
    }
    return fallback;
}

function escapeLikeQuery(value: string): string {
    return value.replace(/\\/g, '\\\\').replace(/%/g, '\\%').replace(/_/g, '\\_');
}

function toSafeInt(value: unknown): number {
    const parsed = Number(value);
    if (!Number.isFinite(parsed)) {
        return 0;
    }
    return Math.max(0, Math.trunc(parsed));
}

function normalizeDeliverySummary(raw: unknown): DeliverySummary {
    const data = raw && typeof raw === 'object' ? (raw as Record<string, unknown>) : {};
    const lastAttemptRaw = data.last_attempt_at;
    let lastAttemptAt: string | null = null;
    if (typeof lastAttemptRaw === 'string') {
        const parsed = new Date(lastAttemptRaw);
        if (!Number.isNaN(parsed.getTime())) {
            lastAttemptAt = parsed.toISOString();
        }
    }

    const responseStatusRaw = data.last_response_status_code;
    let lastResponseStatusCode: number | null = null;
    if (responseStatusRaw !== null && responseStatusRaw !== undefined) {
        const parsed = Number(responseStatusRaw);
        if (Number.isFinite(parsed)) {
            lastResponseStatusCode = Math.trunc(parsed);
        }
    }

    return {
        total: toSafeInt(data.total),
        success: toSafeInt(data.success),
        failed: toSafeInt(data.failed),
        filtered: toSafeInt(data.filtered),
        pending: toSafeInt(data.pending),
        manual: toSafeInt(data.manual),
        last_status:
            typeof data.last_status === 'string' && data.last_status.trim().length > 0
                ? data.last_status.trim()
                : null,
        last_response_status_code: lastResponseStatusCode,
        last_attempt_at: lastAttemptAt,
    };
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
        const { id: endpointId } = await params;
        const url = new URL(request.url);

        const limit = parsePositiveInt(url.searchParams.get('limit'), DEFAULT_LIMIT, MAX_LIMIT);
        const cursorCreatedAt = parseCursorCreatedAt(url.searchParams.get('cursor_created_at'));
        const cursorEventId = (url.searchParams.get('cursor_event_id') ?? '').trim().toLowerCase();
        const statusFilter = parseStatusFilter(url.searchParams.get('status'));
        const fromDate = parseOptionalISODate(url.searchParams.get('from'));
        const toDate = parseOptionalISODate(url.searchParams.get('to'));
        const includePayloadPreview = parseBoolean(
            url.searchParams.get('include_payload_preview'),
            DEFAULT_INCLUDE_PAYLOAD_PREVIEW,
        );
        const searchRaw = (url.searchParams.get('search') ?? '').trim().slice(0, SEARCH_MAX_CHARS);
        const searchPattern = searchRaw ? `%${escapeLikeQuery(searchRaw)}%` : null;

        if (!statusFilter) {
            return NextResponse.json(
                { error: 'status must be one of all, failed, pending, successful, manual, filtered' },
                { status: 400 },
            );
        }
        if ((cursorCreatedAt && !cursorEventId) || (!cursorCreatedAt && cursorEventId)) {
            return NextResponse.json(
                { error: 'cursor_created_at and cursor_event_id must be provided together' },
                { status: 400 },
            );
        }
        if (cursorEventId && !UUID_REGEX.test(cursorEventId)) {
            return NextResponse.json({ error: 'Invalid cursor_event_id format' }, { status: 400 });
        }
        if (url.searchParams.has('cursor_created_at') && !cursorCreatedAt) {
            return NextResponse.json({ error: 'cursor_created_at must be a valid ISO timestamp' }, { status: 400 });
        }
        if (url.searchParams.has('from') && !fromDate) {
            return NextResponse.json({ error: 'from must be a valid ISO timestamp' }, { status: 400 });
        }
        if (url.searchParams.has('to') && !toDate) {
            return NextResponse.json({ error: 'to must be a valid ISO timestamp' }, { status: 400 });
        }
        if (fromDate && toDate && fromDate.getTime() > toDate.getTime()) {
            return NextResponse.json({ error: 'from must be less than or equal to to' }, { status: 400 });
        }
        if (!UUID_REGEX.test(endpointId)) {
            return NextResponse.json({ error: 'Invalid endpoint ID format' }, { status: 400 });
        }
        if (endpointScope && endpointScope.length === 0) {
            return NextResponse.json({ error: 'Endpoint not found' }, { status: 404 });
        }

        const queryParams: Array<string | Date | null | number | string[] | boolean> = [
            endpointId,
            organizationID,
            endpointScope,
            cursorCreatedAt,
            cursorEventId || null,
            fromDate,
            toDate,
            statusFilter,
            searchPattern,
            includePayloadPreview,
            limit + 1,
            PAYLOAD_PREVIEW_MAX_BYTES + 1,
        ];

        const result = await pool.query(
            `WITH scoped_events AS (
                SELECT
                    e.id,
                    e.http_method,
                    e.idempotency_key,
                    e.payload,
                    e.payload_nonce,
                    e.encryption_version,
                    e.payload_size_bytes,
                    e.created_at
                FROM events e
                JOIN endpoints ep ON ep.id = e.endpoint_id
                WHERE e.endpoint_id = $1::uuid
                  AND ep.organization_id = $2::uuid
                  AND ($3::text[] IS NULL OR ep.slug = ANY($3::text[]))
                  AND (
                    $4::timestamptz IS NULL
                    OR e.created_at < $4::timestamptz
                    OR (e.created_at = $4::timestamptz AND e.id < $5::uuid)
                  )
                  AND ($6::timestamptz IS NULL OR e.created_at >= $6::timestamptz)
                  AND ($7::timestamptz IS NULL OR e.created_at <= $7::timestamptz)
                  AND (
                    $8::text = 'all'
                    OR (
                        $8::text = 'failed'
                        AND EXISTS (
                            SELECT 1 FROM deliveries d_fail
                            WHERE d_fail.event_id = e.id
                              AND d_fail.status = 'FAILED'
                        )
                    )
                    OR (
                        $8::text = 'pending'
                        AND EXISTS (
                            SELECT 1 FROM deliveries d_pending
                            WHERE d_pending.event_id = e.id
                              AND d_pending.status IN ('PENDING', 'PENDING_RETRY', 'RETRY_IN_PROGRESS')
                        )
                    )
                    OR (
                        $8::text = 'manual'
                        AND EXISTS (
                            SELECT 1 FROM deliveries d_manual
                            WHERE d_manual.event_id = e.id
                              AND d_manual.is_manual = true
                        )
                    )
                    OR (
                        $8::text = 'filtered'
                        AND EXISTS (
                            SELECT 1 FROM deliveries d_filtered
                            WHERE d_filtered.event_id = e.id
                              AND d_filtered.status = 'FILTERED'
                        )
                    )
                    OR (
                        $8::text = 'successful'
                        AND EXISTS (
                            SELECT 1 FROM deliveries d_success
                            WHERE d_success.event_id = e.id
                        )
                        AND NOT EXISTS (
                            SELECT 1 FROM deliveries d_non_success
                            WHERE d_non_success.event_id = e.id
                              AND d_non_success.status <> 'SUCCESS'
                        )
                    )
                  )
                  AND (
                    $9::text IS NULL
                    OR e.id::text ILIKE $9 ESCAPE '\\'
                    OR e.http_method ILIKE $9 ESCAPE '\\'
                    OR EXISTS (
                        SELECT 1 FROM deliveries d_search
                        WHERE d_search.event_id = e.id
                          AND d_search.id::text ILIKE $9 ESCAPE '\\'
                    )
                  )
                ORDER BY e.created_at DESC, e.id DESC
                LIMIT $11
            )
            SELECT
                se.id,
                se.http_method,
                se.idempotency_key,
                COALESCE(p.encryption_version, se.encryption_version) AS encryption_version,
                se.payload_size_bytes,
                (COALESCE(p.payload, se.payload) IS NOT NULL) AS has_payload,
                CASE
                    WHEN $10::boolean = true
                     AND COALESCE(p.encryption_version, se.encryption_version) IS NULL
                    THEN SUBSTRING(COALESCE(p.payload, se.payload) FROM 1 FOR $12::int)
                    ELSE NULL::bytea
                END AS payload_preview,
                se.created_at,
                COALESCE(
                    (
                        SELECT json_build_object(
                            'total', COUNT(*),
                            'success', COUNT(*) FILTER (WHERE d.status = 'SUCCESS'),
                            'failed', COUNT(*) FILTER (WHERE d.status = 'FAILED'),
                            'filtered', COUNT(*) FILTER (WHERE d.status = 'FILTERED'),
                            'pending', COUNT(*) FILTER (WHERE d.status IN ('PENDING', 'PENDING_RETRY', 'RETRY_IN_PROGRESS')),
                            'manual', COUNT(*) FILTER (WHERE d.is_manual = true),
                            'last_status', (ARRAY_AGG(d.status ORDER BY d.created_at DESC))[1],
                            'last_response_status_code', (ARRAY_AGG(d.response_status_code ORDER BY d.created_at DESC))[1],
                            'last_attempt_at', (ARRAY_AGG(d.created_at ORDER BY d.created_at DESC))[1]
                        )
                        FROM deliveries d
                        WHERE d.event_id = se.id
                    ),
                    '{}'::json
                ) AS delivery_summary
            FROM scoped_events se
            LEFT JOIN event_payloads p ON p.event_id = se.id AND p.created_at = se.created_at
            ORDER BY se.created_at DESC, se.id DESC`,
            queryParams,
        );

        const rows = result.rows;
        let nextCursor: { cursor_created_at: string; cursor_event_id: string } | null = null;
        let selectedRows = rows;
        if (rows.length > limit) {
            selectedRows = rows.slice(0, limit);
            const last = selectedRows[selectedRows.length - 1];
            nextCursor = {
                cursor_created_at: new Date(last.created_at).toISOString(),
                cursor_event_id: String(last.id),
            };
        }

        const items = selectedRows.map((row) => {
            const payloadSizeBytes = Number.isFinite(Number(row.payload_size_bytes))
                ? Math.max(0, Math.trunc(Number(row.payload_size_bytes)))
                : 0;
            const hasPayload = Boolean(row.has_payload);
            const encryptionVersion = String(row.encryption_version ?? '').trim();
            let payloadPreview: PayloadPreview = {
                payloadText: null,
                payloadEncoding: 'unavailable',
                payloadTruncated: false,
                payloadPreviewBytes: 0,
            };

            if (includePayloadPreview) {
                if (encryptionVersion) {
                    payloadPreview = {
                        payloadText: hasPayload
                            ? '[encrypted payload preview unavailable: use /api/events/{id}/preview or download]'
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

            return {
                id: row.id,
                http_method: row.http_method,
                idempotency_key: row.idempotency_key ?? null,
                payload_size_bytes: payloadSizeBytes,
                created_at: row.created_at,
                has_payload: hasPayload,
                delivery_summary: normalizeDeliverySummary(row.delivery_summary),

                // Compatibility fields for older UI consumers.
                headers: {},
                query_params: {},
                deliveries: [],

                payload_text: payloadPreview.payloadText,
                payload_encoding: payloadPreview.payloadEncoding,
                payload_truncated: payloadPreview.payloadTruncated,
                payload_preview_bytes: payloadPreview.payloadPreviewBytes,
            };
        });

        return NextResponse.json({
            items,
            next_cursor: nextCursor,
        });
    } catch (error) {
        console.error('DB error fetching events:', error);
        return NextResponse.json({ error: 'Failed to fetch events' }, { status: 500 });
    }
}
