import { NextRequest, NextResponse } from 'next/server';
import pool from '@/lib/db';
import { requireOrganizationID, requirePermission } from '@/lib/requestAuth';

const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const DEFAULT_LIMIT = 100;
const MAX_LIMIT = 200;
const MAX_FILTER_LENGTH = 80;

type AuditOutcome = 'success' | 'denied' | 'error';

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

function parseOptionalFilter(value: string | null, name: string): { value: string | null; error: string | null } {
    if (!value) {
        return { value: null, error: null };
    }
    const normalized = value.trim();
    if (!normalized) {
        return { value: null, error: null };
    }
    if (normalized.length > MAX_FILTER_LENGTH) {
        return {
            value: null,
            error: `${name} must be ${MAX_FILTER_LENGTH} characters or less`,
        };
    }
    return {
        value: normalized,
        error: null,
    };
}

export const dynamic = 'force-dynamic';

export async function GET(request: NextRequest) {
    const permissionError = requirePermission(request, 'audit:read');
    if (permissionError) {
        return permissionError;
    }
    const organizationID = requireOrganizationID(request);
    if (typeof organizationID !== 'string') {
        return organizationID;
    }

    if (!UUID_REGEX.test(organizationID)) {
        return NextResponse.json({ error: 'Invalid organization context' }, { status: 401 });
    }

    const searchParams = request.nextUrl.searchParams;
    const limit = parsePositiveInt(searchParams.get('limit'), DEFAULT_LIMIT, MAX_LIMIT);
    const actionFilter = parseOptionalFilter(searchParams.get('action'), 'action');
    if (actionFilter.error) {
        return NextResponse.json({ error: actionFilter.error }, { status: 400 });
    }
    const resourceTypeFilter = parseOptionalFilter(searchParams.get('resource_type'), 'resource_type');
    if (resourceTypeFilter.error) {
        return NextResponse.json({ error: resourceTypeFilter.error }, { status: 400 });
    }

    const outcomeRaw = (searchParams.get('outcome') ?? '').trim().toLowerCase();
    let outcomeFilter: AuditOutcome | null = null;
    if (outcomeRaw) {
        if (outcomeRaw !== 'success' && outcomeRaw !== 'denied' && outcomeRaw !== 'error') {
            return NextResponse.json(
                { error: 'outcome must be one of: success, denied, error' },
                { status: 400 },
            );
        }
        outcomeFilter = outcomeRaw as AuditOutcome;
    }

    const cursorCreatedAt = parseCursorCreatedAt(searchParams.get('cursor_created_at'));
    const cursorIdRaw = searchParams.get('cursor_id');
    const cursorId = cursorIdRaw ? Number(cursorIdRaw) : null;
    const hasCursorId = cursorId != null && Number.isFinite(cursorId) && cursorId > 0;
    if ((cursorCreatedAt && !hasCursorId) || (!cursorCreatedAt && hasCursorId)) {
        return NextResponse.json(
            { error: 'cursor_created_at and cursor_id must be provided together' },
            { status: 400 },
        );
    }
    if (cursorIdRaw && !hasCursorId) {
        return NextResponse.json({ error: 'cursor_id must be a positive integer' }, { status: 400 });
    }
    if (searchParams.get('cursor_created_at') && !cursorCreatedAt) {
        return NextResponse.json({ error: 'cursor_created_at must be a valid ISO timestamp' }, { status: 400 });
    }

    try {
        const queryParams: Array<string | number | Date> = [organizationID];
        const whereParts: string[] = ['organization_id = $1::uuid'];
        if (actionFilter.value) {
            queryParams.push(`%${actionFilter.value}%`);
            whereParts.push(`action ILIKE $${queryParams.length}`);
        }
        if (resourceTypeFilter.value) {
            queryParams.push(`%${resourceTypeFilter.value}%`);
            whereParts.push(`resource_type ILIKE $${queryParams.length}`);
        }
        if (outcomeFilter) {
            queryParams.push(outcomeFilter);
            whereParts.push(`outcome = $${queryParams.length}`);
        }
        if (cursorCreatedAt && hasCursorId) {
            queryParams.push(cursorCreatedAt, Math.trunc(cursorId!));
            const cursorCreatedAtParam = queryParams.length - 1;
            const cursorIDParam = queryParams.length;
            whereParts.push(
                `(created_at < $${cursorCreatedAtParam}::timestamptz OR (created_at = $${cursorCreatedAtParam}::timestamptz AND id < $${cursorIDParam}::bigint))`,
            );
        }

        queryParams.push(limit + 1);
        const limitParamIndex = queryParams.length;
        const result = await pool.query(
            `
            SELECT
                id,
                created_at,
                actor_key_id,
                actor_role,
                action,
                resource_type,
                resource_id,
                outcome,
                metadata
            FROM management_audit_log
            WHERE ${whereParts.join('\n              AND ')}
            ORDER BY created_at DESC, id DESC
            LIMIT $${limitParamIndex}
            `,
            queryParams,
        );

        const rows = result.rows;
        let nextCursor: { cursor_created_at: string; cursor_id: string } | null = null;
        let items = rows;
        if (rows.length > limit) {
            items = rows.slice(0, limit);
            const last = items[items.length - 1];
            nextCursor = {
                cursor_created_at: new Date(last.created_at).toISOString(),
                cursor_id: String(last.id),
            };
        }

        return NextResponse.json({
            items,
            next_cursor: nextCursor,
        });
    } catch (error) {
        console.error('Failed to list management audit log:', error);
        return NextResponse.json({ error: 'Failed to fetch audit log' }, { status: 500 });
    }
}
