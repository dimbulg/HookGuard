import { NextResponse } from 'next/server';
import Redis from 'ioredis';
import pool from '@/lib/db';
import { ensureRedisConnected } from '@/lib/redisConnect';
import {
    getRequestEndpointScope,
    requireOrganizationID,
    requirePermission,
} from '@/lib/requestAuth';

const STREAM_NAME = 'events_queue';
const FORWARDER_GROUP = 'forwarder_group';
const DLQ_STREAM_NAME = 'events_dlq';
const RETRY_ZSET_NAME = 'deliveries_retry_zset';
const DEFAULT_WINDOW_MINUTES = 60;

let redisClient: Redis | null = null;

function parseWindowMinutes(rawValue: string | null): number {
    if (!rawValue) {
        return DEFAULT_WINDOW_MINUTES;
    }
    const parsed = Number.parseInt(rawValue, 10);
    if (!Number.isFinite(parsed) || parsed <= 0) {
        return DEFAULT_WINDOW_MINUTES;
    }
    if (parsed > 24 * 60) {
        return 24 * 60;
    }
    return parsed;
}

function getRedisClient(): Redis | null {
    if (redisClient) {
        return redisClient;
    }
    const redisURL = process.env.REDIS_URL?.trim();
    if (!redisURL) {
        return null;
    }
    redisClient = new Redis(redisURL, {
        lazyConnect: true,
        connectTimeout: 3000,
        maxRetriesPerRequest: 1,
        enableOfflineQueue: false,
    });
    redisClient.on('error', (error) => {
        console.error('[dashboard.summary] redis error:', error.message);
    });
    return redisClient;
}

function toText(value: unknown): string {
    if (typeof value === 'string') {
        return value;
    }
    if (typeof value === 'number') {
        return String(value);
    }
    if (Buffer.isBuffer(value)) {
        return value.toString('utf8');
    }
    return '';
}

function toInt(value: unknown): number | null {
    if (typeof value === 'number' && Number.isFinite(value)) {
        return Math.trunc(value);
    }
    if (typeof value === 'string') {
        const parsed = Number.parseInt(value, 10);
        return Number.isFinite(parsed) ? parsed : null;
    }
    if (Buffer.isBuffer(value)) {
        const parsed = Number.parseInt(value.toString('utf8'), 10);
        return Number.isFinite(parsed) ? parsed : null;
    }
    return null;
}

function parseForwarderGroup(raw: unknown): { lag: number | null; pending: number | null } {
    if (!Array.isArray(raw)) {
        return { lag: null, pending: null };
    }
    for (const entry of raw) {
        if (!Array.isArray(entry)) {
            continue;
        }
        const row = new Map<string, unknown>();
        for (let i = 0; i + 1 < entry.length; i += 2) {
            row.set(toText(entry[i]).toLowerCase(), entry[i + 1]);
        }
        if (toText(row.get('name')) !== FORWARDER_GROUP) {
            continue;
        }
        return {
            lag: toInt(row.get('lag')),
            pending: toInt(row.get('pending')),
        };
    }
    return { lag: null, pending: null };
}

export async function GET(request: Request) {
    const permissionError = requirePermission(request, 'events:read');
    if (permissionError) {
        return permissionError;
    }
    const organizationID = requireOrganizationID(request);
    if (typeof organizationID !== 'string') {
        return organizationID;
    }
    const endpointScope = getRequestEndpointScope(request);
    const windowMinutes = parseWindowMinutes(new URL(request.url).searchParams.get('window_minutes'));

    try {
        const summaryResult = await pool.query(
            `WITH scoped_deliveries AS (
                SELECT d.status, d.response_time_ms
                FROM deliveries d
                JOIN events e ON e.id = d.event_id
                JOIN endpoints ep ON ep.id = e.endpoint_id
                WHERE ep.organization_id = $1::uuid
                  AND d.created_at >= NOW() - ($2::int * INTERVAL '1 minute')
                  AND ($3::text[] IS NULL OR ep.slug = ANY($3::text[]))
            )
            SELECT
                COUNT(*)::bigint AS deliveries_total,
                COUNT(*) FILTER (WHERE status = 'SUCCESS')::bigint AS deliveries_success,
                COUNT(*) FILTER (WHERE status = 'FAILED')::bigint AS deliveries_failed,
                COUNT(*) FILTER (WHERE status = 'FILTERED')::bigint AS deliveries_filtered,
                COUNT(*) FILTER (WHERE status IN ('PENDING_RETRY', 'RETRY_IN_PROGRESS'))::bigint AS deliveries_retrying,
                percentile_cont(0.95) WITHIN GROUP (ORDER BY response_time_ms) FILTER (WHERE response_time_ms IS NOT NULL) AS latency_p95_ms,
                percentile_cont(0.99) WITHIN GROUP (ORDER BY response_time_ms) FILTER (WHERE response_time_ms IS NOT NULL) AS latency_p99_ms
            FROM scoped_deliveries`,
            [organizationID, windowMinutes, endpointScope],
        );

        const topFailedResult = await pool.query(
            `SELECT
                ep.slug,
                COUNT(*)::bigint AS failed_deliveries,
                MAX(d.created_at) AS last_failed_at
            FROM deliveries d
            JOIN events e ON e.id = d.event_id
            JOIN endpoints ep ON ep.id = e.endpoint_id
            WHERE ep.organization_id = $1::uuid
              AND d.status = 'FAILED'
              AND d.created_at >= NOW() - ($2::int * INTERVAL '1 minute')
              AND ($3::text[] IS NULL OR ep.slug = ANY($3::text[]))
            GROUP BY ep.slug
            ORDER BY failed_deliveries DESC, last_failed_at DESC
            LIMIT 5`,
            [organizationID, windowMinutes, endpointScope],
        );

        const row = summaryResult.rows[0] ?? {};
        const deliveriesTotal = Number.parseInt(String(row.deliveries_total ?? '0'), 10) || 0;
        const deliveriesSuccess = Number.parseInt(String(row.deliveries_success ?? '0'), 10) || 0;
        const deliveriesFailed = Number.parseInt(String(row.deliveries_failed ?? '0'), 10) || 0;
        const deliveriesFiltered = Number.parseInt(String(row.deliveries_filtered ?? '0'), 10) || 0;
        const deliveriesRetrying = Number.parseInt(String(row.deliveries_retrying ?? '0'), 10) || 0;
        const deliveriesAttempted = Math.max(0, deliveriesTotal - deliveriesFiltered);
        const successRatePercent = deliveriesAttempted > 0
            ? Number(((deliveriesSuccess / deliveriesAttempted) * 100).toFixed(2))
            : 0;

        const topFailed = topFailedResult.rows.map((entry) => ({
            slug: String(entry.slug),
            failed_deliveries: Number.parseInt(String(entry.failed_deliveries ?? '0'), 10) || 0,
            last_failed_at: entry.last_failed_at ? new Date(entry.last_failed_at).toISOString() : null,
        }));

        let queueLag: number | null = null;
        let queuePending: number | null = null;
        let retryQueueDepth: number | null = null;
        let dlqDepth: number | null = null;

        const redis = getRedisClient();
        if (redis) {
            try {
                await ensureRedisConnected(redis);
                const [groupsRaw, retryDepthRaw, dlqDepthRaw] = await Promise.all([
                    redis.xinfo('GROUPS', STREAM_NAME),
                    redis.zcard(RETRY_ZSET_NAME),
                    redis.xlen(DLQ_STREAM_NAME),
                ]);
                const parsedGroup = parseForwarderGroup(groupsRaw);
                queueLag = parsedGroup.lag;
                queuePending = parsedGroup.pending;
                retryQueueDepth = Number.isFinite(Number(retryDepthRaw))
                    ? Number.parseInt(String(retryDepthRaw), 10)
                    : null;
                dlqDepth = Number.isFinite(Number(dlqDepthRaw))
                    ? Number.parseInt(String(dlqDepthRaw), 10)
                    : null;
            } catch (error) {
                console.error('[dashboard.summary] failed to read redis queue stats:', error);
            }
        }

        return NextResponse.json({
            window_minutes: windowMinutes,
            deliveries_total: deliveriesTotal,
            deliveries_success: deliveriesSuccess,
            deliveries_failed: deliveriesFailed,
            deliveries_filtered: deliveriesFiltered,
            deliveries_retrying: deliveriesRetrying,
            success_rate_percent: successRatePercent,
            latency_p95_ms: row.latency_p95_ms == null ? null : Math.round(Number(row.latency_p95_ms)),
            latency_p99_ms: row.latency_p99_ms == null ? null : Math.round(Number(row.latency_p99_ms)),
            queue_lag: queueLag,
            queue_pending: queuePending,
            retry_queue_depth: retryQueueDepth,
            dlq_depth: dlqDepth,
            top_failed_endpoints: topFailed,
        });
    } catch (error) {
        console.error('[dashboard.summary] failed to build summary:', error);
        return NextResponse.json({ error: 'Failed to build dashboard summary' }, { status: 500 });
    }
}
