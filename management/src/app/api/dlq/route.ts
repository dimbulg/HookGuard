import { NextResponse } from 'next/server';
import Redis from 'ioredis';
import pool from '@/lib/db';
import { ensureRedisConnected } from '@/lib/redisConnect';
import {
    getRequestEndpointScope,
    requireOrganizationID,
    requirePermission,
} from '@/lib/requestAuth';

const DLQ_STREAM_NAME = 'events_dlq';
const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const STREAM_ID_REGEX = /^\d+-\d+$/;
const DEFAULT_LIMIT = 50;
const MAX_LIMIT = 200;
const MAX_SCAN_PAGES = 8;
const SEARCH_MAX_CHARS = 128;

type TenantDeliveryRecord = {
    deliveryID: string;
    eventID: string;
    slug: string;
};

type TenantEventRecord = {
    eventID: string;
    slug: string;
};

type ParsedDLQStreamEntry = {
    streamID: string;
    failedAt: string | null;
    reason: string;
    error: string | null;
    sourceStream: string | null;
    sourceConsumer: string | null;
    messageID: string | null;
    targetURL: string | null;
    slugHint: string | null;
    deliveryID: string | null;
    eventID: string | null;
};

let redisClient: Redis | null = null;

function parseLimit(value: string | null): number {
    if (!value) {
        return DEFAULT_LIMIT;
    }
    const parsed = Number.parseInt(value, 10);
    if (!Number.isFinite(parsed) || parsed <= 0) {
        return DEFAULT_LIMIT;
    }
    if (parsed > MAX_LIMIT) {
        return MAX_LIMIT;
    }
    return parsed;
}

function parseBoolean(value: string | null): boolean {
    if (!value) {
        return false;
    }
    const normalized = value.trim().toLowerCase();
    return normalized === '1' || normalized === 'true' || normalized === 'yes' || normalized === 'on';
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
        console.error('[dlq] redis error:', error.message);
    });
    return redisClient;
}

function parseFieldMap(raw: unknown): Record<string, string> {
    if (!Array.isArray(raw)) {
        return {};
    }
    const map: Record<string, string> = {};
    for (let i = 0; i + 1 < raw.length; i += 2) {
        const key = toText(raw[i]).trim();
        if (!key) {
            continue;
        }
        map[key] = toText(raw[i + 1]);
    }
    return map;
}

function parseDLQEntry(raw: unknown): ParsedDLQStreamEntry | null {
    if (!Array.isArray(raw) || raw.length < 2) {
        return null;
    }
    const streamID = toText(raw[0]).trim();
    if (!streamID || !STREAM_ID_REGEX.test(streamID)) {
        return null;
    }
    const fields = parseFieldMap(raw[1]);
    const deliveryIDRaw = fields.delivery_id?.trim().toLowerCase();
    const eventIDRaw = fields.event_id?.trim().toLowerCase();

    return {
        streamID,
        failedAt: fields.failed_at?.trim() || null,
        reason: fields.reason?.trim() || 'unknown',
        error: fields.error?.trim() || null,
        sourceStream: fields.source_stream?.trim() || null,
        sourceConsumer: fields.source_consumer?.trim() || null,
        messageID: fields.message_id?.trim() || null,
        targetURL: fields.target_url?.trim() || null,
        slugHint: fields.slug?.trim() || null,
        deliveryID: deliveryIDRaw && UUID_REGEX.test(deliveryIDRaw) ? deliveryIDRaw : null,
        eventID: eventIDRaw && UUID_REGEX.test(eventIDRaw) ? eventIDRaw : null,
    };
}

function toISODate(value: string | null): string | null {
    if (!value) {
        return null;
    }
    const date = new Date(value);
    if (Number.isNaN(date.getTime())) {
        return null;
    }
    return date.toISOString();
}

async function loadTenantDeliveryMap(
    deliveryIDs: string[],
    organizationID: string,
    endpointScope: string[] | null,
): Promise<Map<string, TenantDeliveryRecord>> {
    const map = new Map<string, TenantDeliveryRecord>();
    if (deliveryIDs.length === 0) {
        return map;
    }
    const result = await pool.query(
        `SELECT
            d.id::text AS delivery_id,
            e.id::text AS event_id,
            ep.slug
        FROM deliveries d
        JOIN events e ON e.id = d.event_id
        JOIN endpoints ep ON ep.id = e.endpoint_id
        WHERE d.id = ANY($1::uuid[])
          AND ep.organization_id = $2::uuid
          AND ($3::text[] IS NULL OR ep.slug = ANY($3::text[]))`,
        [deliveryIDs, organizationID, endpointScope],
    );
    for (const row of result.rows) {
        const deliveryID = String(row.delivery_id).trim().toLowerCase();
        if (!UUID_REGEX.test(deliveryID)) {
            continue;
        }
        map.set(deliveryID, {
            deliveryID,
            eventID: String(row.event_id).trim().toLowerCase(),
            slug: String(row.slug),
        });
    }
    return map;
}

async function loadTenantEventMap(
    eventIDs: string[],
    organizationID: string,
    endpointScope: string[] | null,
): Promise<Map<string, TenantEventRecord>> {
    const map = new Map<string, TenantEventRecord>();
    if (eventIDs.length === 0) {
        return map;
    }
    const result = await pool.query(
        `SELECT
            e.id::text AS event_id,
            ep.slug
        FROM events e
        JOIN endpoints ep ON ep.id = e.endpoint_id
        WHERE e.id = ANY($1::uuid[])
          AND ep.organization_id = $2::uuid
          AND ($3::text[] IS NULL OR ep.slug = ANY($3::text[]))`,
        [eventIDs, organizationID, endpointScope],
    );
    for (const row of result.rows) {
        const eventID = String(row.event_id).trim().toLowerCase();
        if (!UUID_REGEX.test(eventID)) {
            continue;
        }
        map.set(eventID, {
            eventID,
            slug: String(row.slug),
        });
    }
    return map;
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
    if (endpointScope && endpointScope.length === 0) {
        return NextResponse.json({ items: [], next_cursor: null });
    }

    const redis = getRedisClient();
    if (!redis) {
        return NextResponse.json(
            { error: 'DLQ unavailable: Redis is not configured' },
            { status: 503 },
        );
    }

    try {
        await ensureRedisConnected(redis);
        const url = new URL(request.url);
        const limit = parseLimit(url.searchParams.get('limit'));
        const cursor = url.searchParams.get('cursor')?.trim() ?? '';
        const reasonFilter = (url.searchParams.get('reason') ?? '').trim().toLowerCase();
        const endpointFilter = (url.searchParams.get('endpoint') ?? '').trim().toLowerCase();
        const searchFilter = (url.searchParams.get('search') ?? '')
            .trim()
            .toLowerCase()
            .slice(0, SEARCH_MAX_CHARS);
        const fromDate = parseOptionalISODate(url.searchParams.get('from'));
        const toDate = parseOptionalISODate(url.searchParams.get('to'));
        const replayableOnly = parseBoolean(url.searchParams.get('replayable_only'));

        if (cursor && !STREAM_ID_REGEX.test(cursor)) {
            return NextResponse.json({ error: 'Invalid cursor format' }, { status: 400 });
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

        const items: Array<Record<string, unknown>> = [];
        const scanCount = Math.min(Math.max(limit * 3, 50), 500);
        let scanCursor = cursor || '+';
        let previousCursor = cursor || '';
        let exhausted = false;

        for (let page = 0; page < MAX_SCAN_PAGES && items.length < limit; page += 1) {
            const raw = await redis.xrevrange(DLQ_STREAM_NAME, scanCursor, '-', 'COUNT', scanCount);
            if (!Array.isArray(raw) || raw.length === 0) {
                exhausted = true;
                break;
            }

            const pageEntries: ParsedDLQStreamEntry[] = [];
            for (const entry of raw) {
                const parsed = parseDLQEntry(entry);
                if (!parsed) {
                    continue;
                }
                if (previousCursor && parsed.streamID === previousCursor) {
                    continue;
                }
                pageEntries.push(parsed);
            }
            if (pageEntries.length === 0) {
                exhausted = true;
                break;
            }

            const pageDeliveryIDs = Array.from(
                new Set(pageEntries.map((entry) => entry.deliveryID).filter((id): id is string => Boolean(id))),
            );
            const pageEventIDs = Array.from(
                new Set(pageEntries.map((entry) => entry.eventID).filter((id): id is string => Boolean(id))),
            );

            const [deliveryMap, eventMap] = await Promise.all([
                loadTenantDeliveryMap(pageDeliveryIDs, organizationID, endpointScope),
                loadTenantEventMap(pageEventIDs, organizationID, endpointScope),
            ]);

            for (const entry of pageEntries) {
                if (items.length >= limit) {
                    break;
                }

                const deliveryRef = entry.deliveryID ? deliveryMap.get(entry.deliveryID) : undefined;
                const deliveryEventRef = deliveryRef ? eventMap.get(deliveryRef.eventID) : undefined;
                const eventRef = entry.eventID ? eventMap.get(entry.eventID) : undefined;
                if (!deliveryRef && !eventRef && !deliveryEventRef) {
                    continue;
                }

                const slug = deliveryRef?.slug ?? deliveryEventRef?.slug ?? eventRef?.slug ?? entry.slugHint;
                if (endpointFilter && (!slug || !slug.toLowerCase().includes(endpointFilter))) {
                    continue;
                }
                if (reasonFilter && !entry.reason.toLowerCase().includes(reasonFilter)) {
                    continue;
                }
                const failedAtISO = toISODate(entry.failedAt);
                if (fromDate) {
                    if (!failedAtISO || new Date(failedAtISO).getTime() < fromDate.getTime()) {
                        continue;
                    }
                }
                if (toDate) {
                    if (!failedAtISO || new Date(failedAtISO).getTime() > toDate.getTime()) {
                        continue;
                    }
                }
                if (searchFilter) {
                    const searchHaystack = [
                        entry.streamID,
                        entry.reason,
                        entry.error ?? '',
                        entry.deliveryID ?? '',
                        entry.eventID ?? '',
                        entry.messageID ?? '',
                        entry.targetURL ?? '',
                        entry.slugHint ?? '',
                        slug ?? '',
                        deliveryRef?.deliveryID ?? '',
                        deliveryRef?.eventID ?? '',
                    ]
                        .join(' ')
                        .toLowerCase();
                    if (!searchHaystack.includes(searchFilter)) {
                        continue;
                    }
                }

                const replayable = Boolean(deliveryRef && entry.deliveryID);
                if (replayableOnly && !replayable) {
                    continue;
                }

                items.push({
                    stream_id: entry.streamID,
                    failed_at: failedAtISO,
                    reason: entry.reason,
                    error: entry.error,
                    source_stream: entry.sourceStream,
                    source_consumer: entry.sourceConsumer,
                    message_id: entry.messageID,
                    target_url: entry.targetURL,
                    slug: slug ?? null,
                    delivery_id: deliveryRef?.deliveryID ?? null,
                    event_id: deliveryRef?.eventID ?? eventRef?.eventID ?? null,
                    replayable,
                });
            }

            const lastPageEntry = pageEntries[pageEntries.length - 1];
            previousCursor = lastPageEntry.streamID;
            scanCursor = lastPageEntry.streamID;
            if (raw.length < scanCount) {
                exhausted = true;
                break;
            }
        }

        let nextCursor: string | null = null;
        if (!exhausted && items.length > 0) {
            if (items.length === limit) {
                nextCursor = String(items[items.length - 1].stream_id);
            } else {
                nextCursor = previousCursor || null;
            }
        }

        return NextResponse.json({
            items,
            next_cursor: nextCursor,
        });
    } catch (error) {
        console.error('[dlq] failed to fetch DLQ entries:', error);
        return NextResponse.json({ error: 'Failed to fetch DLQ entries' }, { status: 500 });
    }
}
