import { NextResponse } from 'next/server';
import { POST as replaySingleDelivery } from '@/app/api/v1/deliveries/[id]/replay/route';
import {
    getRequestAuthRole,
    getRequestKeyID,
    requireOrganizationID,
    requirePermission,
} from '@/lib/requestAuth';
import { recordAuditEventSafe } from '@/lib/audit';

const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

type ReplayBulkResult = {
    delivery_id: string;
    status: number;
    replay_delivery_id: string | null;
    code: string | null;
    error: string | null;
};

function clampInt(
    valueRaw: string | undefined,
    fallback: number,
    min: number,
    max: number,
): number {
    const parsed = Number(valueRaw ?? '');
    if (!Number.isFinite(parsed)) {
        return fallback;
    }
    const normalized = Math.trunc(parsed);
    if (normalized < min) {
        return min;
    }
    if (normalized > max) {
        return max;
    }
    return normalized;
}

function getReplayBulkMaxItems(): number {
    return clampInt(
        process.env.MANAGEMENT_REPLAY_BULK_MAX_ITEMS,
        50,
        1,
        200,
    );
}

function getReplayBulkMaxConcurrency(): number {
    return clampInt(
        process.env.MANAGEMENT_REPLAY_BULK_MAX_CONCURRENCY,
        5,
        1,
        20,
    );
}

function parseDeliveryIDs(
    value: unknown,
    maxItems: number,
): { deliveryIDs: string[]; error: string | null } {
    if (!Array.isArray(value)) {
        return { deliveryIDs: [], error: 'delivery_ids must be an array of UUIDs' };
    }
    if (value.length === 0) {
        return { deliveryIDs: [], error: 'delivery_ids must contain at least one UUID' };
    }
    if (value.length > maxItems) {
        return {
            deliveryIDs: [],
            error: `delivery_ids length must be <= ${maxItems}`,
        };
    }

    const seen = new Set<string>();
    const deliveryIDs: string[] = [];
    for (const item of value) {
        if (typeof item !== 'string') {
            return { deliveryIDs: [], error: 'delivery_ids must contain string UUID values' };
        }
        const normalized = item.trim().toLowerCase();
        if (!UUID_REGEX.test(normalized)) {
            return { deliveryIDs: [], error: `invalid delivery id: ${item}` };
        }
        if (seen.has(normalized)) {
            continue;
        }
        seen.add(normalized);
        deliveryIDs.push(normalized);
    }

    if (deliveryIDs.length === 0) {
        return { deliveryIDs: [], error: 'delivery_ids must contain at least one UUID' };
    }
    return { deliveryIDs, error: null };
}

async function runSingleReplay(
    request: Request,
    deliveryID: string,
): Promise<ReplayBulkResult> {
    try {
        const replayURL = new URL(`/api/v1/deliveries/${deliveryID}/replay`, request.url);
        const replayRequest = new Request(replayURL, {
            method: 'POST',
            headers: new Headers(request.headers),
        });
        const response = await replaySingleDelivery(replayRequest, {
            params: Promise.resolve({ id: deliveryID }),
        });
        const payload = await response.json().catch(() => ({}));
        const replayDeliveryID =
            typeof (payload as { delivery_id?: unknown }).delivery_id === 'string'
                ? String((payload as { delivery_id: string }).delivery_id)
                : null;
        const code =
            typeof (payload as { code?: unknown }).code === 'string'
                ? String((payload as { code: string }).code)
                : null;
        const error =
            typeof (payload as { error?: unknown }).error === 'string'
                ? String((payload as { error: string }).error)
                : typeof (payload as { message?: unknown }).message === 'string' && !response.ok
                  ? String((payload as { message: string }).message)
                  : null;
        return {
            delivery_id: deliveryID,
            status: response.status,
            replay_delivery_id: replayDeliveryID,
            code,
            error,
        };
    } catch (error) {
        return {
            delivery_id: deliveryID,
            status: 500,
            replay_delivery_id: null,
            code: null,
            error: error instanceof Error ? error.message : 'unexpected_replay_error',
        };
    }
}

export async function POST(request: Request) {
    const permissionError = requirePermission(request, 'deliveries:replay');
    if (permissionError) {
        return permissionError;
    }
    const organizationID = requireOrganizationID(request);
    if (typeof organizationID !== 'string') {
        return organizationID;
    }

    const actorRole = getRequestAuthRole(request);
    const actorKeyID = getRequestKeyID(request);

    let parsedBody: unknown;
    try {
        parsedBody = await request.json();
    } catch {
        await recordAuditEventSafe({
            organizationId: organizationID,
            actorRole,
            actorKeyId: actorKeyID,
            action: 'delivery.replay.bulk',
            resourceType: 'delivery',
            outcome: 'denied',
            metadata: {
                reason: 'invalid_json_body',
            },
        });
        return NextResponse.json({ error: 'Invalid JSON body' }, { status: 400 });
    }

    const maxItems = getReplayBulkMaxItems();
    const maxConcurrency = getReplayBulkMaxConcurrency();
    const parsedIDs = parseDeliveryIDs(
        (parsedBody as { delivery_ids?: unknown } | null)?.delivery_ids,
        maxItems,
    );
    if (parsedIDs.error) {
        await recordAuditEventSafe({
            organizationId: organizationID,
            actorRole,
            actorKeyId: actorKeyID,
            action: 'delivery.replay.bulk',
            resourceType: 'delivery',
            outcome: 'denied',
            metadata: {
                reason: 'invalid_delivery_ids',
                detail: parsedIDs.error,
            },
        });
        return NextResponse.json({ error: parsedIDs.error }, { status: 400 });
    }

    const deliveryIDs = parsedIDs.deliveryIDs;
    const results = new Array<ReplayBulkResult>(deliveryIDs.length);
    const workerCount = Math.min(maxConcurrency, deliveryIDs.length);
    let cursor = 0;

    await Promise.all(
        Array.from({ length: workerCount }, async () => {
            while (true) {
                const currentIndex = cursor;
                cursor += 1;
                if (currentIndex >= deliveryIDs.length) {
                    return;
                }
                const deliveryID = deliveryIDs[currentIndex];
                results[currentIndex] = await runSingleReplay(request, deliveryID);
            }
        }),
    );

    const queuedResults = results.filter(
        (entry) => entry.status === 202 && Boolean(entry.replay_delivery_id),
    );
    const failedResults = results.filter(
        (entry) => !(entry.status === 202 && Boolean(entry.replay_delivery_id)),
    );

    const queuedCount = queuedResults.length;
    const failedCount = failedResults.length;
    const failedSample = failedResults.slice(0, 15).map((entry) => ({
        delivery_id: entry.delivery_id,
        status: entry.status,
        code: entry.code,
        error: entry.error,
    }));

    const outcome =
        queuedCount > 0 ? 'success' : failedResults.some((entry) => entry.status >= 500) ? 'error' : 'denied';
    await recordAuditEventSafe({
        organizationId: organizationID,
        actorRole,
        actorKeyId: actorKeyID,
        action: 'delivery.replay.bulk',
        resourceType: 'delivery',
        outcome,
        metadata: {
            requested_count: deliveryIDs.length,
            queued_count: queuedCount,
            failed_count: failedCount,
            failed_sample: failedSample,
        },
    });

    let responseStatus = 202;
    if (queuedCount > 0 && failedCount > 0) {
        responseStatus = 207;
    } else if (queuedCount === 0 && failedCount > 0) {
        if (failedResults.every((entry) => entry.status === 429)) {
            responseStatus = 429;
        } else if (failedResults.some((entry) => entry.status >= 500)) {
            responseStatus = 500;
        } else {
            responseStatus = 400;
        }
    }

    return NextResponse.json(
        {
            message:
                failedCount === 0
                    ? 'Replay queued for all deliveries'
                    : queuedCount === 0
                      ? 'Failed to queue replay for requested deliveries'
                      : 'Replay queued partially',
            requested_count: deliveryIDs.length,
            queued_count: queuedCount,
            failed_count: failedCount,
            results,
        },
        {
            status: responseStatus,
            headers:
                responseStatus === 429
                    ? {
                          'Retry-After': '60',
                      }
                    : undefined,
        },
    );
}
