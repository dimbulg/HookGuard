import { NextResponse } from 'next/server';
import { requireOrganizationID, requirePermission } from '@/lib/requestAuth';
import { normalizeIngressProvider } from '@/lib/providers';
import {
    evaluateFilterRules,
    extractIdempotencyKey,
    validateFilterRules,
} from '@/lib/filterRules';

const MAX_SIMULATE_PAYLOAD_BYTES = 64 * 1024;

export async function POST(request: Request) {
    const permissionError = requirePermission(request, 'endpoints:read');
    if (permissionError) return permissionError;

    const organizationID = requireOrganizationID(request);
    if (typeof organizationID !== 'string') return organizationID;

    let body: Record<string, unknown>;
    try {
        const parsed = await request.json();
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
            return NextResponse.json({ error: 'Request body must be a JSON object' }, { status: 400 });
        }
        body = parsed as Record<string, unknown>;
    } catch {
        return NextResponse.json({ error: 'Invalid JSON request body' }, { status: 400 });
    }

    const provider = normalizeIngressProvider(body.provider);
    if (!provider) {
        return NextResponse.json({ error: 'Unsupported provider' }, { status: 400 });
    }

    let payloadText = '';
    if (typeof body.payload === 'string') {
        payloadText = body.payload;
    } else if (body.payload !== undefined && body.payload !== null) {
        payloadText = JSON.stringify(body.payload);
    }
    if (Buffer.byteLength(payloadText, 'utf8') > MAX_SIMULATE_PAYLOAD_BYTES) {
        return NextResponse.json(
            { error: `payload exceeds max simulate size (${MAX_SIMULATE_PAYLOAD_BYTES} bytes)` },
            { status: 400 },
        );
    }

    const headers: Record<string, string | string[]> = {};
    if (body.headers && typeof body.headers === 'object' && !Array.isArray(body.headers)) {
        for (const [k, v] of Object.entries(body.headers as Record<string, unknown>)) {
            if (typeof v === 'string') {
                headers[k] = v;
            } else if (Array.isArray(v)) {
                headers[k] = v.filter((item): item is string => typeof item === 'string');
            }
        }
    }

    const validatedRules = validateFilterRules(body.filter_rules);
    if (validatedRules.error) {
        return NextResponse.json({ error: validatedRules.error }, { status: 400 });
    }

    const dedupeWindowSec =
        typeof body.dedupe_window_sec === 'number' && Number.isFinite(body.dedupe_window_sec)
            ? Math.max(0, Math.min(86_400, Math.trunc(body.dedupe_window_sec)))
            : 0;

    const filterResult = evaluateFilterRules(validatedRules.value, headers, payloadText);
    const idempotencyKey = extractIdempotencyKey(provider, headers, payloadText);

    return NextResponse.json({
        provider,
        event_type: filterResult.event_type || null,
        idempotency_key: idempotencyKey,
        dedupe_enabled: dedupeWindowSec > 0,
        dedupe_window_sec: dedupeWindowSec,
        filter_matched: filterResult.matched,
        filter_reason: filterResult.reason || null,
        delivery_outcome: filterResult.matched ? 'DELIVER' : 'FILTERED',
    });
}
