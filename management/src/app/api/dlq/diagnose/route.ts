import { NextResponse } from 'next/server';
import pool from '@/lib/db';
import { recordAuditEventSafe } from '@/lib/audit';
import {
    diagnoseDlqHeuristic,
    diagnoseDlqWithGrok,
    DlqDiagnosticsDisabledError,
    DlqDiagnosticsUpstreamError,
    loadDlqDiagnosticsConfig,
} from '@/lib/dlqDiagnostics';
import { decryptHeadersFromDB, decryptPayloadFromDB } from '@/lib/encryption';
import {
    getRequestAuthRole,
    getRequestEndpointScope,
    getRequestKeyID,
    requireOrganizationID,
    requirePermission,
    requestHasPermission,
} from '@/lib/requestAuth';

const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function normalizeStringMap(raw: unknown): Record<string, string[]> {
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
        return {};
    }
    const output: Record<string, string[]> = {};
    for (const [key, value] of Object.entries(raw as Record<string, unknown>)) {
        if (Array.isArray(value)) {
            output[key] = value.map((item) => String(item));
        } else if (value != null) {
            output[key] = [String(value)];
        }
    }
    return output;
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

    const config = loadDlqDiagnosticsConfig();
    return NextResponse.json({
        enabled: config.enabled,
        provider: config.provider,
        model: config.enabled ? config.model : null,
    });
}

export async function POST(request: Request) {
    const permissionError = requirePermission(request, 'events:read');
    if (permissionError) {
        return permissionError;
    }
    const organizationID = requireOrganizationID(request);
    if (typeof organizationID !== 'string') {
        return organizationID;
    }

    const endpointScope = getRequestEndpointScope(request);
    const actorRole = getRequestAuthRole(request);
    const actorKeyID = getRequestKeyID(request);

    const config = loadDlqDiagnosticsConfig();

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

    const rawMode = typeof body.mode === 'string' ? body.mode.trim().toLowerCase() : 'ai';
    const useHeuristic = rawMode === 'heuristic' || (rawMode === 'auto' && !config.enabled);

    if (!useHeuristic && !config.enabled) {
        return NextResponse.json(
            {
                error: 'AI DLQ diagnostics is disabled. Set XAI_API_KEY, OPENAI_API_KEY, or HOOKGUARD_AI_API_KEY on the management service — or pass mode="heuristic" for instant local SRE triage.',
                code: 'AI_DIAGNOSTICS_DISABLED',
            },
            { status: 503 },
        );
    }

    const deliveryId = typeof body.delivery_id === 'string' ? body.delivery_id.trim() : '';
    const eventId = typeof body.event_id === 'string' ? body.event_id.trim() : '';
    const dlqReason =
        typeof body.dlq_reason === 'string' && body.dlq_reason.trim()
            ? body.dlq_reason.trim().slice(0, 256)
            : null;
    const dlqError =
        typeof body.dlq_error === 'string' && body.dlq_error.trim()
            ? body.dlq_error.trim().slice(0, 1024)
            : null;

    if (!deliveryId && !eventId) {
        return NextResponse.json(
            { error: 'Either delivery_id or event_id is required' },
            { status: 400 },
        );
    }
    if (deliveryId && !UUID_REGEX.test(deliveryId)) {
        return NextResponse.json({ error: 'Invalid delivery_id format' }, { status: 400 });
    }
    if (eventId && !UUID_REGEX.test(eventId)) {
        return NextResponse.json({ error: 'Invalid event_id format' }, { status: 400 });
    }
    if (endpointScope && endpointScope.length === 0) {
        return NextResponse.json({ error: 'Delivery or event not found' }, { status: 404 });
    }

    try {
        const canReadPayload = requestHasPermission(request, 'events:payload:read');
        const query = deliveryId
            ? `SELECT
                    d.id::text AS delivery_id,
                    e.id::text AS event_id,
                    ep.slug AS endpoint_slug,
                    COALESCE(d.target_url, ep.target_url) AS target_url,
                    e.http_method,
                    d.status,
                    d.response_status_code,
                    d.response_time_ms,
                    d.response_body,
                    d.retry_count,
                    e.headers,
                    e.query_params,
                    e.payload_size_bytes,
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
               LIMIT 1`
            : `SELECT
                    d.id::text AS delivery_id,
                    e.id::text AS event_id,
                    ep.slug AS endpoint_slug,
                    COALESCE(d.target_url, ep.target_url) AS target_url,
                    e.http_method,
                    d.status,
                    d.response_status_code,
                    d.response_time_ms,
                    d.response_body,
                    d.retry_count,
                    e.headers,
                    e.query_params,
                    e.payload_size_bytes,
                    (COALESCE(p.payload, e.payload) IS NOT NULL) AS has_payload,
                    COALESCE(p.payload, e.payload) AS payload,
                    COALESCE(p.payload_nonce, e.payload_nonce) AS payload_nonce,
                    COALESCE(p.encryption_version, e.encryption_version) AS encryption_version
               FROM events e
               JOIN endpoints ep ON ep.id = e.endpoint_id
               LEFT JOIN LATERAL (
                   SELECT id, target_url, status, response_status_code, response_time_ms, response_body, retry_count
                   FROM deliveries
                   WHERE event_id = e.id
                   ORDER BY created_at DESC
                   LIMIT 1
               ) d ON true
               LEFT JOIN event_payloads p ON p.event_id = e.id AND p.created_at = e.created_at
               WHERE e.id = $1::uuid
                 AND ep.organization_id = $2::uuid
                 AND ($3::text[] IS NULL OR ep.slug = ANY($3::text[]))
               LIMIT 1`;

        const result = await pool.query(query, [
            deliveryId || eventId,
            organizationID,
            endpointScope,
        ]);

        if (result.rowCount === 0) {
            return NextResponse.json({ error: 'Delivery or event not found' }, { status: 404 });
        }

        const row = result.rows[0];
        const encryptionVersion =
            typeof row.encryption_version === 'string' && row.encryption_version.trim()
                ? row.encryption_version.trim()
                : null;

        let decryptedHeaders: Record<string, string[]> = {};
        try {
            decryptedHeaders = decryptHeadersFromDB(row.headers, encryptionVersion);
        } catch {
            decryptedHeaders = {};
        }

        let payloadText: string | null = null;
        if (canReadPayload && row.has_payload) {
            try {
                const decryptedPayload = decryptPayloadFromDB(
                    row.payload instanceof Buffer ? row.payload : null,
                    row.payload_nonce instanceof Buffer ? row.payload_nonce : null,
                    encryptionVersion,
                );
                if (decryptedPayload) {
                    payloadText = decryptedPayload.subarray(0, 8192).toString('utf8');
                }
            } catch {
                payloadText = null;
            }
        }

        const diagnosticInput = {
            delivery_id: row.delivery_id ?? null,
            event_id: String(row.event_id),
            endpoint_slug: String(row.endpoint_slug),
            target_url: String(row.target_url),
            http_method: String(row.http_method ?? 'POST'),
            status: row.status ? String(row.status) : null,
            response_status_code:
                row.response_status_code == null ? null : Number(row.response_status_code),
            response_time_ms:
                row.response_time_ms == null ? null : Number(row.response_time_ms),
            response_body: row.response_body == null ? null : String(row.response_body),
            retry_count: row.retry_count == null ? null : Number(row.retry_count),
            dlq_reason: dlqReason,
            dlq_error: dlqError,
            headers: decryptedHeaders,
            query_params: normalizeStringMap(row.query_params),
            payload_text: payloadText,
            payload_size_bytes: Math.max(0, Number(row.payload_size_bytes ?? 0) || 0),
        };

        const diagnosis = useHeuristic
            ? diagnoseDlqHeuristic(diagnosticInput)
            : await diagnoseDlqWithGrok(diagnosticInput, { config });

        await recordAuditEventSafe({
            organizationId: organizationID,
            actorRole,
            actorKeyId: actorKeyID,
            action: 'dlq.diagnose',
            resourceType: 'delivery',
            resourceId: diagnosis.delivery_id ?? diagnosis.event_id,
            outcome: 'success',
            metadata: {
                provider: diagnosis.provider,
                model: diagnosis.model,
                category: diagnosis.diagnosis.category,
                safe_to_replay: diagnosis.diagnosis.safe_to_replay,
                headers_redacted: diagnosis.redaction.headers_redacted,
            },
        });

        return NextResponse.json(diagnosis);
    } catch (error) {
        if (error instanceof DlqDiagnosticsDisabledError) {
            return NextResponse.json(
                { error: error.message, code: error.code },
                { status: 503 },
            );
        }
        if (error instanceof DlqDiagnosticsUpstreamError) {
            await recordAuditEventSafe({
                organizationId: organizationID,
                actorRole,
                actorKeyId: actorKeyID,
                action: 'dlq.diagnose',
                resourceType: 'delivery',
                resourceId: deliveryId || eventId,
                outcome: 'error',
                metadata: { error: error.message },
            });
            return NextResponse.json(
                { error: error.message, code: 'AI_DIAGNOSTICS_UPSTREAM_ERROR' },
                { status: error.status },
            );
        }
        console.error('[dlq.diagnose] unexpected failure:', error);
        return NextResponse.json(
            { error: 'Failed to diagnose DLQ delivery' },
            { status: 500 },
        );
    }
}
