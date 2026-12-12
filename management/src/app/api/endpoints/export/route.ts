import { NextResponse } from 'next/server';
import pool from '@/lib/db';
import {
    getRequestEndpointScope,
    requireOrganizationID,
    requirePermission,
} from '@/lib/requestAuth';

export async function GET(request: Request) {
    const permissionError = requirePermission(request, 'endpoints:read');
    if (permissionError) return permissionError;

    const organizationID = requireOrganizationID(request);
    if (typeof organizationID !== 'string') return organizationID;

    const endpointScope = getRequestEndpointScope(request);
    if (endpointScope && endpointScope.length === 0) {
        return NextResponse.json({
            version: 'hookguard/v1',
            exported_at: new Date().toISOString(),
            organization_id: organizationID,
            endpoints: [],
        });
    }

    try {
        const params: Array<string | string[]> = [organizationID];
        let sql = `
            SELECT
                slug,
                target_url,
                is_active,
                COALESCE(ingress_provider, 'generic') AS ingress_provider,
                ingress_signature_header,
                COALESCE(ingress_timestamp_tolerance_sec, 300) AS ingress_timestamp_tolerance_sec,
                COALESCE(ingress_dedupe_window_sec, 0) AS ingress_dedupe_window_sec,
                delivery_filter_rules,
                delivery_timeout_ms,
                COALESCE(ingress_ip_allowlist, ARRAY[]::TEXT[]) AS ingress_ip_allowlist,
                COALESCE(ingress_content_type_allowlist, ARRAY[]::TEXT[]) AS ingress_content_type_allowlist,
                COALESCE(ingress_method_allowlist, ARRAY[]::TEXT[]) AS ingress_method_allowlist,
                ingress_max_payload_bytes,
                ingress_rate_limit_rps,
                delivery_circuit_breaker_threshold,
                delivery_circuit_breaker_open_seconds,
                ((ingress_hmac_secret IS NOT NULL AND ingress_hmac_secret <> '') OR ingress_hmac_secret_encrypted IS NOT NULL) AS hmac_enabled,
                (outbound_signing_secret_encrypted IS NOT NULL) AS outbound_signing_enabled,
                COALESCE(outbound_custom_header_keys, ARRAY[]::TEXT[]) AS outbound_custom_header_keys,
                COALESCE(
                    (
                        SELECT ARRAY_AGG(et.target_url ORDER BY et.created_at ASC, et.id ASC)
                        FROM endpoint_targets et
                        WHERE et.endpoint_id = endpoints.id
                          AND et.is_active = TRUE
                    ),
                    ARRAY[]::TEXT[]
                ) AS fanout_target_urls
            FROM endpoints
            WHERE organization_id = $1::uuid
        `;
        if (endpointScope) {
            params.push(endpointScope);
            sql += ' AND slug = ANY($2::text[])';
        }
        sql += ' ORDER BY slug ASC';

        const result = await pool.query(sql, params);
        const endpoints = result.rows.map((row) => ({
            slug: String(row.slug),
            target_url: String(row.target_url),
            fanout_target_urls: Array.isArray(row.fanout_target_urls) ? row.fanout_target_urls : [],
            is_active: Boolean(row.is_active),
            ingress_provider: String(row.ingress_provider || 'generic'),
            ingress_signature_header: row.ingress_signature_header ?? null,
            ingress_timestamp_tolerance_sec: Number(row.ingress_timestamp_tolerance_sec ?? 300),
            ingress_dedupe_window_sec: Number(row.ingress_dedupe_window_sec ?? 0),
            delivery_filter_rules: row.delivery_filter_rules ?? null,
            delivery_timeout_ms: row.delivery_timeout_ms ?? null,
            ingress_ip_allowlist: Array.isArray(row.ingress_ip_allowlist) ? row.ingress_ip_allowlist : [],
            ingress_content_type_allowlist: Array.isArray(row.ingress_content_type_allowlist)
                ? row.ingress_content_type_allowlist
                : [],
            ingress_method_allowlist: Array.isArray(row.ingress_method_allowlist)
                ? row.ingress_method_allowlist
                : [],
            ingress_max_payload_bytes: row.ingress_max_payload_bytes ?? null,
            ingress_rate_limit_rps: row.ingress_rate_limit_rps ?? null,
            delivery_circuit_breaker_threshold: Number(row.delivery_circuit_breaker_threshold ?? 0),
            delivery_circuit_breaker_open_seconds: Number(row.delivery_circuit_breaker_open_seconds ?? 60),
            hmac_enabled: Boolean(row.hmac_enabled),
            outbound_signing_enabled: Boolean(row.outbound_signing_enabled),
            outbound_custom_header_keys: Array.isArray(row.outbound_custom_header_keys)
                ? row.outbound_custom_header_keys
                : [],
        }));

        return NextResponse.json({
            version: 'hookguard/v1',
            exported_at: new Date().toISOString(),
            organization_id: organizationID,
            endpoints,
        });
    } catch (error) {
        console.error('Failed to export endpoints:', error);
        return NextResponse.json({ error: 'Failed to export endpoints' }, { status: 500 });
    }
}
