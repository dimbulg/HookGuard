import pool from '@/lib/db';
import { HookGuardRole } from '@/lib/rbac';

const REDACTED = '[REDACTED]';
const MAX_METADATA_JSON_BYTES = 16 * 1024;
const MAX_STRING_BYTES = 1024;
const MAX_ARRAY_ITEMS = 64;
const MAX_OBJECT_KEYS = 64;

const sensitiveKeyPatterns = [
    /secret/i,
    /token/i,
    /password/i,
    /authorization/i,
    /cookie/i,
    /signature/i,
    /^key$/i,
    /api[-_]?key/i,
];

export type AuditOutcome = 'success' | 'denied' | 'error';

export type AuditEvent = {
    organizationId: string | null;
    actorRole: HookGuardRole | null;
    actorKeyId: string | null;
    action: string;
    resourceType: string;
    resourceId?: string | null;
    outcome: AuditOutcome;
    metadata?: Record<string, unknown> | null;
};

function truncateString(value: string, maxBytes: number): string {
    const buf = Buffer.from(value, 'utf8');
    if (buf.length <= maxBytes) {
        return value;
    }
    return buf.subarray(0, maxBytes).toString('utf8');
}

function shouldRedactKey(key: string): boolean {
    for (const pattern of sensitiveKeyPatterns) {
        if (pattern.test(key)) {
            return true;
        }
    }
    return false;
}

function sanitizeMetadataValue(value: unknown, depth: number): unknown {
    if (depth > 4) {
        return '[DEPTH_LIMIT]';
    }
    if (value == null) {
        return null;
    }
    if (typeof value === 'string') {
        return truncateString(value, MAX_STRING_BYTES);
    }
    if (
        typeof value === 'number' ||
        typeof value === 'boolean'
    ) {
        return value;
    }
    if (typeof value === 'bigint') {
        return value.toString();
    }
    if (value instanceof Date) {
        return value.toISOString();
    }
    if (Array.isArray(value)) {
        const items = value.slice(0, MAX_ARRAY_ITEMS);
        return items.map((item) => sanitizeMetadataValue(item, depth + 1));
    }
    if (
        value instanceof Uint8Array ||
        Buffer.isBuffer(value)
    ) {
        const bytes = value as Uint8Array;
        return `[binary:${bytes.byteLength}]`;
    }
    if (typeof value === 'object') {
        const input = value as Record<string, unknown>;
        const output: Record<string, unknown> = {};
        const keys = Object.keys(input).slice(0, MAX_OBJECT_KEYS);
        for (const key of keys) {
            if (shouldRedactKey(key)) {
                output[key] = REDACTED;
                continue;
            }
            output[key] = sanitizeMetadataValue(input[key], depth + 1);
        }
        return output;
    }
    return String(value);
}

function sanitizeMetadata(
    metadata: Record<string, unknown> | null | undefined,
): Record<string, unknown> {
    if (!metadata || typeof metadata !== 'object') {
        return {};
    }
    const sanitized = sanitizeMetadataValue(metadata, 0);
    if (!sanitized || typeof sanitized !== 'object' || Array.isArray(sanitized)) {
        return {};
    }

    let json = '{}';
    try {
        json = JSON.stringify(sanitized);
    } catch {
        return { truncated: true, reason: 'stringify_failed' };
    }

    const jsonBytes = Buffer.byteLength(json, 'utf8');
    if (jsonBytes <= MAX_METADATA_JSON_BYTES) {
        return sanitized as Record<string, unknown>;
    }

    return {
        truncated: true,
        reason: 'metadata_too_large',
        original_size_bytes: jsonBytes,
    };
}

export async function recordAuditEvent(event: AuditEvent): Promise<void> {
    const action = event.action.trim();
    const resourceType = event.resourceType.trim();
    if (!action || !resourceType) {
        throw new Error('audit action and resourceType are required');
    }

    const actorKeyId = event.actorKeyId?.trim() || null;
    const resourceId = event.resourceId?.trim() || null;
    const metadata = sanitizeMetadata(event.metadata);

    await pool.query(
        `
        INSERT INTO management_audit_log (
            organization_id,
            actor_key_id,
            actor_role,
            action,
            resource_type,
            resource_id,
            outcome,
            metadata
        )
        VALUES ($1::uuid, $2, $3, $4, $5, $6, $7, $8::jsonb)
        `,
        [
            event.organizationId,
            actorKeyId,
            event.actorRole,
            action,
            resourceType,
            resourceId,
            event.outcome,
            JSON.stringify(metadata),
        ],
    );
}

export async function recordAuditEventSafe(event: AuditEvent): Promise<void> {
    try {
        await recordAuditEvent(event);
    } catch (error) {
        console.error('Failed to write management audit event:', {
            action: event.action,
            resource_type: event.resourceType,
            outcome: event.outcome,
            error,
        });
    }
}
