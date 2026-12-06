import { createHmac, randomUUID, timingSafeEqual } from 'crypto';
import {
    DEFAULT_ORGANIZATION_ID,
    HookGuardPermission,
    HookGuardRole,
    normalizeEndpointScope,
    normalizeOrganizationID,
    normalizePermissions,
    normalizeRole,
} from '@/lib/rbac';

const SESSION_EXPIRY_SECONDS = 7 * 24 * 60 * 60; // 7 days

export type SessionPayload = {
    nonce: string;
    exp: number;
    role: HookGuardRole;
    permissions: HookGuardPermission[];
    endpointScope: string[] | null;
    organizationId: string;
    keyId: string;
};

/**
 * Creates a stateless, HMAC-signed session token.
 * Tokens are self-contained and do not require a server-side store,
 * making them safe for multi-instance deployments.
 */
export function createSessionToken(
    secret: string,
    role: HookGuardRole,
    permissions: HookGuardPermission[],
    endpointScope: string[] | null,
    organizationId: string,
    keyId: string,
): string {
    const payload = Buffer.from(JSON.stringify({
        nonce: randomUUID(),
        exp: Math.floor(Date.now() / 1000) + SESSION_EXPIRY_SECONDS,
        role,
        perms: normalizePermissions(permissions, role),
        endpoint_slugs: normalizeEndpointScope(endpointScope),
        org: normalizeOrganizationID(organizationId),
        key_id: keyId || 'unknown',
    })).toString('base64url');
    const sig = createHmac('sha256', secret).update(payload).digest('base64url');
    return `${payload}.${sig}`;
}

/**
 * Verifies a session token against the secret.
 * Uses constant-time comparison to prevent timing attacks.
 */
export function readSessionToken(token: string, secret: string): SessionPayload | null {
    const dotIndex = token.lastIndexOf('.');
    if (dotIndex === -1) return null;
    const payload = token.slice(0, dotIndex);
    const sig = token.slice(dotIndex + 1);
    try {
        const expectedSig = createHmac('sha256', secret).update(payload).digest('base64url');
        const sigBuf = Buffer.from(sig, 'base64url');
        const expectedBuf = Buffer.from(expectedSig, 'base64url');
        if (sigBuf.length !== expectedBuf.length) return null;
        if (!timingSafeEqual(sigBuf, expectedBuf)) return null;
        const data = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8')) as {
            nonce?: unknown;
            exp?: unknown;
            role?: unknown;
            perms?: unknown;
            endpoint_slugs?: unknown;
            org?: unknown;
            key_id?: unknown;
        };
        if (typeof data.nonce !== 'string' || typeof data.exp !== 'number') {
            return null;
        }
        if (
            data.endpoint_slugs !== undefined &&
            data.endpoint_slugs !== null &&
            !Array.isArray(data.endpoint_slugs)
        ) {
            return null;
        }
        if (data.exp <= Math.floor(Date.now() / 1000)) {
            return null;
        }
        return {
            nonce: data.nonce,
            exp: data.exp,
            // Backward-compatible default for old tokens that predate role claim.
            role: normalizeRole(data.role),
            permissions: normalizePermissions(data.perms, normalizeRole(data.role)),
            endpointScope: normalizeEndpointScope(data.endpoint_slugs),
            organizationId: normalizeOrganizationID(data.org ?? DEFAULT_ORGANIZATION_ID),
            keyId: typeof data.key_id === 'string' && data.key_id.trim() ? data.key_id : 'legacy',
        };
    } catch {
        return null;
    }
}

export function verifySessionToken(token: string, secret: string): boolean {
    return readSessionToken(token, secret) !== null;
}
