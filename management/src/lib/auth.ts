import { timingSafeEqual } from 'crypto';
import { NextRequest, NextResponse } from 'next/server';
import { AuthCredential, loadAuthConfigFromEnv } from '@/lib/authConfig';
import { readSessionToken } from '@/lib/session';
import { HookGuardPermission, HookGuardRole } from '@/lib/rbac';

/**
 * Constant-time string comparison to prevent timing attacks.
 * Pads both buffers to the same length before comparing so that the
 * comparison always takes the same time regardless of input length,
 * preventing length-based timing side-channels.
 */
export function safeCompare(a: string, b: string): boolean {
    const bufA = Buffer.from(a);
    const bufB = Buffer.from(b);
    // Pad to the same length to avoid leaking length via early exit
    const len = Math.max(bufA.length, bufB.length);
    const paddedA = Buffer.concat([bufA, Buffer.alloc(len - bufA.length)]);
    const paddedB = Buffer.concat([bufB, Buffer.alloc(len - bufB.length)]);
    return timingSafeEqual(paddedA, paddedB) && bufA.length === bufB.length;
}

function parseBearerToken(authHeader: string | null): string | null {
    if (!authHeader) {
        return null;
    }
    const token = authHeader.replace(/^Bearer\s+/i, '').trim();
    return token || null;
}

export type AuthIdentity = {
    role: HookGuardRole;
    permissions: HookGuardPermission[];
    endpointScope: string[] | null;
    organizationId: string;
    keyId: string;
};

function resolveCredentialByToken(
    providedToken: string | null,
    credentials: AuthCredential[],
): AuthCredential | null {
    if (!providedToken) {
        return null;
    }
    for (const credential of credentials) {
        if (safeCompare(providedToken, credential.key)) {
            return credential;
        }
    }
    return null;
}

export function resolveAPIKeyIdentity(
    providedToken: string | null,
    authConfigArg?: ReturnType<typeof loadAuthConfigFromEnv>,
): AuthIdentity | null {
    let authConfig = authConfigArg;
    if (!authConfig) {
        try {
            authConfig = loadAuthConfigFromEnv();
        } catch {
            return null;
        }
    }

    const credential = resolveCredentialByToken(providedToken, authConfig.credentials);
    if (!credential) {
        return null;
    }

    return {
        role: credential.role,
        permissions: credential.permissions,
        endpointScope: credential.endpointScope,
        organizationId: credential.organizationId,
        keyId: credential.keyId,
    };
}

export function resolveRequestIdentity(request: NextRequest): AuthIdentity | null {
    let authConfig;
    try {
        authConfig = loadAuthConfigFromEnv();
    } catch {
        return null;
    }

    const bearerCredential = resolveCredentialByToken(
        parseBearerToken(request.headers.get('Authorization')),
        authConfig.credentials,
    );
    if (bearerCredential) {
        return {
            role: bearerCredential.role,
            permissions: bearerCredential.permissions,
            endpointScope: bearerCredential.endpointScope,
            organizationId: bearerCredential.organizationId,
            keyId: bearerCredential.keyId,
        };
    }

    const cookieToken = request.cookies.get('hookguard_token')?.value;
    if (!cookieToken) {
        return null;
    }
    const session = readSessionToken(cookieToken, authConfig.sessionSigningSecret);
    if (!session) {
        return null;
    }
    return {
        role: session.role,
        permissions: session.permissions,
        endpointScope: session.endpointScope,
        organizationId: session.organizationId,
        keyId: session.keyId,
    };
}

/**
 * Validates the API key from the Authorization header or session token from cookie.
 * Returns null if valid, or a NextResponse with 401 if invalid.
 */
export function requireAuth(request: NextRequest): NextResponse | null {
    try {
        loadAuthConfigFromEnv();
    } catch (error) {
        const message = error instanceof Error ? error.message : 'Invalid auth configuration';
        return NextResponse.json(
            { error: `Server misconfigured: ${message}` },
            { status: 500 },
        );
    }

    if (resolveRequestIdentity(request)) {
        return null;
    }

    return NextResponse.json(
        { error: 'Unauthorized' },
        { status: 401 }
    );
}
