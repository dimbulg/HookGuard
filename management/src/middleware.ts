import { NextRequest, NextResponse } from 'next/server';
import { AuthCredential, loadAuthConfigFromEnv } from '@/lib/authConfig';
import { CSRF_COOKIE_NAME, CSRF_HEADER_NAME, isSameOrigin, isUnsafeMethod } from '@/lib/csrf';
import {
    AUTH_ENDPOINT_SCOPE_HEADER,
    AUTH_KEY_ID_HEADER,
    AUTH_ORGANIZATION_HEADER,
    AUTH_PERMISSIONS_HEADER,
    AUTH_ROLE_HEADER,
    hasPermission,
    HookGuardPermission,
    HookGuardRole,
    normalizeEndpointScope,
    normalizePermissions,
    normalizeOrganizationID,
    normalizeRole,
    serializeEndpointScopeHeader,
    serializePermissionsHeader,
} from '@/lib/rbac';

function safeCompare(a: string, b: string): boolean {
    if (a.length !== b.length) return false;
    let diff = 0;
    for (let i = 0; i < a.length; i += 1) {
        diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
    }
    return diff === 0;
}

function toBase64Url(bytes: Uint8Array): string {
    let binary = '';
    for (let i = 0; i < bytes.length; i += 1) {
        binary += String.fromCharCode(bytes[i]);
    }
    return btoa(binary)
        .replace(/\+/g, '-')
        .replace(/\//g, '_')
        .replace(/=+$/g, '');
}

function fromBase64Url(base64url: string): Uint8Array {
    const normalized = base64url.replace(/-/g, '+').replace(/_/g, '/');
    const padding = (4 - (normalized.length % 4)) % 4;
    const base64 = normalized + '='.repeat(padding);
    const binary = atob(base64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) {
        bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
}

async function signPayload(secret: string, payload: string): Promise<string> {
    const key = await crypto.subtle.importKey(
        'raw',
        new TextEncoder().encode(secret),
        { name: 'HMAC', hash: 'SHA-256' },
        false,
        ['sign']
    );
    const signature = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(payload));
    return toBase64Url(new Uint8Array(signature));
}

function parseBearerToken(authHeader: string | null): string | null {
    if (!authHeader) {
        return null;
    }
    const token = authHeader.replace(/^Bearer\s+/i, '').trim();
    return token || null;
}

function resolveCredentialByToken(
    token: string | null,
    credentials: AuthCredential[],
): AuthCredential | null {
    if (!token) {
        return null;
    }
    for (const credential of credentials) {
        if (safeCompare(token, credential.key)) {
            return credential;
        }
    }
    return null;
}

type SessionIdentity = {
    role: HookGuardRole;
    permissions: HookGuardPermission[];
    endpointScope: string[] | null;
    organizationId: string;
    keyId: string;
};

async function verifySessionToken(token: string, secret: string): Promise<SessionIdentity | null> {
    const dotIndex = token.lastIndexOf('.');
    if (dotIndex === -1) return null;

    const payload = token.slice(0, dotIndex);
    const sig = token.slice(dotIndex + 1);

    try {
        const expectedSig = await signPayload(secret, payload);
        if (!safeCompare(sig, expectedSig)) return null;

        const json = new TextDecoder().decode(fromBase64Url(payload));
        const data = JSON.parse(json) as {
            exp?: unknown;
            role?: unknown;
            perms?: unknown;
            endpoint_slugs?: unknown;
            org?: unknown;
            key_id?: unknown;
        };
        if (typeof data.exp !== 'number' || data.exp <= Math.floor(Date.now() / 1000)) {
            return null;
        }
        if (
            data.endpoint_slugs !== undefined &&
            data.endpoint_slugs !== null &&
            !Array.isArray(data.endpoint_slugs)
        ) {
            return null;
        }
        const role = normalizeRole(data.role);
        return {
            role,
            permissions: normalizePermissions(data.perms, role),
            endpointScope: normalizeEndpointScope(data.endpoint_slugs),
            organizationId: normalizeOrganizationID(data.org),
            keyId: typeof data.key_id === 'string' && data.key_id.trim() ? data.key_id : 'legacy',
        };
    } catch {
        return null;
    }
}

function resolveRequiredPermission(pathname: string, method: string): HookGuardPermission | null {
    if (method === 'GET' && pathname === '/api/endpoints') {
        return 'endpoints:read';
    }
    if (method === 'GET' && pathname === '/api/dashboard/summary') {
        return 'events:read';
    }
    if (method === 'GET' && pathname === '/api/dlq') {
        return 'events:read';
    }
    if ((method === 'GET' || method === 'POST') && pathname === '/api/dlq/diagnose') {
        return 'events:read';
    }
    if (method === 'GET' && /^\/api\/v1\/deliveries\/[^/]+$/.test(pathname)) {
        return 'events:read';
    }
    if (method === 'POST' && pathname === '/api/endpoints') {
        return 'endpoints:write';
    }
    if (method === 'GET' && pathname === '/api/endpoints/export') {
        return 'endpoints:read';
    }
    if (method === 'POST' && pathname === '/api/endpoints/sync') {
        return 'endpoints:write';
    }
    if (method === 'POST' && pathname === '/api/playground/simulate') {
        return 'endpoints:read';
    }
    if (method === 'GET' && /^\/api\/endpoints\/[^/]+$/.test(pathname)) {
        return 'endpoints:read';
    }
    if ((method === 'PATCH' || method === 'DELETE') && /^\/api\/endpoints\/[^/]+$/.test(pathname)) {
        return 'endpoints:write';
    }
    if (method === 'POST' && /^\/api\/endpoints\/[^/]+\/hmac\/rotate$/.test(pathname)) {
        return 'endpoints:write';
    }
    if (method === 'GET' && /^\/api\/endpoints\/[^/]+\/events$/.test(pathname)) {
        return 'events:read';
    }
    if (method === 'GET' && /^\/api\/events\/[^/]+\/payload$/.test(pathname)) {
        return 'events:payload:read';
    }
    if (method === 'GET' && /^\/api\/events\/[^/]+\/details$/.test(pathname)) {
        return 'events:read';
    }
    if (method === 'GET' && /^\/api\/events\/[^/]+\/preview$/.test(pathname)) {
        return 'events:payload:read';
    }
    if (method === 'POST' && /^\/api\/endpoints\/[^/]+\/test-delivery$/.test(pathname)) {
        return 'endpoints:write';
    }
    if (method === 'GET' && pathname === '/api/audit') {
        return 'audit:read';
    }
    if (method === 'POST' && /^\/api\/v1\/deliveries\/[^/]+\/replay$/.test(pathname)) {
        return 'deliveries:replay';
    }
    if (method === 'POST' && pathname === '/api/v1/deliveries/replay-bulk') {
        return 'deliveries:replay';
    }
    if (method === 'POST' && pathname === '/api/auth/logout') {
        return 'session:logout';
    }
    if (isUnsafeMethod(method)) {
        return 'management:write';
    }
    return null;
}

function enforcePermission(
    pathname: string,
    method: string,
    identity: SessionIdentity,
): NextResponse | null {
    const requiredPermission = resolveRequiredPermission(pathname, method);
    if (!requiredPermission) {
        return null;
    }
    if (hasPermission(identity.permissions, requiredPermission)) {
        return null;
    }
    return NextResponse.json(
        { error: `Forbidden: missing permission ${requiredPermission}` },
        { status: 403 },
    );
}

function nextWithIdentity(request: NextRequest, identity: SessionIdentity): NextResponse {
    const requestHeaders = new Headers(request.headers);
    requestHeaders.set(AUTH_ROLE_HEADER, identity.role);
    requestHeaders.set(AUTH_ORGANIZATION_HEADER, identity.organizationId);
    requestHeaders.set(AUTH_KEY_ID_HEADER, identity.keyId);
    requestHeaders.set(
        AUTH_PERMISSIONS_HEADER,
        serializePermissionsHeader(identity.permissions),
    );
    if (identity.endpointScope != null) {
        requestHeaders.set(
            AUTH_ENDPOINT_SCOPE_HEADER,
            serializeEndpointScopeHeader(identity.endpointScope),
        );
    }
    return NextResponse.next({
        request: {
            headers: requestHeaders,
        },
    });
}

export async function middleware(request: NextRequest) {
    let authConfig;
    try {
        authConfig = loadAuthConfigFromEnv();
    } catch (error) {
        const message = error instanceof Error ? error.message : 'Invalid auth configuration';
        return NextResponse.json(
            { error: `Server misconfigured: ${message}` },
            { status: 500 },
        );
    }

    const { pathname } = request.nextUrl;

    // Allow static assets from /public (logo, icons, etc.) without auth redirects.
    if (/\.[a-zA-Z0-9]+$/.test(pathname)) {
        return NextResponse.next();
    }

    // Public API endpoints without auth requirements.
    if (
        pathname === '/api/auth/login' ||
        pathname === '/api/auth/check' ||
        pathname === '/api/healthz' ||
        pathname === '/api/readyz'
    ) {
        return NextResponse.next();
    }

    // Check API routes for auth
    if (pathname.startsWith('/api/')) {
        const bearerCredential = resolveCredentialByToken(
            parseBearerToken(request.headers.get('Authorization')),
            authConfig.credentials,
        );
        if (bearerCredential) {
            const identity = {
                role: bearerCredential.role,
                permissions: bearerCredential.permissions,
                endpointScope: bearerCredential.endpointScope,
                organizationId: bearerCredential.organizationId,
                keyId: bearerCredential.keyId,
            };
            const permissionError = enforcePermission(pathname, request.method, identity);
            if (permissionError) {
                return permissionError;
            }
            return nextWithIdentity(request, identity);
        }

        // Check session token cookie
        const cookieToken = request.cookies.get('hookguard_token')?.value;
        const cookieIdentity = cookieToken
            ? await verifySessionToken(cookieToken, authConfig.sessionSigningSecret)
            : null;
        if (cookieIdentity) {
            const permissionError = enforcePermission(pathname, request.method, cookieIdentity);
            if (permissionError) {
                return permissionError;
            }
            // CSRF protection for cookie-authenticated unsafe API methods.
            // API-key authorization is non-cookie and does not need CSRF checks.
            if (isUnsafeMethod(request.method)) {
                const origin = request.headers.get('origin');
                if (origin) {
                    if (!isSameOrigin(origin, request.nextUrl.origin)) {
                        return NextResponse.json({ error: 'CSRF validation failed' }, { status: 403 });
                    }
                } else {
                    const csrfHeader = request.headers.get(CSRF_HEADER_NAME) ?? '';
                    const csrfCookie = request.cookies.get(CSRF_COOKIE_NAME)?.value ?? '';
                    if (!csrfHeader || !csrfCookie || !safeCompare(csrfHeader, csrfCookie)) {
                        return NextResponse.json({ error: 'CSRF validation failed' }, { status: 403 });
                    }
                }
            }
            return nextWithIdentity(request, cookieIdentity);
        }

        return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
    }

    // For page routes: redirect unauthenticated users to login page
    if (pathname === '/login') {
        return NextResponse.next();
    }

    // Check session token cookie for page routes
    const cookieToken = request.cookies.get('hookguard_token')?.value;
    const cookieIdentity = cookieToken
        ? await verifySessionToken(cookieToken, authConfig.sessionSigningSecret)
        : null;
    if (cookieIdentity) {
        return nextWithIdentity(request, cookieIdentity);
    }

    // Redirect to login
    const loginUrl = new URL('/login', request.url);
    return NextResponse.redirect(loginUrl);
}

export const config = {
    matcher: [
        // Match all routes except static files, public brand assets, and Next.js internals
        '/((?!_next/static|_next/image|favicon\\.ico|favicon-16x16\\.png|favicon-32x32\\.png|apple-touch-icon\\.png|icon-192\\.png|icon-512\\.png|og-image\\.png|hookguard-logo\\.png|manifest\\.webmanifest).*)',
    ],
};
