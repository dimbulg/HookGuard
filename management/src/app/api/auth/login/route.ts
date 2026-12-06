import { NextRequest, NextResponse } from 'next/server';
import { createSessionToken } from '@/lib/session';
import { resolveAPIKeyIdentity } from '@/lib/auth';
import { loadAuthConfigFromEnv } from '@/lib/authConfig';
import { checkRateLimit } from '@/lib/rateLimit';
import { randomBytes } from 'crypto';
import { CSRF_COOKIE_NAME } from '@/lib/csrf';
import { recordAuditEventSafe } from '@/lib/audit';

function getClientIP(request: NextRequest): string {
    return request.headers.get('x-forwarded-for')?.split(',')[0].trim()
        ?? request.headers.get('x-real-ip')
        ?? 'unknown';
}

export async function POST(request: NextRequest) {
    const clientIP = getClientIP(request);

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

    // Global rate limit: cap total login attempts across all IPs.
    // This prevents brute-force even if X-Forwarded-For is spoofed to bypass per-IP limits.
    const globalAllowed = await checkRateLimit('login:global', 30, 60_000);
    if (!globalAllowed) {
        await recordAuditEventSafe({
            organizationId: null,
            actorRole: null,
            actorKeyId: null,
            action: 'auth.login',
            resourceType: 'session',
            outcome: 'denied',
            metadata: {
                reason: 'global_rate_limited',
                client_ip: clientIP,
            },
        });
        return NextResponse.json({ error: 'Too many requests' }, { status: 429 });
    }

    // Per-IP rate limit (best-effort — X-Forwarded-For can be spoofed without trusted proxy config)
    const allowed = await checkRateLimit(`login:rl:${clientIP}`, 10, 60_000);
    if (!allowed) {
        await recordAuditEventSafe({
            organizationId: null,
            actorRole: null,
            actorKeyId: null,
            action: 'auth.login',
            resourceType: 'session',
            outcome: 'denied',
            metadata: {
                reason: 'ip_rate_limited',
                client_ip: clientIP,
            },
        });
        return NextResponse.json({ error: 'Too many requests' }, { status: 429 });
    }

    try {
        const body = await request.json();
        const { key } = body;

        if (!key || typeof key !== 'string') {
            await recordAuditEventSafe({
                organizationId: null,
                actorRole: null,
                actorKeyId: null,
                action: 'auth.login',
                resourceType: 'session',
                outcome: 'denied',
                metadata: {
                    reason: 'missing_key',
                    client_ip: clientIP,
                },
            });
            return NextResponse.json({ error: 'API key is required' }, { status: 400 });
        }

        const identity = resolveAPIKeyIdentity(key, authConfig);
        if (!identity) {
            await recordAuditEventSafe({
                organizationId: null,
                actorRole: null,
                actorKeyId: null,
                action: 'auth.login',
                resourceType: 'session',
                outcome: 'denied',
                metadata: {
                    reason: 'invalid_key',
                    client_ip: clientIP,
                },
            });
            return NextResponse.json({ error: 'Invalid API key' }, { status: 401 });
        }

        // Generate a stateless HMAC-signed session token (no server-side store required)
        const sessionToken = createSessionToken(
            authConfig.sessionSigningSecret,
            identity.role,
            identity.permissions,
            identity.endpointScope,
            identity.organizationId,
            identity.keyId,
        );
        const csrfToken = randomBytes(32).toString('base64url');

        // Use secure cookies only when request is effectively HTTPS.
        // This keeps local http://localhost login working while still enforcing
        // Secure in TLS-terminated production setups.
        const forwardedProto = request.headers
            .get('x-forwarded-proto')
            ?.split(',')[0]
            .trim()
            .toLowerCase();
        const isHttps = request.nextUrl.protocol === 'https:' || forwardedProto === 'https';

        // Set httpOnly cookie for browser session
        const response = NextResponse.json({
            ok: true,
            role: identity.role,
            permissions: identity.permissions,
            endpoint_slugs: identity.endpointScope,
            organization_id: identity.organizationId,
        });
        response.cookies.set('hookguard_token', sessionToken, {
            httpOnly: true,
            secure: isHttps,
            sameSite: 'lax',
            path: '/',
            maxAge: 60 * 60 * 24 * 7, // 7 days
        });
        // Non-httpOnly token for double-submit fallback when Origin header is unavailable.
        response.cookies.set(CSRF_COOKIE_NAME, csrfToken, {
            httpOnly: false,
            secure: isHttps,
            sameSite: 'lax',
            path: '/',
            maxAge: 60 * 60 * 24 * 7, // 7 days
        });

        await recordAuditEventSafe({
            organizationId: identity.organizationId,
            actorRole: identity.role,
            actorKeyId: identity.keyId,
            action: 'auth.login',
            resourceType: 'session',
            outcome: 'success',
            metadata: {
                client_ip: clientIP,
            },
        });

        return response;
    } catch {
        await recordAuditEventSafe({
            organizationId: null,
            actorRole: null,
            actorKeyId: null,
            action: 'auth.login',
            resourceType: 'session',
            outcome: 'denied',
            metadata: {
                reason: 'invalid_request_body',
                client_ip: clientIP,
            },
        });
        return NextResponse.json({ error: 'Invalid request body' }, { status: 400 });
    }
}
