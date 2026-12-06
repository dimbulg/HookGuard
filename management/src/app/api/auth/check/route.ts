import { NextRequest, NextResponse } from 'next/server';
import { readSessionToken } from '@/lib/session';
import { resolveAPIKeyIdentity } from '@/lib/auth';
import { loadAuthConfigFromEnv } from '@/lib/authConfig';

export const dynamic = 'force-dynamic';

export async function GET(request: NextRequest) {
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

    const authHeader = request.headers.get('Authorization');
    const bearerToken = authHeader?.replace(/^Bearer\s+/i, '').trim() || null;
    const bearerIdentity = resolveAPIKeyIdentity(bearerToken, authConfig);
    if (bearerIdentity) {
        return NextResponse.json({
            authenticated: true,
            role: bearerIdentity.role,
            permissions: bearerIdentity.permissions,
            endpoint_slugs: bearerIdentity.endpointScope,
            organization_id: bearerIdentity.organizationId,
        });
    }

    const cookieToken = request.cookies.get('hookguard_token')?.value;
    const session = cookieToken ? readSessionToken(cookieToken, authConfig.sessionSigningSecret) : null;
    if (session) {
        return NextResponse.json({
            authenticated: true,
            role: session.role,
            permissions: session.permissions,
            endpoint_slugs: session.endpointScope,
            organization_id: session.organizationId,
        });
    }

    return NextResponse.json({ authenticated: false }, { status: 401 });
}
