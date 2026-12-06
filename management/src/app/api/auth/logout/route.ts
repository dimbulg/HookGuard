import { NextResponse } from 'next/server';
import { CSRF_COOKIE_NAME } from '@/lib/csrf';
import { recordAuditEventSafe } from '@/lib/audit';
import {
    getRequestAuthRole,
    getRequestKeyID,
    getRequestOrganizationID,
    requirePermission,
} from '@/lib/requestAuth';

export async function POST(request: Request) {
    const permissionError = requirePermission(request, 'session:logout');
    if (permissionError) {
        return permissionError;
    }
    const organizationID = getRequestOrganizationID(request);
    const actorRole = getRequestAuthRole(request);
    const actorKeyID = getRequestKeyID(request);

    await recordAuditEventSafe({
        organizationId: organizationID,
        actorRole,
        actorKeyId: actorKeyID,
        action: 'auth.logout',
        resourceType: 'session',
        outcome: 'success',
    });

    const response = NextResponse.json({ ok: true });
    response.cookies.delete('hookguard_token');
    response.cookies.delete(CSRF_COOKIE_NAME);
    return response;
}
