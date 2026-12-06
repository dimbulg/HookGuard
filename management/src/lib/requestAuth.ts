import { NextResponse } from 'next/server';
import {
    AUTH_ENDPOINT_SCOPE_HEADER,
    AUTH_KEY_ID_HEADER,
    AUTH_ORGANIZATION_HEADER,
    AUTH_PERMISSIONS_HEADER,
    AUTH_ROLE_HEADER,
    hasPermission,
    HookGuardPermission,
    HookGuardRole,
    normalizeRole,
    parseEndpointScopeHeader,
    parsePermissionsHeader,
} from '@/lib/rbac';
const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export function getRequestAuthRole(request: Request): HookGuardRole | null {
    const rawRole = request.headers.get(AUTH_ROLE_HEADER);
    if (!rawRole) {
        return null;
    }
    return normalizeRole(rawRole);
}

export function getRequestOrganizationID(request: Request): string | null {
    const rawOrganizationID = request.headers.get(AUTH_ORGANIZATION_HEADER);
    if (!rawOrganizationID) {
        return null;
    }
    const normalized = rawOrganizationID.trim().toLowerCase();
    if (!UUID_REGEX.test(normalized)) {
        return null;
    }
    return normalized;
}

export function getRequestKeyID(request: Request): string | null {
    const rawKeyID = request.headers.get(AUTH_KEY_ID_HEADER);
    if (!rawKeyID) {
        return null;
    }
    const trimmed = rawKeyID.trim();
    if (!trimmed) {
        return null;
    }
    if (trimmed.length > 128) {
        return trimmed.slice(0, 128);
    }
    return trimmed;
}

export function getRequestPermissions(request: Request): HookGuardPermission[] {
    const role = getRequestAuthRole(request);
    if (!role) {
        return [];
    }
    const rawPermissions = request.headers.get(AUTH_PERMISSIONS_HEADER);
    return parsePermissionsHeader(rawPermissions, role);
}

export function getRequestEndpointScope(request: Request): string[] | null {
    const rawScope = request.headers.get(AUTH_ENDPOINT_SCOPE_HEADER);
    return parseEndpointScopeHeader(rawScope);
}

export function endpointScopeAllowsSlug(
    endpointScope: string[] | null,
    slug: string,
): boolean {
    if (endpointScope == null) {
        return true;
    }
    return endpointScope.includes(slug);
}

export function requestHasPermission(
    request: Request,
    requiredPermission: HookGuardPermission,
): boolean {
    const permissions = getRequestPermissions(request);
    return hasPermission(permissions, requiredPermission);
}

export function requireOrganizationID(request: Request): string | NextResponse {
    const organizationID = getRequestOrganizationID(request);
    if (!organizationID) {
        return NextResponse.json(
            { error: 'Unauthorized: missing organization context' },
            { status: 401 },
        );
    }
    return organizationID;
}

export function requireAdminRole(request: Request): NextResponse | null {
    if (!requestHasPermission(request, 'management:write')) {
        return NextResponse.json(
            { error: 'Forbidden: missing permission management:write' },
            { status: 403 },
        );
    }
    return null;
}

export function requirePermission(
    request: Request,
    requiredPermission: HookGuardPermission,
): NextResponse | null {
    if (requestHasPermission(request, requiredPermission)) {
        return null;
    }
    return NextResponse.json(
        { error: `Forbidden: missing permission ${requiredPermission}` },
        { status: 403 },
    );
}
