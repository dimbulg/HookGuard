export type HookGuardRole = 'admin' | 'readonly';
export type HookGuardPermission =
    | 'management:write'
    | 'endpoints:read'
    | 'endpoints:write'
    | 'events:read'
    | 'events:payload:read'
    | 'deliveries:replay'
    | 'audit:read'
    | 'session:logout';

export const ADMIN_ROLE: HookGuardRole = 'admin';
export const READONLY_ROLE: HookGuardRole = 'readonly';
export const DEFAULT_ORGANIZATION_ID = '00000000-0000-0000-0000-000000000000';
const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const KNOWN_PERMISSIONS: HookGuardPermission[] = [
    'management:write',
    'endpoints:read',
    'endpoints:write',
    'events:read',
    'events:payload:read',
    'deliveries:replay',
    'audit:read',
    'session:logout',
];
const KNOWN_PERMISSION_SET = new Set<string>(KNOWN_PERMISSIONS);
const ROLE_DEFAULT_PERMISSION_MAP: Record<HookGuardRole, HookGuardPermission[]> = {
    admin: KNOWN_PERMISSIONS,
    readonly: [
        'endpoints:read',
        'events:read',
        'events:payload:read',
        'audit:read',
        'session:logout',
    ],
};

// Internal header propagated by middleware after successful auth.
// Route handlers can use it for defence-in-depth authorization checks.
export const AUTH_ROLE_HEADER = 'x-hookguard-auth-role';
export const AUTH_ORGANIZATION_HEADER = 'x-hookguard-auth-org';
export const AUTH_KEY_ID_HEADER = 'x-hookguard-auth-key-id';
export const AUTH_PERMISSIONS_HEADER = 'x-hookguard-auth-permissions';
export const AUTH_ENDPOINT_SCOPE_HEADER = 'x-hookguard-auth-endpoint-slugs';
const MAX_ENDPOINT_SCOPE_ENTRIES = 2048;
const MAX_ENDPOINT_SLUG_LENGTH = 128;

export function normalizeRole(value: unknown): HookGuardRole {
    return value === READONLY_ROLE ? READONLY_ROLE : ADMIN_ROLE;
}

export function normalizePermission(value: unknown): HookGuardPermission | null {
    if (typeof value !== 'string') {
        return null;
    }
    const normalized = value.trim().toLowerCase();
    if (!KNOWN_PERMISSION_SET.has(normalized)) {
        return null;
    }
    return normalized as HookGuardPermission;
}

function uniqueSortedPermissions(values: HookGuardPermission[]): HookGuardPermission[] {
    const seen = new Set<string>();
    const normalized: HookGuardPermission[] = [];
    for (const value of values) {
        if (seen.has(value)) {
            continue;
        }
        seen.add(value);
        normalized.push(value);
    }
    normalized.sort();
    return normalized;
}

export function defaultPermissionsForRole(role: HookGuardRole): HookGuardPermission[] {
    return [...ROLE_DEFAULT_PERMISSION_MAP[role]];
}

export function normalizePermissions(
    value: unknown,
    fallbackRole: HookGuardRole,
): HookGuardPermission[] {
    if (!Array.isArray(value)) {
        return defaultPermissionsForRole(fallbackRole);
    }
    const parsed: HookGuardPermission[] = [];
    for (const entry of value) {
        const permission = normalizePermission(entry);
        if (!permission) {
            continue;
        }
        parsed.push(permission);
    }
    return uniqueSortedPermissions(parsed);
}

export function parsePermissionsHeader(
    headerValue: string | null,
    fallbackRole: HookGuardRole,
): HookGuardPermission[] {
    if (!headerValue) {
        return defaultPermissionsForRole(fallbackRole);
    }
    const rawItems = headerValue
        .split(',')
        .map((item) => item.trim())
        .filter(Boolean);
    if (rawItems.length === 0) {
        return [];
    }
    return normalizePermissions(rawItems, fallbackRole);
}

export function serializePermissionsHeader(permissions: HookGuardPermission[]): string {
    return uniqueSortedPermissions(permissions).join(',');
}

function normalizeEndpointSlug(value: unknown): string | null {
    if (typeof value !== 'string') {
        return null;
    }
    const trimmed = value.trim();
    if (!trimmed) {
        return null;
    }
    if (trimmed.length > MAX_ENDPOINT_SLUG_LENGTH) {
        return null;
    }
    return trimmed;
}

export function normalizeEndpointScope(value: unknown): string[] | null {
    if (value == null) {
        return null;
    }
    if (!Array.isArray(value)) {
        return null;
    }
    const seen = new Set<string>();
    const normalized: string[] = [];
    for (const entry of value) {
        const slug = normalizeEndpointSlug(entry);
        if (!slug) {
            continue;
        }
        if (seen.has(slug)) {
            continue;
        }
        seen.add(slug);
        normalized.push(slug);
        if (normalized.length >= MAX_ENDPOINT_SCOPE_ENTRIES) {
            break;
        }
    }
    normalized.sort();
    return normalized;
}

export function parseEndpointScopeHeader(headerValue: string | null): string[] | null {
    if (headerValue === null) {
        return null;
    }
    if (!headerValue.trim()) {
        return [];
    }
    const parts = headerValue
        .split(',')
        .map((part) => part.trim())
        .filter(Boolean);
    if (parts.length === 0) {
        return [];
    }
    return normalizeEndpointScope(parts) ?? [];
}

export function serializeEndpointScopeHeader(scope: string[] | null): string {
    if (!scope) {
        return '';
    }
    const normalized = normalizeEndpointScope(scope);
    if (!normalized) {
        return '';
    }
    return normalized.join(',');
}

export function normalizeOrganizationID(value: unknown): string {
    if (typeof value !== 'string') {
        return DEFAULT_ORGANIZATION_ID;
    }
    const normalized = value.trim().toLowerCase();
    if (!UUID_REGEX.test(normalized)) {
        return DEFAULT_ORGANIZATION_ID;
    }
    return normalized;
}

export function hasPermission(
    permissions: HookGuardPermission[],
    requiredPermission: HookGuardPermission,
): boolean {
    return permissions.includes(requiredPermission);
}

export function canMutate(role: HookGuardRole, permissions?: HookGuardPermission[]): boolean {
    if (permissions) {
        return (
            permissions.includes('management:write') ||
            permissions.includes('endpoints:write') ||
            permissions.includes('deliveries:replay')
        );
    }
    return role === ADMIN_ROLE;
}
