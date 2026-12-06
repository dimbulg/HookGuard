import {
    defaultPermissionsForRole,
    HookGuardPermission,
    HookGuardRole,
    normalizeEndpointScope,
    normalizePermission,
    normalizeRole,
} from '@/lib/rbac';

const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const DEFAULT_ORGANIZATION_ID = '00000000-0000-0000-0000-000000000000';
const MAX_AUTH_KEYS = 256;
const MAX_ENDPOINT_SCOPE_ENTRIES = 2048;

export type AuthCredential = {
    key: string;
    role: HookGuardRole;
    permissions: HookGuardPermission[];
    endpointScope: string[] | null;
    organizationId: string;
    keyId: string;
};

export type AuthConfig = {
    credentials: AuthCredential[];
    sessionSigningSecret: string;
};

function normalizeOrganizationID(value: unknown): string | null {
    if (typeof value !== 'string') {
        return null;
    }
    const normalized = value.trim().toLowerCase();
    if (!UUID_REGEX.test(normalized)) {
        return null;
    }
    return normalized;
}

function parsePermissionsForCredential(
    entry: Record<string, unknown>,
    index: number,
    role: HookGuardRole,
): HookGuardPermission[] {
    const rawPermissions = entry.permissions;
    if (rawPermissions == null) {
        return defaultPermissionsForRole(role);
    }
    if (!Array.isArray(rawPermissions)) {
        throw new Error(`HOOKGUARD_AUTH_KEYS_JSON[${index}].permissions must be a string[]`);
    }
    const seen = new Set<string>();
    const parsed: HookGuardPermission[] = [];
    for (const permissionRaw of rawPermissions) {
        if (typeof permissionRaw !== 'string') {
            throw new Error(
                `HOOKGUARD_AUTH_KEYS_JSON[${index}].permissions must contain only strings`,
            );
        }
        const permission = normalizePermission(permissionRaw);
        if (!permission) {
            throw new Error(
                `HOOKGUARD_AUTH_KEYS_JSON[${index}].permissions contains unknown permission: ${permissionRaw}`,
            );
        }
        if (seen.has(permission)) {
            continue;
        }
        seen.add(permission);
        parsed.push(permission);
    }
    parsed.sort();
    return parsed;
}

function parseEndpointScopeForCredential(
    entry: Record<string, unknown>,
    index: number,
): string[] | null {
    const rawEndpointScope = entry.endpoint_slugs;
    if (rawEndpointScope == null) {
        return null;
    }
    if (!Array.isArray(rawEndpointScope)) {
        throw new Error(`HOOKGUARD_AUTH_KEYS_JSON[${index}].endpoint_slugs must be a string[]`);
    }
    if (rawEndpointScope.length > MAX_ENDPOINT_SCOPE_ENTRIES) {
        throw new Error(
            `HOOKGUARD_AUTH_KEYS_JSON[${index}].endpoint_slugs exceeds max ${MAX_ENDPOINT_SCOPE_ENTRIES} entries`,
        );
    }
    for (const item of rawEndpointScope) {
        if (typeof item !== 'string' || !item.trim()) {
            throw new Error(
                `HOOKGUARD_AUTH_KEYS_JSON[${index}].endpoint_slugs must contain non-empty strings`,
            );
        }
    }
    return normalizeEndpointScope(rawEndpointScope) ?? [];
}

function parseRegistryCredentials(rawRegistry: string): AuthCredential[] {
    let parsed: unknown;
    try {
        parsed = JSON.parse(rawRegistry);
    } catch {
        throw new Error('HOOKGUARD_AUTH_KEYS_JSON is not valid JSON');
    }

    if (!Array.isArray(parsed)) {
        throw new Error('HOOKGUARD_AUTH_KEYS_JSON must be a JSON array');
    }
    if (parsed.length === 0) {
        throw new Error('HOOKGUARD_AUTH_KEYS_JSON must contain at least one key');
    }
    if (parsed.length > MAX_AUTH_KEYS) {
        throw new Error(`HOOKGUARD_AUTH_KEYS_JSON exceeds max ${MAX_AUTH_KEYS} keys`);
    }

    const credentials: AuthCredential[] = [];
    const seenKeys = new Set<string>();

    for (let index = 0; index < parsed.length; index += 1) {
        const entry = parsed[index] as Record<string, unknown>;
        if (!entry || typeof entry !== 'object') {
            throw new Error(`HOOKGUARD_AUTH_KEYS_JSON[${index}] must be an object`);
        }

        const key = typeof entry.key === 'string' ? entry.key.trim() : '';
        if (!key) {
            throw new Error(`HOOKGUARD_AUTH_KEYS_JSON[${index}].key is required`);
        }
        if (seenKeys.has(key)) {
            throw new Error(`HOOKGUARD_AUTH_KEYS_JSON contains duplicate key at index ${index}`);
        }
        seenKeys.add(key);

        const organizationId = normalizeOrganizationID(entry.organization_id);
        if (!organizationId) {
            throw new Error(`HOOKGUARD_AUTH_KEYS_JSON[${index}].organization_id must be UUID`);
        }

        const role = normalizeRole(entry.role);
        const permissions = parsePermissionsForCredential(entry, index, role);
        const endpointScope = parseEndpointScopeForCredential(entry, index);
        const keyIdRaw = typeof entry.id === 'string' ? entry.id.trim() : '';
        const keyId = keyIdRaw || `registry-${index + 1}`;

        credentials.push({
            key,
            role,
            permissions,
            endpointScope,
            organizationId,
            keyId,
        });
    }

    return credentials;
}

function parseLegacyCredentials(env: NodeJS.ProcessEnv): AuthCredential[] {
    const adminKey = env.HOOKGUARD_API_KEY?.trim() ?? '';
    if (!adminKey) {
        throw new Error('HOOKGUARD_API_KEY is required (or use HOOKGUARD_AUTH_KEYS_JSON)');
    }

    const configuredOrg = env.HOOKGUARD_DEFAULT_ORGANIZATION_ID?.trim();
    const organizationId = configuredOrg
        ? normalizeOrganizationID(configuredOrg)
        : DEFAULT_ORGANIZATION_ID;
    if (!organizationId) {
        throw new Error('HOOKGUARD_DEFAULT_ORGANIZATION_ID must be UUID');
    }

    const credentials: AuthCredential[] = [
        {
            key: adminKey,
            role: 'admin',
            permissions: defaultPermissionsForRole('admin'),
            endpointScope: null,
            organizationId,
            keyId: 'legacy-admin',
        },
    ];

    const readonlyKey = env.HOOKGUARD_READONLY_API_KEY?.trim();
    if (readonlyKey) {
        if (readonlyKey === adminKey) {
            throw new Error('HOOKGUARD_READONLY_API_KEY must differ from HOOKGUARD_API_KEY');
        }
        credentials.push({
            key: readonlyKey,
            role: 'readonly',
            permissions: defaultPermissionsForRole('readonly'),
            endpointScope: null,
            organizationId,
            keyId: 'legacy-readonly',
        });
    }

    return credentials;
}

export function loadAuthConfigFromEnv(env: NodeJS.ProcessEnv = process.env): AuthConfig {
    const registry = env.HOOKGUARD_AUTH_KEYS_JSON?.trim();
    const credentials = registry
        ? parseRegistryCredentials(registry)
        : parseLegacyCredentials(env);

    const sessionSigningSecret =
        env.HOOKGUARD_SESSION_SECRET?.trim() ||
        env.HOOKGUARD_API_KEY?.trim() ||
        '';
    if (!sessionSigningSecret) {
        throw new Error('HOOKGUARD_SESSION_SECRET is required when HOOKGUARD_API_KEY is not set');
    }

    return {
        credentials,
        sessionSigningSecret,
    };
}
