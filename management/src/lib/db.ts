import { Pool } from 'pg';
import { encryptEndpointSecret } from '@/lib/endpointSecretCrypto';

if (!process.env.HOOKGUARD_API_KEY && !process.env.HOOKGUARD_AUTH_KEYS_JSON) {
    // The middleware fails closed when key is missing, so UI/API are unavailable.
    console.warn('⚠️  WARNING: HOOKGUARD_API_KEY/HOOKGUARD_AUTH_KEYS_JSON is not set. Management UI/API requests will be rejected until it is configured.');
}

// SSL configuration: DATABASE_SSL=true enables SSL.
// DATABASE_SSL_REJECT_UNAUTHORIZED=false disables certificate verification (e.g. for managed cloud DBs).
// For backward compatibility, SSL is also auto-enabled for render.com and railway.app connections.
function getSslConfig(dbUrl: string): object | undefined {
    let autoSsl = false;
    try {
        const { hostname } = new URL(dbUrl);
        autoSsl = hostname.endsWith('.render.com') ||
            hostname === 'render.com' ||
            hostname.endsWith('.railway.app') ||
            hostname === 'railway.app';
    } catch {
        // Unparseable URL — no auto-SSL
    }
    const sslEnabled = process.env.DATABASE_SSL === 'true' || autoSsl;
    if (!sslEnabled) return undefined;
    const rejectUnauthorized = process.env.DATABASE_SSL_REJECT_UNAUTHORIZED !== 'false';
    return { rejectUnauthorized };
}

// Auto-create tables on first connect (idempotent — safe to run multiple times)
const migrationSQL = `
CREATE TABLE IF NOT EXISTS schema_migrations (
    version INT PRIMARY KEY,
    applied_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS endpoints (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL,
    organization_id UUID NOT NULL DEFAULT '00000000-0000-0000-0000-000000000000',
    slug VARCHAR(32) UNIQUE NOT NULL,
    target_url TEXT NOT NULL,
    ingress_hmac_secret TEXT,
    ingress_hmac_secret_encrypted BYTEA,
    ingress_hmac_secret_nonce BYTEA,
    ingress_hmac_secret_encryption_version VARCHAR(32),
    ingress_hmac_secret_previous_encrypted BYTEA,
    ingress_hmac_secret_previous_nonce BYTEA,
    ingress_hmac_secret_previous_encryption_version VARCHAR(32),
    ingress_hmac_secret_previous_expires_at TIMESTAMPTZ,
    ingress_signature_header VARCHAR(64),
    ingress_provider VARCHAR(32) NOT NULL DEFAULT 'generic',
    ingress_timestamp_tolerance_sec INT NOT NULL DEFAULT 300,
    ingress_dedupe_window_sec INT NOT NULL DEFAULT 0,
    delivery_filter_rules JSONB,
    delivery_timeout_ms INT,
    outbound_signing_secret_encrypted BYTEA,
    outbound_signing_secret_nonce BYTEA,
    outbound_signing_secret_encryption_version VARCHAR(32),
    outbound_custom_headers_encrypted BYTEA,
    outbound_custom_headers_nonce BYTEA,
    outbound_custom_headers_encryption_version VARCHAR(32),
    outbound_custom_header_keys TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    ingress_ip_allowlist TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    ingress_content_type_allowlist TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    ingress_method_allowlist TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    ingress_max_payload_bytes INT,
    ingress_rate_limit_rps INT,
    delivery_circuit_breaker_threshold INT NOT NULL DEFAULT 0,
    delivery_circuit_breaker_open_seconds INT NOT NULL DEFAULT 60,
    is_active BOOLEAN DEFAULT TRUE,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS endpoint_targets (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    endpoint_id UUID NOT NULL REFERENCES endpoints(id) ON DELETE CASCADE,
    target_url TEXT NOT NULL,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (endpoint_id, target_url)
);

CREATE TABLE IF NOT EXISTS events (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    endpoint_id UUID REFERENCES endpoints(id) ON DELETE CASCADE,
    http_method VARCHAR(10) NOT NULL,
    headers JSONB NOT NULL,
    query_params JSONB,
    payload BYTEA,
    payload_nonce BYTEA,
    encryption_version VARCHAR(32),
    payload_size_bytes INT NOT NULL,
    idempotency_key VARCHAR(128),
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS event_payloads (
    event_id UUID NOT NULL REFERENCES events(id) ON DELETE CASCADE,
    created_at TIMESTAMPTZ NOT NULL,
    payload BYTEA,
    payload_nonce BYTEA,
    encryption_version VARCHAR(32),
    PRIMARY KEY (event_id, created_at)
) PARTITION BY RANGE (created_at);

CREATE TABLE IF NOT EXISTS event_payloads_default PARTITION OF event_payloads DEFAULT;
CREATE INDEX IF NOT EXISTS idx_event_payloads_event_id_created_at ON event_payloads(event_id, created_at DESC);

CREATE OR REPLACE FUNCTION ensure_event_payloads_partition(partition_day DATE)
RETURNS void
LANGUAGE plpgsql
AS $$
DECLARE
    start_ts TIMESTAMPTZ;
    end_ts TIMESTAMPTZ;
    partition_name TEXT;
BEGIN
    start_ts := (partition_day::timestamp AT TIME ZONE 'UTC');
    end_ts := ((partition_day + INTERVAL '1 day')::timestamp AT TIME ZONE 'UTC');
    partition_name := format('event_payloads_%s', to_char(partition_day, 'YYYYMMDD'));
    EXECUTE format(
        'CREATE TABLE IF NOT EXISTS %I PARTITION OF event_payloads FOR VALUES FROM (%L) TO (%L)',
        partition_name, start_ts, end_ts
    );
END;
$$;

CREATE OR REPLACE FUNCTION drop_old_event_payload_partitions(retention_days INT)
RETURNS INT
LANGUAGE plpgsql
AS $$
DECLARE
    part RECORD;
    dropped_count INT := 0;
    cutoff_date DATE;
    part_date DATE;
    has_unsafe_events BOOLEAN;
BEGIN
    cutoff_date := (NOW() AT TIME ZONE 'UTC')::date - retention_days;

    FOR part IN
        SELECT c.relname
        FROM pg_class c
        JOIN pg_inherits i ON i.inhrelid = c.oid
        JOIN pg_class p ON p.oid = i.inhparent
        WHERE p.relname = 'event_payloads'
          AND c.relname ~ '^event_payloads_[0-9]{8}$'
    LOOP
        part_date := to_date(substring(part.relname from '([0-9]{8})$'), 'YYYYMMDD');
        IF part_date < cutoff_date THEN
            has_unsafe_events := FALSE;
            EXECUTE format(
                'SELECT EXISTS (
                    SELECT 1
                    FROM %I p
                    WHERE EXISTS (
                        SELECT 1 FROM deliveries d
                        WHERE d.event_id = p.event_id
                          AND d.status NOT IN (''SUCCESS'', ''FAILED'', ''FILTERED'')
                    )
                       OR NOT EXISTS (
                        SELECT 1 FROM deliveries d
                        WHERE d.event_id = p.event_id
                    )
                    LIMIT 1
                )',
                part.relname
            )
            INTO has_unsafe_events;

            IF NOT has_unsafe_events THEN
                EXECUTE format('DROP TABLE IF EXISTS %I', part.relname);
                dropped_count := dropped_count + 1;
            END IF;
        END IF;
    END LOOP;
    RETURN dropped_count;
END;
$$;

SELECT ensure_event_payloads_partition((NOW() AT TIME ZONE 'UTC')::date);
SELECT ensure_event_payloads_partition(((NOW() AT TIME ZONE 'UTC')::date + INTERVAL '1 day')::date);

CREATE TABLE IF NOT EXISTS deliveries (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    event_id UUID REFERENCES events(id) ON DELETE CASCADE,
    target_id UUID REFERENCES endpoint_targets(id) ON DELETE SET NULL,
    target_url TEXT,
    status VARCHAR(20) NOT NULL,
    response_status_code INT,
    response_time_ms INT,
    response_body TEXT,
    is_manual BOOLEAN DEFAULT FALSE,
    retry_lease_id UUID,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS management_audit_log (
    id BIGSERIAL PRIMARY KEY,
    organization_id UUID,
    actor_key_id TEXT,
    actor_role VARCHAR(16),
    action VARCHAR(128) NOT NULL,
    resource_type VARCHAR(64) NOT NULL,
    resource_id TEXT,
    outcome VARCHAR(16) NOT NULL,
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_events_endpoint_id ON events(endpoint_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_events_endpoint_idempotency_created ON events(endpoint_id, idempotency_key, created_at DESC) WHERE idempotency_key IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_endpoint_targets_endpoint_id_created_at ON endpoint_targets(endpoint_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_endpoint_targets_endpoint_id_active ON endpoint_targets(endpoint_id, is_active, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_deliveries_event_id ON deliveries(event_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_deliveries_target_id_created_at ON deliveries(target_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_events_endpoint_idempotency_created ON events(endpoint_id, idempotency_key, created_at DESC) WHERE idempotency_key IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_deliveries_event_status ON deliveries(event_id, status);
CREATE INDEX IF NOT EXISTS idx_deliveries_event_manual_true ON deliveries(event_id) WHERE is_manual = true;
CREATE INDEX IF NOT EXISTS idx_endpoints_slug_active ON endpoints(slug) WHERE is_active = true;
CREATE INDEX IF NOT EXISTS idx_endpoints_organization_created_at ON endpoints(organization_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_deliveries_created_at ON deliveries(created_at);
CREATE INDEX IF NOT EXISTS idx_events_created_at ON events(created_at);
CREATE INDEX IF NOT EXISTS idx_management_audit_org_created_at ON management_audit_log(organization_id, created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_management_audit_created_at ON management_audit_log(created_at DESC, id DESC);

-- Add retry support columns (idempotent — safe to run on existing tables)
CREATE TABLE IF NOT EXISTS endpoint_targets (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    endpoint_id UUID NOT NULL REFERENCES endpoints(id) ON DELETE CASCADE,
    target_url TEXT NOT NULL,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (endpoint_id, target_url)
);
ALTER TABLE deliveries ADD COLUMN IF NOT EXISTS retry_count INT NOT NULL DEFAULT 0;
ALTER TABLE deliveries ADD COLUMN IF NOT EXISTS next_retry_at TIMESTAMPTZ DEFAULT NULL;
ALTER TABLE deliveries ADD COLUMN IF NOT EXISTS retry_lease_id UUID;
ALTER TABLE deliveries ADD COLUMN IF NOT EXISTS target_id UUID REFERENCES endpoint_targets(id) ON DELETE SET NULL;
ALTER TABLE deliveries ADD COLUMN IF NOT EXISTS target_url TEXT;
CREATE INDEX IF NOT EXISTS idx_deliveries_pending_retry ON deliveries(next_retry_at) WHERE status = 'PENDING_RETRY';
CREATE INDEX IF NOT EXISTS idx_deliveries_retry_due ON deliveries(status, next_retry_at) WHERE status IN ('PENDING_RETRY', 'RETRY_IN_PROGRESS');

-- Add encryption support columns (idempotent — safe to run on existing tables)
ALTER TABLE events ADD COLUMN IF NOT EXISTS payload_nonce BYTEA;
ALTER TABLE events ADD COLUMN IF NOT EXISTS encryption_version VARCHAR(32);
ALTER TABLE events ADD COLUMN IF NOT EXISTS idempotency_key VARCHAR(128);
ALTER TABLE endpoints ADD COLUMN IF NOT EXISTS ingress_hmac_secret TEXT;
ALTER TABLE endpoints ADD COLUMN IF NOT EXISTS ingress_hmac_secret_encrypted BYTEA;
ALTER TABLE endpoints ADD COLUMN IF NOT EXISTS ingress_hmac_secret_nonce BYTEA;
ALTER TABLE endpoints ADD COLUMN IF NOT EXISTS ingress_hmac_secret_encryption_version VARCHAR(32);
ALTER TABLE endpoints ADD COLUMN IF NOT EXISTS ingress_hmac_secret_previous_encrypted BYTEA;
ALTER TABLE endpoints ADD COLUMN IF NOT EXISTS ingress_hmac_secret_previous_nonce BYTEA;
ALTER TABLE endpoints ADD COLUMN IF NOT EXISTS ingress_hmac_secret_previous_encryption_version VARCHAR(32);
ALTER TABLE endpoints ADD COLUMN IF NOT EXISTS ingress_hmac_secret_previous_expires_at TIMESTAMPTZ;
ALTER TABLE endpoints ADD COLUMN IF NOT EXISTS ingress_signature_header VARCHAR(64);
ALTER TABLE endpoints ADD COLUMN IF NOT EXISTS ingress_provider VARCHAR(32) NOT NULL DEFAULT 'generic';
ALTER TABLE endpoints ADD COLUMN IF NOT EXISTS ingress_timestamp_tolerance_sec INT NOT NULL DEFAULT 300;
ALTER TABLE endpoints ADD COLUMN IF NOT EXISTS ingress_dedupe_window_sec INT NOT NULL DEFAULT 0;
ALTER TABLE endpoints ADD COLUMN IF NOT EXISTS delivery_filter_rules JSONB;
ALTER TABLE endpoints ADD COLUMN IF NOT EXISTS delivery_timeout_ms INT;
ALTER TABLE endpoints ADD COLUMN IF NOT EXISTS outbound_signing_secret_encrypted BYTEA;
ALTER TABLE endpoints ADD COLUMN IF NOT EXISTS outbound_signing_secret_nonce BYTEA;
ALTER TABLE endpoints ADD COLUMN IF NOT EXISTS outbound_signing_secret_encryption_version VARCHAR(32);
ALTER TABLE endpoints ADD COLUMN IF NOT EXISTS outbound_custom_headers_encrypted BYTEA;
ALTER TABLE endpoints ADD COLUMN IF NOT EXISTS outbound_custom_headers_nonce BYTEA;
ALTER TABLE endpoints ADD COLUMN IF NOT EXISTS outbound_custom_headers_encryption_version VARCHAR(32);
ALTER TABLE endpoints ADD COLUMN IF NOT EXISTS outbound_custom_header_keys TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[];
ALTER TABLE endpoints ADD COLUMN IF NOT EXISTS ingress_ip_allowlist TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[];
ALTER TABLE endpoints ADD COLUMN IF NOT EXISTS ingress_content_type_allowlist TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[];
ALTER TABLE endpoints ADD COLUMN IF NOT EXISTS ingress_method_allowlist TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[];
ALTER TABLE endpoints ADD COLUMN IF NOT EXISTS ingress_max_payload_bytes INT;
ALTER TABLE endpoints ADD COLUMN IF NOT EXISTS ingress_rate_limit_rps INT;
ALTER TABLE endpoints ADD COLUMN IF NOT EXISTS delivery_circuit_breaker_threshold INT NOT NULL DEFAULT 0;
ALTER TABLE endpoints ADD COLUMN IF NOT EXISTS delivery_circuit_breaker_open_seconds INT NOT NULL DEFAULT 60;
ALTER TABLE endpoints ADD COLUMN IF NOT EXISTS organization_id UUID;
UPDATE endpoints
SET organization_id = user_id
WHERE organization_id IS NULL;
UPDATE endpoints
SET organization_id = '00000000-0000-0000-0000-000000000000'
WHERE organization_id IS NULL;
ALTER TABLE endpoints ALTER COLUMN organization_id SET NOT NULL;
ALTER TABLE endpoints ALTER COLUMN organization_id SET DEFAULT '00000000-0000-0000-0000-000000000000';
CREATE INDEX IF NOT EXISTS idx_endpoints_organization_created_at ON endpoints(organization_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_endpoint_targets_endpoint_id_created_at ON endpoint_targets(endpoint_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_endpoint_targets_endpoint_id_active ON endpoint_targets(endpoint_id, is_active, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_deliveries_target_id_created_at ON deliveries(target_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_events_endpoint_idempotency_created ON events(endpoint_id, idempotency_key, created_at DESC) WHERE idempotency_key IS NOT NULL;

-- Migration v1: record schema version to prevent re-running in multi-replica deployments
INSERT INTO schema_migrations (version) VALUES (1) ON CONFLICT (version) DO NOTHING;
`;

let pool: Pool | null = null;
let migrationPromise: Promise<void> | null = null;
let legacySecretMigrationPromise: Promise<void> | null = null;

async function migrateLegacyIngressHMACSecrets(activePool: Pool): Promise<void> {
    const legacySecrets = await activePool.query<{
        id: string;
        ingress_hmac_secret: string;
    }>(
        `
        SELECT id::text, ingress_hmac_secret
        FROM endpoints
        WHERE ingress_hmac_secret IS NOT NULL
          AND ingress_hmac_secret <> ''
          AND ingress_hmac_secret_encrypted IS NULL
        ORDER BY created_at ASC
        LIMIT 1000
        `,
    );

    if (legacySecrets.rows.length === 0) {
        return;
    }

    let migrated = 0;
    for (const row of legacySecrets.rows) {
        const plaintext = row.ingress_hmac_secret.trim();
        if (!plaintext) {
            continue;
        }

        let encrypted;
        try {
            encrypted = encryptEndpointSecret(plaintext);
        } catch (error) {
            const message = error instanceof Error ? error.message : String(error);
            if (message.includes('HOOKGUARD_ENCRYPTION_KEY')) {
                console.warn(
                    '⚠️  WARNING: Legacy ingress_hmac_secret values are still plaintext because HOOKGUARD_ENCRYPTION_KEY is not configured in management.',
                );
                return;
            }
            throw error;
        }

        const update = await activePool.query(
            `
            UPDATE endpoints
            SET
                ingress_hmac_secret = NULL,
                ingress_hmac_secret_encrypted = $2,
                ingress_hmac_secret_nonce = $3,
                ingress_hmac_secret_encryption_version = $4
            WHERE id = $1::uuid
              AND ingress_hmac_secret = $5
              AND ingress_hmac_secret_encrypted IS NULL
            `,
            [
                row.id,
                encrypted.ciphertext,
                encrypted.nonce,
                encrypted.version,
                row.ingress_hmac_secret,
            ],
        );
        if (update.rowCount === 1) {
            migrated += 1;
        }
    }

    if (migrated > 0) {
        console.log(`Migrated ${migrated} legacy ingress_hmac_secret values to encrypted storage.`);
    }
}

function getPool(): Pool {
    if (pool) {
        return pool;
    }

    const dbUrl = process.env.DATABASE_URL;
    if (!dbUrl) {
        throw new Error('DATABASE_URL environment variable is required');
    }

    pool = new Pool({
        connectionString: dbUrl,
        max: 20,
        idleTimeoutMillis: 30000,
        connectionTimeoutMillis: 5000,
        ssl: getSslConfig(dbUrl),
    });

    pool.on('error', (err) => {
        console.error('Unexpected DB pool error:', err);
    });

    return pool;
}

function ensureMigrationsReady(activePool: Pool): Promise<void> {
    if (!migrationPromise) {
        migrationPromise = activePool.query(migrationSQL)
            .then(async () => {
                console.log('Database schema verified/created.');
                if (!legacySecretMigrationPromise) {
                    legacySecretMigrationPromise = migrateLegacyIngressHMACSecrets(activePool)
                        .catch((err) => {
                            legacySecretMigrationPromise = null;
                            throw err;
                        });
                }
                await legacySecretMigrationPromise;
            })
            .catch((err) => {
                console.error('Migration error (tables may already exist):', err.message);
                migrationPromise = null;
                legacySecretMigrationPromise = null;
                throw err;
            });
    }
    return migrationPromise;
}

const db = new Proxy({} as Pool, {
    get(_target, prop, receiver) {
        if (prop === 'query') {
            return async (...args: unknown[]) => {
                const activePool = getPool();
                await ensureMigrationsReady(activePool);
                const query = activePool.query.bind(activePool) as (...queryArgs: unknown[]) => Promise<unknown>;
                return query(...args);
            };
        }
        const activePool = getPool();
        const actualPool = activePool as unknown as Record<PropertyKey, unknown>;
        const value = Reflect.get(actualPool, prop, receiver);
        if (typeof value === 'function') {
            return value.bind(activePool);
        }
        return value;
    },
});

export default db;
