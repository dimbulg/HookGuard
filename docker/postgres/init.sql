-- Endpoints table
CREATE TABLE IF NOT EXISTS endpoints (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL, -- owner linkage (legacy compatibility)
    organization_id UUID NOT NULL DEFAULT '00000000-0000-0000-0000-000000000000', -- tenant/org scope
    slug VARCHAR(32) UNIQUE NOT NULL, -- example: rk7_9X2pQ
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

-- Optional additional fanout targets per endpoint.
-- The primary target remains endpoints.target_url.
CREATE TABLE IF NOT EXISTS endpoint_targets (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    endpoint_id UUID NOT NULL REFERENCES endpoints(id) ON DELETE CASCADE,
    target_url TEXT NOT NULL,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (endpoint_id, target_url)
);

-- Accepted webhook events
CREATE TABLE IF NOT EXISTS events (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    endpoint_id UUID REFERENCES endpoints(id) ON DELETE CASCADE,
    http_method VARCHAR(10) NOT NULL,
    headers JSONB NOT NULL, -- original inbound headers
    query_params JSONB,
    payload BYTEA, -- payload (ciphertext when encryption is enabled)
    payload_nonce BYTEA, -- AES-GCM nonce for payload when encrypted
    encryption_version VARCHAR(32), -- e.g. aes-gcm-v1
    payload_size_bytes INT NOT NULL,
    idempotency_key VARCHAR(128),
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

-- Partitioned payload storage for cheap retention (daily partitions)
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

-- Delivery attempts (1 event can have N attempts)
CREATE TABLE IF NOT EXISTS deliveries (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    event_id UUID REFERENCES events(id) ON DELETE CASCADE,
    target_id UUID REFERENCES endpoint_targets(id) ON DELETE SET NULL,
    target_url TEXT,
    status VARCHAR(20) NOT NULL, -- PENDING, SUCCESS, FAILED, FILTERED, PENDING_RETRY, RETRY_IN_PROGRESS
    response_status_code INT, -- downstream HTTP status code (for example 200)
    response_time_ms INT,
    response_body TEXT, -- first 1000 characters of response body for debugging
    is_manual BOOLEAN DEFAULT FALSE,
    retry_count INT NOT NULL DEFAULT 0,
    next_retry_at TIMESTAMP WITH TIME ZONE DEFAULT NULL,
    retry_lease_id UUID,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

-- Immutable management control-plane audit trail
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

-- Indexes for dashboard/API reads
CREATE INDEX IF NOT EXISTS idx_events_endpoint_id ON events(endpoint_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_events_endpoint_idempotency_created ON events(endpoint_id, idempotency_key, created_at DESC) WHERE idempotency_key IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_endpoint_targets_endpoint_id_created_at ON endpoint_targets(endpoint_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_endpoint_targets_endpoint_id_active ON endpoint_targets(endpoint_id, is_active, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_deliveries_event_id ON deliveries(event_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_deliveries_target_id_created_at ON deliveries(target_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_events_endpoint_idempotency_created ON events(endpoint_id, idempotency_key, created_at DESC) WHERE idempotency_key IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_deliveries_event_status ON deliveries(event_id, status);
CREATE INDEX IF NOT EXISTS idx_deliveries_event_manual_true ON deliveries(event_id) WHERE is_manual = true;

-- Fast endpoint lookup by slug (ingress/forwarder hot path)
CREATE INDEX IF NOT EXISTS idx_endpoints_slug_active ON endpoints(slug) WHERE is_active = true;
CREATE INDEX IF NOT EXISTS idx_endpoints_organization_created_at ON endpoints(organization_id, created_at DESC);

-- Indexes for cron retention cleanup
CREATE INDEX IF NOT EXISTS idx_deliveries_created_at ON deliveries(created_at);
CREATE INDEX IF NOT EXISTS idx_events_created_at ON events(created_at);
CREATE INDEX IF NOT EXISTS idx_management_audit_org_created_at ON management_audit_log(organization_id, created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_management_audit_created_at ON management_audit_log(created_at DESC, id DESC);

-- Index for retry worker scheduling
CREATE INDEX IF NOT EXISTS idx_deliveries_pending_retry ON deliveries(next_retry_at) WHERE status = 'PENDING_RETRY';
CREATE INDEX IF NOT EXISTS idx_deliveries_retry_due ON deliveries(status, next_retry_at) WHERE status IN ('PENDING_RETRY', 'RETRY_IN_PROGRESS');

-- Idempotent ALTERs for existing deployments
ALTER TABLE events ADD COLUMN IF NOT EXISTS payload_nonce BYTEA;
ALTER TABLE events ADD COLUMN IF NOT EXISTS encryption_version VARCHAR(32);
ALTER TABLE events ADD COLUMN IF NOT EXISTS idempotency_key VARCHAR(128);
CREATE TABLE IF NOT EXISTS endpoint_targets (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    endpoint_id UUID NOT NULL REFERENCES endpoints(id) ON DELETE CASCADE,
    target_url TEXT NOT NULL,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (endpoint_id, target_url)
);
ALTER TABLE deliveries ADD COLUMN IF NOT EXISTS retry_count INT NOT NULL DEFAULT 0;
ALTER TABLE deliveries ADD COLUMN IF NOT EXISTS next_retry_at TIMESTAMP WITH TIME ZONE DEFAULT NULL;
ALTER TABLE deliveries ADD COLUMN IF NOT EXISTS retry_lease_id UUID;
ALTER TABLE deliveries ADD COLUMN IF NOT EXISTS target_id UUID REFERENCES endpoint_targets(id) ON DELETE SET NULL;
ALTER TABLE deliveries ADD COLUMN IF NOT EXISTS target_url TEXT;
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
