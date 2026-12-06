# HookGuard Configuration Guide

This guide groups config knobs by operational frequency.

## 1) Rarely Change (baseline posture)
- Security and identity:
  - `HOOKGUARD_ENCRYPTION_KEY`
  - `HOOKGUARD_API_KEY` or `HOOKGUARD_AUTH_KEYS_JSON`
  - `HOOKGUARD_SESSION_SECRET`
- Data retention:
  - `HOOKGUARD_RETENTION_DAYS`
  - `HOOKGUARD_AUDIT_RETENTION_DAYS`
- Core architecture:
  - `INGRESS_STRICT_REDIS_DURABILITY`
  - `FORWARDER_MAX_RETRIES`
  - `FORWARDER_RETRY_BASE_DELAY_SEC`

## 2) Tune During Incidents / Capacity Events
- Ingress pressure controls:
  - `INGRESS_RATE_LIMIT_PER_SLUG_RPS`
  - `INGRESS_RATE_LIMIT_PER_IP_RPS`
  - `INGRESS_MAX_STREAM_BACKLOG`
  - `INGRESS_BACKLOG_FAIL_OPEN`
- Forwarder throughput controls:
  - `FORWARDER_STREAM_CONCURRENCY`
  - `FORWARDER_ENDPOINT_RPS`
  - `FORWARDER_ENDPOINT_MAX_INFLIGHT`
- Replay/control-plane controls:
  - `MANAGEMENT_REPLAY_GLOBAL_RPS`
  - `MANAGEMENT_REPLAY_ENDPOINT_RPS`
  - `MANAGEMENT_REPLAY_API_GLOBAL_PER_MINUTE`
  - `MANAGEMENT_REPLAY_API_ACTOR_PER_MINUTE`
  - `MANAGEMENT_REPLAY_BULK_MAX_ITEMS`
  - `MANAGEMENT_REPLAY_BULK_MAX_CONCURRENCY`

## 3) Dangerous Knobs (change with caution)
- `INGRESS_BACKLOG_FAIL_OPEN=false`
  - safer for downstream stability, riskier for ingress availability.
- `FORWARDER_MAX_RETRIES=0`
  - disables automatic retries.
- Replay rate limits set to `0`
  - removes replay admission throttling.
- Very high `FORWARDER_STREAM_CONCURRENCY`
  - can overload downstream and DB/Redis.

## Presets
Use curated presets in `config/presets/`:
- `small.env`
- `medium.env`
- `large.env`

Apply preset overlay:
```bash
./scripts/config/apply_preset.sh small --base .env.example --output .env.preset
```

Validate effective config:
```bash
./scripts/config/doctor.sh --env-file .env.preset
```

## Preflight (Live Readiness + Schema)

Use preflight before production rollout or local verification:

```bash
./scripts/config/preflight.sh --env-file .env
```

Strict mode upgrades risky conditions to hard failures:

```bash
./scripts/config/preflight.sh --env-file .env --strict
```

When validating an already running stack, require service ports to be up:

```bash
./scripts/config/preflight.sh --env-file .env --strict --expect-services-up
```

What preflight checks:
- required secrets and auth config shape
- Redis connectivity and durability policy posture (`maxmemory-policy`)
- Postgres connectivity
- presence of critical tables/columns/indexes used by ingest/retry/audit flows
- local port sanity
- SSRF allowlist and fail-open posture sanity

JSON output is available for automation:

```bash
./scripts/config/preflight.sh --env-file .env --strict --format json
```

## Symptom -> First Tuning Step
- High ingress `503` from backlog guard:
  1. increase forwarder replicas/concurrency,
  2. then adjust `INGRESS_MAX_STREAM_BACKLOG`.
- Rising retry queue depth:
  1. inspect downstream health,
  2. increase forwarder capacity,
  3. adjust retry base delay.
- DLQ growth spike:
  1. inspect DLQ reason distribution,
  2. verify endpoint policies and downstream availability,
  3. ensure replay admissions are constrained.

## Endpoint-Level Delivery Policies (API/UI)
Per-endpoint policies are configured via management API/UI on endpoint creation:

- `ingress_hmac_secret` + `ingress_signature_header`
- HMAC key rotation via `POST /api/endpoints/{id}/hmac/rotate` with `grace_period_seconds`
- `ingress_ip_allowlist`
- `ingress_content_type_allowlist`
- `ingress_method_allowlist`
- `ingress_max_payload_bytes`
- `ingress_rate_limit_rps`
- `delivery_circuit_breaker_threshold`
- `delivery_circuit_breaker_open_seconds`
- `fanout_target_urls` (additional active downstream targets per endpoint)

These controls are additive to global ingress limits and are intended for tenant/application isolation.
Circuit breaker fields protect downstream targets from repeated failure storms by short-circuiting delivery attempts for a bounded window.
Fanout targets share the same ingress admission policy and produce independent delivery attempt/status records.

## Pre-deploy Config Gate
```bash
./scripts/config/doctor.sh --env-file .env
./scripts/config/preflight.sh --env-file .env --strict
```
