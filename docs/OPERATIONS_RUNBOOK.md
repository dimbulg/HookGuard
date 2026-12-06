# HookGuard Operations Runbook

## Purpose
This runbook defines production operations for HookGuard:
- SLO targets and alerting baseline
- deployment and rollback checklist
- incident response procedures
- backup/restore and routine maintenance

## Service Health Endpoints
- `ingress`
  - liveness: `GET /livez` on app port (`8080` by default)
  - readiness: `GET /readyz` on app port (`8080` by default)
  - metrics: `GET /metrics` on metrics port (`9090` by default)
- `forwarder`
  - liveness: `GET /healthz` on metrics port (`9090` by default)
  - readiness: `GET /readyz` on metrics port (`9090` by default)
  - metrics: `GET /metrics` on metrics port (`9090` by default)
- `management`
  - liveness: `GET /api/healthz` on app port (`3000` by default)
  - readiness: `GET /api/readyz` on app port (`3000` by default)

## SLO Baseline
- Ingress availability SLO (rolling 30d): `99.9%`
  - API considered available when `/readyz` is `200` and ingress can accept traffic.
- Delivery execution SLO (rolling 30d): `99.5%` eventually completed (`SUCCESS` or terminal `FAILED` with DLQ evidence) within retry policy.
- Control-plane SLO (rolling 30d): `99.9%` for management auth + endpoint CRUD API.

## SLO Metric Set (Prometheus)
- Ingest rate:
  - `rate(hookguard_ingress_webhooks_total{outcome="accepted"}[5m])`
- Delivery success rate:
  - `rate(hookguard_forwarder_deliveries_total{outcome="success"}[5m]) / rate(hookguard_forwarder_deliveries_total[5m])`
- Delivery latency p95/p99:
  - `histogram_quantile(0.95, sum by (le) (rate(hookguard_forwarder_forward_duration_seconds_bucket[5m])))`
  - `histogram_quantile(0.99, sum by (le) (rate(hookguard_forwarder_forward_duration_seconds_bucket[5m])))`
- Queue lag and pending:
  - `hookguard_forwarder_group_lag`
  - `hookguard_forwarder_group_pending`
- Retry pressure:
  - `hookguard_forwarder_retry_queue_depth`
  - `rate(hookguard_forwarder_deliveries_total{outcome="retry_scheduled"}[5m])`
- DLQ pressure:
  - `hookguard_forwarder_dlq_depth`
  - `rate(hookguard_forwarder_stream_terminal_drops_total[5m])`
- Throttling/backpressure signals:
  - `rate(hookguard_ingress_webhooks_total{outcome="rejected_rate_limit"}[5m])`
  - `rate(hookguard_ingress_stream_backlog_rejections_total[5m])`
  - `rate(hookguard_forwarder_stream_backpressure_deferrals_total[5m])`

Use these metrics as the primary error-budget inputs for alerts in `monitoring/prometheus/hookguard-alerts.rules.yml`.

## Deployment Checklist
1. Confirm required secrets are present:
   - `HOOKGUARD_API_KEY` (legacy mode) **or** `HOOKGUARD_AUTH_KEYS_JSON` (key-registry mode with optional per-key `permissions` and `endpoint_slugs`)
   - `HOOKGUARD_READONLY_API_KEY` (optional, legacy mode)
   - `HOOKGUARD_SESSION_SECRET` (recommended; required when using key registry without legacy admin key)
   - `HOOKGUARD_ENCRYPTION_KEY` (same value for ingress, forwarder, management)
2. Confirm Redis durability posture:
   - `maxmemory-policy noeviction`
   - `appendonly yes`
3. Run DB migrations/schema bootstrap (`docker/postgres/init.sql` compatible with idempotent startup).
4. Verify retention settings for cron:
   - `HOOKGUARD_RETENTION_DAYS`
   - `HOOKGUARD_AUDIT_RETENTION_DAYS`
5. Run config and live preflight gates:
   - `./scripts/config/doctor.sh --env-file .env`
   - `./scripts/config/preflight.sh --env-file .env --strict`
6. Apply new version with rolling strategy.
7. Verify readiness:
   - `ingress /readyz`
   - `forwarder /readyz`
   - `management /api/readyz`
8. Verify queue movement after deploy:
   - `hookguard_ingress_forwarder_group_lag`
   - `hookguard_forwarder_group_pending`
   - `hookguard_forwarder_deliveries_total{outcome="success"}`
9. Verify no alert fires from `monitoring/prometheus/hookguard-alerts.rules.yml`.
10. Run strict post-start preflight with running services expectation:
   - `./scripts/config/preflight.sh --env-file .env --strict --expect-services-up`

## Rollback Checklist
1. Roll back images to previous known-good tag.
2. Keep DB schema (migrations are additive/idempotent); do not drop new columns in incident rollback.
3. Confirm forwarder catches up:
   - lag/pending trend decreasing
   - no sustained `dlq_write_failures_total` growth.
4. Open incident ticket with:
   - deploy timestamp
   - triggered alerts
   - impacted tenant/endpoints

## Capacity Presets
- Config presets are shipped in:
  - `config/presets/small.env`
  - `config/presets/medium.env`
  - `config/presets/large.env`
- Apply a preset by exporting env variables (or copying selected values into your deployment system) and then validating with load tests.
- Sizing reference: `docs/SIZING_GUIDE.md`.

## Validation Gates
- Mandatory pre-merge script gate:
  - `bash -n scripts/ci/compose_smoke.sh`
  - `bash -n scripts/load/run_scenarios.sh`
  - `bash -n scripts/load/assert_thresholds.sh`
  - `bash -n scripts/config/doctor.sh`
  - `bash -n scripts/config/preflight.sh`
  - `bash -n scripts/config/apply_preset.sh`
  - `bash -n scripts/dev/gen-secrets.sh`
  - `bash -n scripts/dev/quickstart.sh`
  - enforced in CI job `Scripts Syntax`
- Mandatory pre-merge preflight gate:
  - CI job `Preflight Checks` provisions Redis/Postgres, applies schema bootstrap, and runs:
    - `./scripts/config/preflight.sh --env-file .env.ci --strict`
  - CI artifact:
    - `hookguard-preflight-report` (`artifacts/preflight-ci.json`)
- Mandatory pre-merge integration gate:
  - `SMOKE_MODE=quick ./scripts/ci/compose_smoke.sh`
  - Covers ingest success, induced retry, DLQ transition, replay via queue.
  - CI artifact: `hookguard-compose-smoke-quick-report` (`artifacts/compose-smoke-quick.json`).
- Extended smoke (nightly/manual):
  - `SMOKE_MODE=extended ./scripts/ci/compose_smoke.sh`
  - Adds replay-bulk, endpoint test-delivery, endpoint events API filter checks, and fanout multi-target delivery verification (all-success, replay-manual fanout, and mixed outcome matrix).
  - CI artifact: `hookguard-compose-smoke-extended-report` (`artifacts/compose-smoke-extended.json`).
- Live UI fanout smoke (scheduled/manual):
  - workflow: `.github/workflows/ui-live-fanout.yml`
  - validates non-mocked fanout creation/ingest/replay behavior through management UI.
  - artifacts: `playwright-report-ui-live-fanout`, `ui-live-fanout-compose-logs` (on failure).
- Quickstart walkthrough acceptance (scheduled/manual):
  - workflow: `.github/workflows/quickstart-walkthrough.yml`
  - validates operator path `gen-secrets -> doctor -> preflight -> quickstart -> walkthrough`.
  - enforces machine-readable evidence validation via `scripts/ci/validate_quickstart_reports.sh`.
  - artifacts:
    - `hookguard-quickstart-walkthrough-logs` (contains `quickstart.log`, `walkthrough.log`, `preflight-post-start.json`, `walkthrough-report.json`),
    - `hookguard-quickstart-preflight-report`,
    - `hookguard-quickstart-walkthrough-report`,
    - `hookguard-quickstart-walkthrough-compose-logs` (on failure).
- Recommended periodic load validation:
  - `./scripts/load/run_scenarios.sh`
  - output report: `docs/LOAD_BASELINE_REPORT.md`
  - machine-readable output: `docs/load-results.json`
  - regression gate: `./scripts/load/assert_thresholds.sh docs/load-results.json config/load/thresholds.json`
  - Nightly artifacts: `hookguard-load-baseline-report`, `hookguard-load-results-json`.
- Config hygiene gate:
  - `./scripts/config/doctor.sh --env-file .env`
  - `./scripts/config/preflight.sh --env-file .env --strict`

## Incident Playbooks

### 1) Ingress Backlog Shedding (`503` on ingress)
Symptoms:
- rising `hookguard_ingress_stream_backlog_rejections_total`
- `hookguard_ingress_stream_backlog_guard_shedding_mode = 1`
- high `hookguard_ingress_forwarder_group_lag` or `pending`

Actions:
1. Check forwarder readiness (`/readyz`).
2. Check Redis saturation and latency.
3. Scale forwarder replicas or increase `FORWARDER_STREAM_CONCURRENCY` carefully.
4. If Redis memory pressure is high, reduce ingress rate or temporarily raise capacity.
5. Keep `INGRESS_BACKLOG_FAIL_OPEN=false` only if downstream stability is prioritized over acceptance.

### 2) DLQ Growth
Symptoms:
- rising `hookguard_forwarder_dlq_depth`
- rising `hookguard_forwarder_stream_terminal_drops_total`

Actions:
1. Sample DLQ entries by reason (`invalid_stream_event_json`, `endpoint_not_found`, etc.).
2. Identify endpoint-specific failures and notify owners.
3. Fix malformed producers or endpoint configs.
4. If `dlq_write_failures_total` is rising, treat as critical durability incident.

### 3) Retry Queue Stuck
Symptoms:
- `hookguard_forwarder_retry_queue_depth` continuously rising
- low/flat success counter rate

Actions:
1. Verify target endpoint health (429/503/timeouts).
2. Inspect throttling/inflight constraints:
   - `FORWARDER_ENDPOINT_RPS`
   - `FORWARDER_ENDPOINT_MAX_INFLIGHT`
   - optional global inflight limit.
3. Scale forwarder horizontally.
4. If only a subset of tenants is hot, use per-endpoint throttling to isolate.

### 4) Durable Write / Queue Publish Gap Recovery
Symptoms:
- rising `hookguard_ingress_recovery_enqueued_events_total`
- rising `hookguard_ingress_recovery_errors_total`

Actions:
1. Check Redis availability and enqueue latency.
2. Confirm recovery worker settings:
   - `INGRESS_RECOVERY_ENABLED=true`
   - `INGRESS_RECOVERY_INTERVAL_SEC`
   - `INGRESS_RECOVERY_MIN_AGE_SEC`
3. Query unresolved persisted events:
```sql
SELECT COUNT(*)
FROM events e
LEFT JOIN deliveries d ON d.event_id = e.id
WHERE d.id IS NULL;
```
4. If growth persists, treat as priority-1 durability incident.

### 5) Endpoint Policy Lookup Failures
Symptoms:
- rising `hookguard_ingress_endpoint_policy_lookup_errors_total`

Actions:
1. Check Postgres connectivity from ingress.
2. Verify `INGRESS_ENDPOINT_POLICY_FAIL_OPEN` value aligns with risk posture.
3. If fail-open is enabled, monitor for potential unauthorized traffic increase.

### 6) Legacy Secret Migration Verification
After rolling out encrypted endpoint secrets, verify legacy plaintext is drained:
```sql
SELECT COUNT(*) AS legacy_plaintext_secrets
FROM endpoints
WHERE ingress_hmac_secret IS NOT NULL
  AND ingress_hmac_secret <> ''
  AND ingress_hmac_secret_encrypted IS NULL;
```
Expected steady-state: `0`.

### 7) Control-plane Abuse / Misconfiguration Investigation
Symptoms:
- unexpected endpoint creation/replay/test-delivery activity
- spikes in management `429`/`403` responses
- suspicious actor behavior within one tenant

Actions:
1. Open Management UI `Audit Trail` panel (requires `audit:read`) and filter by `outcome`, `action`, and `resource`.
2. Export CSV for incident handoff and timeline reconstruction.
3. Correlate with API guardrails (`MANAGEMENT_*` limits) and update per-actor scopes (`permissions`, `endpoint_slugs`) if required.
4. For deep forensics, run tenant-scoped SQL query from “On-Call Query Snippets”.

## Backup and Restore

### Postgres Backup (daily minimum)
```bash
pg_dump "$DATABASE_URL" --format=custom --file=hookguard-$(date +%F).dump
```

### Postgres Restore (staging validation)
```bash
createdb hookguard_restore
pg_restore --no-owner --no-privileges --dbname=hookguard_restore hookguard-YYYY-MM-DD.dump
```

### Redis Backup
- Prefer Redis replication + persistent volume snapshots.
- If using AOF (`appendonly yes`), validate restore drills from snapshot+volume copy.

## Routine Maintenance
- Daily:
  - check alert dashboard
  - inspect lag/pending/dlq/retry depth trends
- Weekly:
  - verify backup restore on staging
  - review top failing endpoints
- Monthly:
  - review retention effectiveness (`events`, `event_payloads`, `deliveries`, `management_audit_log` growth)
  - review SLO error budget burn

## On-Call Query Snippets
Oldest retries:
```sql
SELECT id, event_id, retry_count, next_retry_at
FROM deliveries
WHERE status IN ('PENDING_RETRY', 'RETRY_IN_PROGRESS')
ORDER BY next_retry_at NULLS LAST
LIMIT 100;
```

Event payload partition footprint:
```sql
SELECT relname AS partition, pg_total_relation_size(c.oid) AS bytes
FROM pg_class c
WHERE relname LIKE 'event_payloads_%'
ORDER BY bytes DESC
LIMIT 20;
```

Recent control-plane actions (tenant scoped):
```sql
SELECT created_at, actor_key_id, actor_role, action, resource_type, outcome
FROM management_audit_log
WHERE organization_id = '<org-uuid>'
ORDER BY created_at DESC, id DESC
LIMIT 100;
```
