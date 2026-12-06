# HookGuard Sizing Guide

Sizing depends on payload size, downstream latency/error profile, and replay volume. Start from these presets and adjust with real metrics.

## Baseline Assumptions

- Average payload: `8-16 KiB`
- Peak payload: up to `1 MiB`
- Retry policy: exponential backoff (`FORWARDER_MAX_RETRIES`, `FORWARDER_RETRY_BASE_DELAY_SEC`)
- Redis `maxmemory-policy noeviction`
- Postgres 15 with WAL and regular vacuum/autovacuum health checks

## Presets

| Profile | Throughput Target | Redis | Postgres | Forwarder Replicas | Key Env Knobs |
| --- | --- | --- | --- | ---: | --- |
| Small | up to `100 req/s` ingress, low replay | `1 vCPU / 1-2 GB RAM` | `2 vCPU / 4 GB RAM` | `1-2` | `FORWARDER_STREAM_CONCURRENCY=16`, `FORWARDER_ENDPOINT_RPS=30`, `INGRESS_MAX_STREAM_BACKLOG=5000` |
| Medium | up to `500 req/s` ingress, moderate replay | `2 vCPU / 4-8 GB RAM` | `4 vCPU / 8-16 GB RAM` | `3-5` | `FORWARDER_STREAM_CONCURRENCY=64`, `FORWARDER_ENDPOINT_RPS=80`, `INGRESS_MAX_STREAM_BACKLOG=20000` |
| Large | `1000+ req/s` ingress, heavy replay/backlog | `4+ vCPU / 16+ GB RAM` | `8+ vCPU / 32+ GB RAM` | `6-12` | `FORWARDER_STREAM_CONCURRENCY=128`, `FORWARDER_ENDPOINT_RPS=120`, `INGRESS_MAX_STREAM_BACKLOG=75000` |

## Retry and Backlog Guidance

- Keep `FORWARDER_MAX_RETRIES` aligned with downstream SLO/error budgets (typical `3..6`).
- For noisy downstreams, increase `FORWARDER_RETRY_BASE_DELAY_SEC` and keep jitter enabled.
- Use ingress backlog guard (`INGRESS_MAX_STREAM_BACKLOG`) as a protection threshold, not a steady-state target.
- Monitor `hookguard_forwarder_retry_queue_depth` and `hookguard_forwarder_group_pending`; sustained growth means capacity mismatch or downstream incident.

## Control-Plane Guardrails (Management API)

Use explicit limits for replay/create/test operations so management traffic cannot starve the data-plane.

| Profile | Replay RPS (`global/endpoint`) | Endpoint Create (`global/actor` per min) | Endpoint Test (`global/actor` per min) | Replay API (`global/actor` per min) | Replay Bulk (`max_items / max_concurrency`) |
| --- | --- | --- | --- | --- |
| Small | `100 / 20` | `120 / 30` | `180 / 60` | `300 / 120` | `50 / 5` |
| Medium | `250 / 60` | `360 / 120` | `480 / 160` | `900 / 360` | `100 / 8` |
| Large | `800 / 180` | `1200 / 300` | `1800 / 500` | `2400 / 900` | `150 / 12` |

Related env knobs:
- `MANAGEMENT_REPLAY_GLOBAL_RPS`, `MANAGEMENT_REPLAY_ENDPOINT_RPS`
- `MANAGEMENT_ENDPOINT_CREATE_GLOBAL_PER_MINUTE`, `MANAGEMENT_ENDPOINT_CREATE_ACTOR_PER_MINUTE`
- `MANAGEMENT_ENDPOINT_TEST_GLOBAL_PER_MINUTE`, `MANAGEMENT_ENDPOINT_TEST_ACTOR_PER_MINUTE`, `MANAGEMENT_ENDPOINT_TEST_MAX_PAYLOAD_BYTES`
- `MANAGEMENT_REPLAY_API_GLOBAL_PER_MINUTE`, `MANAGEMENT_REPLAY_API_ACTOR_PER_MINUTE`
- `MANAGEMENT_REPLAY_BULK_MAX_ITEMS`, `MANAGEMENT_REPLAY_BULK_MAX_CONCURRENCY`

## Retention Guidance

- `HOOKGUARD_RETENTION_DAYS`: typically `7..30` depending on replay/audit needs.
- `HOOKGUARD_AUDIT_RETENTION_DAYS`: typically `90..365` for compliance/forensics.
- Validate partition cleanup and table growth monthly (`events`, `event_payloads_*`, `deliveries`, `management_audit_log`).

## Critical SLO Metrics

Track these as first-class indicators:

- `ingress rate` and `503/429 share`
- `delivery success rate` and retry saturation
- `p95/p99 delivery latency`
- `forwarder lag/pending`
- `retry queue depth`
- `DLQ depth and ingress into DLQ`
- `throttling/backlog guard hits`

## Target Metric Ranges by Preset

| Profile | Typical p95 delivery latency | Typical p99 delivery latency | Healthy lag range | Healthy retry depth |
| --- | --- | --- | --- | --- |
| Small | `< 1.5s` | `< 3.0s` | `< 5k` | `< 2k` |
| Medium | `< 1.2s` | `< 2.5s` | `< 20k` | `< 8k` |
| Large | `< 1.0s` | `< 2.0s` | `< 75k` | `< 20k` |

These are operational guardrails, not strict guarantees. Validate with your downstream profile.

## Symptom-to-Action Mapping

| Symptom | First action | Second action | Last resort |
| --- | --- | --- | --- |
| `queue lag` grows continuously | Scale forwarder replicas | Increase `FORWARDER_STREAM_CONCURRENCY` | Raise `INGRESS_MAX_STREAM_BACKLOG` temporarily |
| `retry queue depth` grows with many 429/503 | Increase retry base delay | Reduce endpoint RPS/inflight for hot endpoints | Lower replay limits during incident |
| `DLQ depth` rises rapidly | Inspect DLQ reasons + endpoint failures | Fix endpoint policy/config mismatch | Pause replay/bulk actions until stable |
| ingress `503` backlog shedding | Verify forwarder readiness and Redis health | Tune backlog threshold/hysteresis | Temporarily fail-open if availability priority |

## Tuning Order

1. Scale forwarder replicas (horizontal first).
2. Tune `FORWARDER_STREAM_CONCURRENCY` and endpoint throttles.
3. Tune retry policy (`FORWARDER_MAX_RETRIES`, `FORWARDER_RETRY_BASE_DELAY_SEC`, jitter).
4. Re-evaluate ingress backlog threshold and adaptive memory-pressure settings.
5. Tune retention windows only after delivery/retry SLO is stable.
