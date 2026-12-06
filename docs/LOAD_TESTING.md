# Load Testing Guide

This project includes a reproducible load harness for the critical flows required before production rollout.

## Prerequisites

- Running HookGuard stack (`ingress`, `forwarder`, `management`, `postgres`, `redis`)
- Mock target available in network as `mock-target` (recommended: `docker-compose.smoke.yml`)
- `curl`, `jq`
- Management admin API key exported as `HOOKGUARD_API_KEY`

## Scenarios Covered

`scripts/load/run_scenarios.sh` runs:

1. `burst-mixed` — high-concurrency ingress burst with mixed payload sizes.
2. `steady-small` — sustained steady-state ingress with small payloads.
3. `flaky-downstream` — downstream intermittent failures (`503` then recover).
4. `slow-downstream` — downstream latency degradation/backlog growth.
5. `prolonged-slow-downstream` — longer degraded period to grow queue/retry pressure under sustained downstream slowness.
6. `fanout-burst` — ingress burst into a fanout endpoint (primary + additional targets) to validate per-event delivery amplification behavior.
7. `endpoint-test-storm` — burst of management `test-delivery` requests (`POST /api/endpoints/{id}/test-delivery`) to validate control-plane guardrails and queue behavior.
8. `bulk-replay-api` — burst of management bulk replay requests (`POST /api/v1/deliveries/replay-bulk`) to validate batched replay path under concurrency.
9. `mass-replay` — replay storm in parallel with new ingress traffic.
10. `large-payload` — large body ingestion (1 MiB default payload).

Each scenario captures:

- accepted request ratio (`2xx`)
- ingress/replay latency (`avg`, `p95`, `p99`)
- queue pressure snapshots from forwarder metrics (`lag`, `pending`, `retry depth`, `DLQ depth`)

Interpretation note:
- For ingress and single replay/test-delivery APIs, accepted responses are typically `202`.
- For replay-bulk API, accepted responses include `202` and `207` (partial success).

## Run

```bash
export HOOKGUARD_API_KEY='<admin-key>'
./scripts/load/run_scenarios.sh
```

Optional overrides:

```bash
MANAGEMENT_URL=http://localhost:3000 \
INGRESS_URL=http://localhost:8080 \
FORWARDER_METRICS_URL=http://localhost:9090/metrics \
REPORT_PATH=docs/LOAD_BASELINE_REPORT.md \
RESULTS_PATH=docs/load-results.json \
HOOKGUARD_API_KEY='<admin-key>' \
./scripts/load/run_scenarios.sh
```

## Output

A markdown report is generated at `docs/LOAD_BASELINE_REPORT.md`.
A machine-readable report is generated at `docs/load-results.json` (or `RESULTS_PATH`).

Use this report as a baseline for:

- capacity planning
- regression checks after queue/retry policy changes
- validating replay/backlog guard behavior under concurrent load

## Regression Threshold Gate

Run threshold assertions against machine-readable results:

```bash
./scripts/load/assert_thresholds.sh docs/load-results.json config/load/thresholds.json
```

The script fails when scenario metrics exceed configured SLO bounds.

## CI Recommendation

Run the load script in a dedicated nightly workflow and keep `compose_smoke.sh` as the mandatory PR gate.
This repository includes a scheduled workflow: `.github/workflows/load-nightly.yml`.
