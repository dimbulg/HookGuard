# HookGuard Load Baseline Report

Generated: 2026-02-28

Status in this workspace session: Docker daemon is unavailable locally, so live load numbers could not be captured here.

Use `./scripts/load/run_scenarios.sh` on a host with Docker/stack running to regenerate this file with measured values.
Machine-readable output is also generated as `docs/load-results.json` and can be validated with
`./scripts/load/assert_thresholds.sh`.

The generated report includes:

- burst ingress
- steady-state stream
- flaky/slow downstream behavior
- prolonged downstream degradation behavior
- fanout endpoint burst behavior (multi-target delivery amplification)
- endpoint test-delivery API storm
- replay-bulk API storm
- replay storm + parallel ingress
- large payload ingest
- lag/pending/retry/DLQ snapshots
