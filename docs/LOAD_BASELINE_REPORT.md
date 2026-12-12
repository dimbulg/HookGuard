# HookGuard Load Baseline Report

For measured Go hot-path micro-benchmarks (multi-provider signature verification, AES-256-GCM encryption, outbound Standard Webhooks signing, rate limiting, and SSRF checks), see **[Hot-Path Benchmarks](BENCHMARKS.md)**.

## Full-Stack Load Testing Scenarios

Run `./scripts/load/run_scenarios.sh` against a live Docker Compose stack to generate `docs/load-results.json` and validate SLO thresholds with `./scripts/load/assert_thresholds.sh`:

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

See [Load Testing Guide](LOAD_TESTING.md) and [Sizing Guide](SIZING_GUIDE.md) for hardware sizing presets (`small`, `medium`, `large`).
