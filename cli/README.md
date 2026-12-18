# HookGuard CLI (`hookguard`)

Zero-dependency **6.4 MB** Go single binary containing:
- **`hookguard serve`** — zero-infra standalone production webhook gateway backed by a crash-safe hardware-CRC32C group-commit WAL (zero Docker, zero PostgreSQL, zero Redis).
- **`hookguard bench`** — built-in HTTP + cryptographic + WAL throughput & latency benchmark (proves performance on your own hardware in 5 seconds, or load-tests any live webhook URL).
- **`hookguard dev`** — local multi-route webhook gateway + `:4040` live inspector UI with search and **Edit & Replay**.
- **`hookguard trigger` / `verify`** — 12-provider cryptographic signing and offline verification (including Discord Ed25519).
- **`hookguard export` / `apply`** & control-plane commands — declarative GitOps config-as-code (`${ENV_VAR}` expansion) and DLQ triage/replay.

## Install

```bash
# Universal macOS/Linux installer (verifies SHA-256 checksums automatically — zero Go required)
curl -fsSL https://raw.githubusercontent.com/dimbulg/HookGuard/main/scripts/install.sh | sh

# Or install via Go 1.24+
go install github.com/dimbulg/HookGuard/cli/cmd/hookguard@latest

# Or build locally in this repository (~6.4 MB stripped static binary)
cd cli && go build -ldflags="-s -w" -o /usr/local/bin/hookguard ./cmd/hookguard
```

Prebuilt macOS, Linux, and Windows binaries (`amd64` + `arm64`) are attached to every [GitHub Release](https://github.com/dimbulg/HookGuard/releases).

## Benchmark Your Hardware In 5 Seconds (`bench`)

```bash
# Run built-in HTTP + Stripe HMAC-SHA256 + Crash-Safe CRC32C WAL group-commit benchmark
hookguard bench

# Benchmark strict fsync durability with 128 workers
hookguard bench --mode wal-sync --provider stripe --concurrency 128 --duration 5s

# Load-test any live HookGuard ingress or third-party webhook endpoint with real signatures
hookguard bench \
  --url http://localhost:8080/i/payments \
  --provider standard_webhooks \
  --secret whsec_your_secret \
  --concurrency 64 \
  --duration 10s \
  --json
```

## Single-Binary Production Mode (`serve`) — Zero Postgres / Zero Redis

Run a crash-safe production webhook gateway from a single binary (~15 MB RAM) with automatic torn-tail WAL recovery, hardware CRC32C framing, group-commit `fsync` before HTTP `202`, edge deduplication, event-type filtering, retries, DLQ logging, embedded Inspector UI, and Prometheus `/metrics`:

```bash
# Run from the exact same GitOps JSON manifest used by full Postgres+Redis clusters
hookguard serve \
  --config hookguard.endpoints.json \
  --data ./hookguard-wal \
  --sync group-commit \
  --port 8080 \
  --ui-port 4040

# Or run as a headless sidecar with inline routes
hookguard serve \
  --route stripe=http://localhost:4001/billing \
  --route github=http://localhost:4002/ci \
  --provider stripe \
  --secret "$STRIPE_WEBHOOK_SECRET" \
  --dedupe-window 300 \
  --filter-events "payment_intent.*,invoice.paid" \
  --data ./hookguard-wal \
  --no-ui --quiet
```

## 5-Second Local Dev Mode (`dev`)

Start a local webhook gateway, multi-service router, signature verifier, auto-retrying forwarder, and embedded live web inspector with **Edit & Replay** and live search:

```bash
# Single service with Stripe verification, optional WAL persistence & Standard Webhooks outbound signing
hookguard dev \
  --port 8080 \
  --ui-port 4040 \
  --forward http://localhost:4000/webhooks \
  --provider stripe \
  --secret whsec_local_dev \
  --outbound-secret whsec_your_base64_signing_key \
  --wal ./dev-wal

# Multi-service local routing (route /i/stripe and /i/github to separate local ports)
hookguard dev \
  --route stripe=http://localhost:4001/billing \
  --route github=http://localhost:4002/ci
```

Open `http://localhost:4040` to inspect incoming payloads in real time, filter by path/payload, copy any event as `curl`, or use **Edit & Replay** to tweak payloads and re-fire at your local server.

## Send Signed Test Webhooks (`trigger`) — 12 Providers

```bash
# Stripe (t=...,v1=...)
hookguard trigger --url http://localhost:8080/i/payments --provider stripe --secret whsec_local_dev

# Discord (Asymmetric Ed25519), Paddle (ts;h1), Twitch EventSub, GitLab, Sentry, GitHub, Shopify, Slack, Standard Webhooks, Linear
hookguard trigger --url http://localhost:8080/i/bot --provider discord --secret discord_dev_seed
hookguard trigger --url http://localhost:8080/i/billing --provider paddle --secret pdl_dev_key
hookguard trigger --url http://localhost:8080/i/stream --provider twitch --secret twitch_dev_key

# Mini load burst (25 events)
hookguard trigger --url http://localhost:8080/i/demo --provider generic --count 25
```

## Debug Webhook Signatures Offline (`verify`)

```bash
cat webhook.json | hookguard verify \
  --provider stripe \
  --secret whsec_local_dev \
  --signature "t=1750000000,v1=..."
```

## Declarative GitOps Config-as-Code (`export` & `apply`)

Export endpoints (with secrets redacted) and declaratively sync across environments with `${ENV_VAR}` secret expansion:

```bash
export HOOKGUARD_URL=http://localhost:3000
export HOOKGUARD_API_KEY=your-api-key

# Export current org endpoints to JSON (also accepted directly by `hookguard serve --config`)
hookguard export -o hookguard.endpoints.json

# Preview create/update/unchanged diff safely
hookguard apply -f hookguard.endpoints.json --dry-run

# Apply declaratively (expands ${STRIPE_WEBHOOK_SECRET} etc. locally before syncing)
hookguard apply -f hookguard.endpoints.json
```

## Production Control Plane Commands

```bash
hookguard status
hookguard endpoints list
hookguard endpoints create \
  --slug stripe-prod \
  --target https://api.yourapp.com/webhooks \
  --provider stripe \
  --secret whsec_live \
  --dedupe-window 3600 \
  --filter-events "payment_intent.*,invoice.paid" \
  --timeout-ms 5000
hookguard endpoints pause <endpoint-id>
hookguard endpoints resume <endpoint-id>
hookguard endpoints rotate-secret --secret new-secret --grace-sec 900 <endpoint-id>
hookguard events list --status filtered <endpoint-id>
hookguard dlq list --replayable
hookguard dlq diagnose <delivery-id> --mode auto
hookguard dlq replay <delivery-id>
hookguard test-delivery <endpoint-id>
```
