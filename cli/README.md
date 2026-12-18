# HookGuard CLI (`hookguard`)

Zero-GC **2.6 MB** Rust flagship single binary (with Go companion source in `cli/`) containing:
- **`hookguard serve`** — zero-infra standalone **Bidirectional Webhook OS** powered by the thread-per-core `mio` + SIMD `memchr` HTTP/1.1 engine (**3.70M req/s** verified edge / **1.36M req/s** AES-256-GCM `fsync` WAL / **599K req/s** `F_FULLFSYNC`), **16 built-in inbound providers**, **Outbound WaaS (`POST /o/publish`)**, **White-Label Embeddable Customer Portal (`GET /portal`)**, **Multi-Destination Event Sinks** (`https://`, `sqs+https://` AWS SigV4, `redis://`, `nats://`, `file://`, `slack://`, `discord://`), **native OpenTelemetry OTLP/HTTP + W3C `traceparent`**, downstream pacing (`delivery_rate_per_sec`, `max_in_flight`, `Retry-After`, poison `auto_disable_after`), `SIGHUP` hot reload, Prometheus `/metrics`, and embedded Obsidian Control Plane UI (`:4040`).
- **`hookguard dev --public`** — local multi-route webhook gateway + `:4040` Obsidian live inspector UI + **1-command zero-account public HTTPS tunnel** (Cloudflare Quick Tunnel / SSH fallback) so real Stripe/GitHub/Shopify webhooks hit `localhost` in 5 seconds.
- **`hookguard bench`** — built-in HTTP/1.1 + hardware `ring` crypto + strict `fsync` / `F_FULLFSYNC` / `async` WAL benchmark with automatic `valid=202 / tampered=401` crypto sanity verification, `--pipeline` tuning, live `--url` load testing, and **`--chaos`** live `SIGKILL` (`kill -9`) zero-loss proof.
- **`hookguard trigger` / `verify`** — 12-provider cryptographic signing and offline verification (including Discord Ed25519).
- **`hookguard export` / `apply`** & control-plane commands — declarative GitOps config-as-code (`${ENV_VAR}` expansion) and DLQ triage/replay.

## Install

```bash
# Universal macOS/Linux installer (verifies SHA-256 checksums automatically — 2.6 MB Zero-GC Rust binary)
curl -fsSL https://raw.githubusercontent.com/dimbulg/HookGuard/main/scripts/install.sh | sh

# Or run the minimal multi-arch Rust container (~10 MB, zero Postgres/Redis)
docker run --rm -p 8080:8080 -p 4040:4040 ghcr.io/dimbulg/hookguard-standalone:latest \
  serve --data /tmp/hg-wal --provider stripe --secret dev_stripe_secret

# Or build the Zero-GC Rust CLI from source
cd rust && cargo build --release --bin hookguard

# Or install the pure-Go companion CLI via Go 1.24+
go install github.com/dimbulg/HookGuard/cli/cmd/hookguard@latest
```

Prebuilt Zero-GC Rust binaries for macOS, Linux, and Windows (`amd64` + `arm64`) are attached to every [GitHub Release](https://github.com/dimbulg/HookGuard/releases).

## Benchmark & `SIGKILL` Chaos Proof (`bench`)

```bash
# Run all 4 default scenarios (Keep-Alive P=1, Pipelined P=64, Strict fsync WAL, AES-256-GCM fsync WAL)
hookguard bench

# Prove zero-loss durability across a real mid-flight SIGKILL (kill -9) crash
hookguard bench --chaos

# Benchmark Apple F_FULLFSYNC / sync_all or async page-cache WAL mode
hookguard bench --mode wal-fullfsync --duration 2s
hookguard bench --mode wal-async --duration 3s

# Load-test any live HookGuard ingress or third-party webhook endpoint with real signatures
hookguard bench \
  --url http://localhost:8080/i/payments \
  --provider standard_webhooks \
  --secret your_outbound_secret \
  --concurrency 64 \
  --pipeline 32 \
  --duration 10s \
  --json
```

## Single-Binary Production Mode (`serve`) — Zero Postgres / Zero Redis

Run a crash-safe production webhook gateway from a single 2.6 MB binary (~10 MB RAM):

```bash
# Full production gateway from GitOps JSON manifest with AES-256-GCM encrypted WAL & ops alerts
HOOKGUARD_ENCRYPTION_KEY="$(openssl rand -hex 32)" \
hookguard serve \
  --config hookguard.endpoints.json \
  --data ./hookguard-wal \
  --sync group-commit \
  --alert-webhook "$SLACK_WEBHOOK_URL" \
  --port 8080 \
  --ui-port 4040

# Zero-downtime hot-reload of hookguard.endpoints.json (or click "Hot Reload" in :4040 UI)
kill -HUP $(pgrep -f "hookguard serve")

# Headless sidecar mode with inline routes (--allow-localhost permits local upstream targets)
hookguard serve \
  --route stripe=http://localhost:4001/billing \
  --route github=http://localhost:4002/ci \
  --provider stripe \
  --secret "$STRIPE_WEBHOOK_SECRET" \
  --dedupe-window 300 \
  --filter-events "payment_intent.*,invoice.paid" \
  --data ./hookguard-wal \
  --allow-localhost \
  --no-ui --quiet
```

### Key `serve` Flags

| Flag | Default | Purpose |
| --- | --- | --- |
| `--config` | `""` | GitOps JSON manifest (`hookguard export` schema, supports `filter_rules`, `transform_rules`, `${ENV_VAR}`, `SIGHUP` & `POST /api/reload`) |
| `--data` | `./hookguard-wal` | Directory for hardware-CRC32C WAL segments & crash-recovery state machine |
| `--sync` | `group-commit` | Durability mode: `group-commit` (POSIX `fsync`/`fdatasync` before `202`), `full-fsync` (`sync_all` / macOS `F_FULLFSYNC`), `async`, or `none` |
| `--encryption-key` | `$HOOKGUARD_ENCRYPTION_KEY` | Optional 32-byte (64-char hex or base64) AES-256-GCM key for at-rest WAL encryption |
| `--shards` | `0` (auto) | WAL lanes (`0` = 1 unified fsync coalescer for strict sync, multi-lane for `async`) |
| `--allow-localhost` | `false` | Permits forwarding to localhost/RFC1918 targets (strict SSRF + DNS-rebinding guard is ON by default) |
| `--alert-webhook` | `$HOOKGUARD_ALERT_WEBHOOK` | SSRF-safe Slack, Discord, PagerDuty, or generic ops alert webhook URL |
| `--otlp-endpoint` | `$OTEL_EXPORTER_OTLP_ENDPOINT` | OpenTelemetry OTLP/HTTP JSON collector URL (e.g. `http://otel-collector:4318`) |
| `--publish-key` | `$HOOKGUARD_PUBLISH_KEY` | Bearer/header API key protecting Bidirectional Outbound `POST /o/publish` |
| `--portal-secret` | `$HOOKGUARD_PORTAL_SECRET` | HMAC-SHA256 signing key for tenant-scoped Embeddable Customer Portal tokens |
| `--portal-admin-key` | `$HOOKGUARD_PORTAL_ADMIN_KEY` | Bearer/header key protecting `POST /api/portal-sessions` |
| `--no-ui` / `--quiet` | `false` | Headless sidecar mode (disables `:4040` UI / per-request access logs) |

### Declarative Edge Payload Transforms (`transform_rules`)

Configure `transform_rules` inside any endpoint in `hookguard.endpoints.json` to sanitize PII and reshape JSON before outbound delivery & Standard Webhooks re-signing:

```json
{
  "slug": "stripe-prod",
  "provider": "stripe",
  "target_url": "https://api.yourapp.com/webhooks/billing",
  "transform_rules": {
    "redact_fields": ["data.object.customer.email", "data.object.customer.ssn"],
    "drop_fields": ["data.object.debug_trace"],
    "rename_fields": { "data.object.amount": "amount_cents" },
    "set_fields": { "_route": "${slug}", "_provider": "${provider}", "_event_id": "${event_id}" }
  }
}
```

## Embedded Obsidian Control Plane (`http://localhost:4040`)

Every `hookguard serve` and `hookguard dev` instance embeds a zero-CDN real-time control plane (`:4040`) with:
- **Live Telemetry & HTML5 Canvas Sparkline:** Real-time RPS, accepted/delivered/filtered/DLQ counters, WAL fsyncs & average batch size.
- **Live Stream:** Search, status filters, Copy-as-cURL, and inline **Edit & Replay** with target URL override.
- **DLQ Inbox:** Deterministic **zero-key SRE root-cause diagnostics** plus 1-click **Safe Replay** and **Replay All DLQ**.
- **Routes & Health:** Per-slug providers, rate limits, filter & transform rules, live circuit breaker states (`CLOSED` / `OPEN` / `HALF_OPEN`), and 1-click **Hot Reload Manifest**.
- **Filter & Transform Simulator:** Test 11-operator JSON dot-path filters AND declarative edge payload transforms live against the compiled Rust engine.

## 5-Second Local Dev Mode + Instant Public HTTPS Tunnel (`dev`)

```bash
hookguard dev \
  --public \
  --port 8080 \
  --ui-port 4040 \
  --route stripe=http://localhost:4001/billing \
  --route github=http://localhost:4002/ci \
  --provider stripe \
  --secret dev_stripe_secret \
  --wal ./dev-wal
```

## Send Signed Test Webhooks (`trigger`) — 12 Providers

```bash
hookguard trigger --url http://localhost:8080/i/payments --provider stripe --secret dev_stripe_secret
hookguard trigger --url http://localhost:8080/i/bot --provider discord --secret discord_dev_seed
hookguard trigger --url http://localhost:8080/i/billing --provider paddle --secret paddle_dev_key
hookguard trigger --url http://localhost:8080/i/stream --provider twitch --secret twitch_dev_key
hookguard trigger --url http://localhost:8080/i/demo --provider generic --count 25
```

## Debug Webhook Signatures Offline (`verify`)

```bash
cat webhook.json | hookguard verify \
  --provider stripe \
  --secret dev_stripe_secret \
  --signature "t=1750000000,v1=..."
```

## Declarative GitOps Config-as-Code (`export` & `apply`)

```bash
export HOOKGUARD_URL=http://localhost:3000
export HOOKGUARD_API_KEY=your-api-key

hookguard export -o hookguard.endpoints.json
hookguard apply -f hookguard.endpoints.json --dry-run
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
  --secret live_stripe_secret \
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
