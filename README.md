<p align="center">
  <img src="assets/hookguard-logo.png" alt="HookGuard logo" width="104" height="104" />
</p>

<h1 align="center">HookGuard</h1>

<p align="center">
  <strong>2.85M req/s verified edge · 463K req/s strict <code>fsync</code> WAL · 6.8 MB zero-dependency Go binary (MIT).</strong><br />
  Verify 12 webhook providers (Stripe, GitHub, Shopify, Slack, Linear, Discord Ed25519, Paddle, Twitch, GitLab, Sentry &amp; Standard Webhooks) with <strong>0 allocs/op</strong> — persist durably with AES-256-GCM hardware-CRC32C group-commit WAL or PostgreSQL + Redis Streams — survive <code>kill -9</code> with <strong>zero lost webhooks</strong>.
</p>

<p align="center">
  <a href="https://github.com/dimbulg/HookGuard/actions/workflows/ci.yml"><img src="https://github.com/dimbulg/HookGuard/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-ccff00?labelColor=060911" alt="License: MIT" /></a>
  <img src="https://img.shields.io/badge/Binary-6.8%20MB%20Zero%20Deps-00ADD8?logo=go&logoColor=white" alt="6.8 MB Single Binary" />
  <a href="docs/BENCHMARKS.md"><img src="https://img.shields.io/badge/Verified%20Edge-2.85M%20req%2Fs-10B981" alt="2.85M req/s Verified Edge" /></a>
  <a href="docs/BENCHMARKS.md"><img src="https://img.shields.io/badge/Strict%20fsync%20WAL-463K%20req%2Fs-10B981" alt="463K req/s Strict fsync WAL" /></a>
  <a href="docs/PROVIDERS.md"><img src="https://img.shields.io/badge/Providers-12%20(HMAC%20%2B%20Ed25519)-10B981" alt="12 Built-in Providers" /></a>
  <a href="mcp/README.md"><img src="https://img.shields.io/badge/MCP-15%20Guarded%20Tools-6366F1" alt="Universal MCP Server" /></a>
</p>

---

## Prove It On Your Own Machine In 8 Seconds

Don't trust benchmark slides — install the **6.8 MB static Go binary** (zero Docker, zero CGo, zero Postgres/Redis required), benchmark real TCP HTTP/1.1 + Stripe HMAC-SHA256 verification + strict `fsync` AES-256-GCM WAL, and watch HookGuard survive a live **`kill -9` (`SIGKILL`)** with **0 lost webhooks**:

```bash
# 1. Install HookGuard (SHA-256 verified macOS/Linux installer)
curl -fsSL https://raw.githubusercontent.com/dimbulg/HookGuard/main/scripts/install.sh | sh

# 2. Benchmark verified edge + strict fsync WAL + AES-256-GCM WAL on your own CPU (~8 seconds)
hookguard bench

# 3. Run the live SIGKILL (kill -9) crash-recovery chaos proof (~3 seconds)
hookguard bench --chaos
```

Actual unmodified output measured on an **Apple M2 (`darwin/arm64`, 8 CPUs, Go 1.26)** — client, server, loopback TCP, Stripe HMAC-SHA256 verification (with automatic `valid=202 / tampered=401` sanity check), AES-256-GCM encryption, and APFS `fsync` all running on the same laptop:

```text
  HookGuard Engine Benchmark  (darwin/arm64 · 8 CPUs · go1.26.0)
  ──────────────────────────────────────────────────────────────────────────────

  Verified Edge (fastedge HTTP/1.1 Keep-Alive, P=1)
  Provider: stripe        Payload: 511 B  Conns: 64  Pipeline: 1   Dur: 2.00s  ✓ crypto verified (valid=202, tampered=401)
  Throughput :       151,644 req/s  (73.90 MB/s)     Accepted: 303,342    Errors: 0
  Req Latency: min=0.02ms  p50=0.39ms  p95=0.75ms  p99=1.22ms  p99.9=2.97ms

  Verified Edge (fastedge HTTP/1.1 Pipelined, P=64)
  Provider: stripe        Payload: 511 B  Conns: 64  Pipeline: 64  Dur: 2.00s  ✓ crypto verified (valid=202, tampered=401)
  Throughput :     2,856,151 req/s  (1,391.88 MB/s)  Accepted: 5,715,392  Errors: 0
  Burst(64)  : min=0.09ms  p50=1.14ms  p95=3.37ms  p99=6.03ms

  Verified Edge + Hardware-CRC32C WAL (strict fsync before 202, P=64)
  Provider: stripe        Payload: 511 B  Conns: 64  Pipeline: 64  Dur: 2.01s  ✓ crypto verified (valid=202, tampered=401)
  Throughput :       463,247 req/s  (225.75 MB/s)    Accepted: 928,832    Errors: 0
  Burst(64)  : min=3.31ms  p50=8.92ms  p95=11.94ms  p99=13.08ms
  WAL Durable: records=932,929  fsyncs=519  avg_batch=1,797.6 recs/fsync  last_fsync=2,745µs  (CRC32C)

  Verified Edge + AES-256-GCM CRC32C WAL (strict fsync before 202, P=64)
  Provider: stripe        Payload: 511 B  Conns: 64  Pipeline: 64  Dur: 2.00s  ✓ crypto verified (valid=202, tampered=401)
  Throughput :       430,793 req/s  (209.94 MB/s)    Accepted: 863,616    Errors: 0
  Burst(64)  : min=3.87ms  p50=9.27ms  p95=13.27ms  p99=14.78ms
  WAL Durable: records=867,713  fsyncs=487  avg_batch=1,781.8 recs/fsync  last_fsync=3,428µs  (AES-256-GCM + CRC32C)

  ⚡ CHAOS PROOF — Real SIGKILL (kill -9) Mid-Flight Crash Recovery
  Signed Webhooks Accepted (202) : 200 / 200 (AES-256-GCM CRC32C WAL, strict fsync)
  Delivered Before SIGKILL       : 40  (160 still in-flight in WAL when PID 66140 was killed)
  Delivered After Restart        : 200 / 200 (recovery completed in 131ms)
  Lost Webhooks                  : 0  ✓ ZERO-LOSS DURABILITY PROVEN
```

---

## Built Like Systems Infrastructure (Zero-Alloc Hot Paths)

Every hot path across `fastedge`, `wal`, `ingress`, and `forwarder` is built strictly on the Go standard library for predictable tail latency and **zero GC churn**:

| Engine / Layer | Operation | Measured Speed | Allocations |
| --- | --- | ---: | ---: |
| `fastedge` + `signing` | Verified Edge HTTP/1.1 TCP (`P=64`, Stripe HMAC-SHA256) | **2,856,151 req/s (1.39 GB/s)** | **`0 allocs/op`** |
| `fastedge` + `wal` | Verified Edge + CRC32C WAL (`strict fsync` before `202`) | **463,247 req/s (225.7 MB/s)** | **`0 allocs/op`** |
| `fastedge` + `wal` | Verified Edge + AES-256-GCM CRC32C WAL (`strict fsync` before `202`) | **430,793 req/s (209.9 MB/s)** | **`0 allocs/op`** |
| `fastedge` + `wal` | Verified Edge + CRC32C WAL (`async` page-cache) | **736,292 req/s (358.8 MB/s)** | **`0 allocs/op`** |
| `fastedge` + `signing` | Verified Edge HTTP/1.1 Keep-Alive (`P=1`, Stripe HMAC-SHA256) | **151,644 req/s (`p50=0.39ms`)** | **`0 allocs/op`** |
| `wal` | Raw Sharded CRC32C WAL (`async`, 512 B frames) | **1,220,730 recs/s (625 MB/s)** | **`0 allocs/op`** |
| `forwarder` | SSRF host guard (`net/netip`, public host) | **`12.9 ns`** (~77.3M ops/s) | **`0 B / 0 allocs`** |
| `ingress` | Standard Webhooks v1 / Paddle / Stripe verify | **`438–486 ns`** (~2.1–2.3M ops/s) | **`0 B / 0 allocs`** |
| `forwarder` | 11-operator byte-level JSON dot-path filter | **`824 ns`** (~1.21M ops/s) | **`0 B / 0 allocs`** |
| `ingress` | AES-256-GCM 4 KiB durable encryption (cached AEAD) | **`1,137 ns`** (**3.60 GB/s**) | `1 alloc` |

Full `v0.3.0` → `v0.4.0` → `v0.5.0` methodology and reproduction commands are in [Benchmarks & Performance Engineering](docs/BENCHMARKS.md).

---

## Why HookGuard?

Most open-source webhook tools focus on **outbound** customer notifications (Svix, Outpost) or ship under source-available licenses (Convoy ELv2, Hook0 SSPL). **HookGuard** is built for teams that **receive** mission-critical webhooks and refuse to lose or double-process a single event during deploys, traffic spikes, `kill -9` crashes, or downstream outages.

- **One 6.8 MB binary for real production (`hookguard serve`), same config for Kubernetes clusters:** Deploy `hookguard serve --config hookguard.endpoints.json --data ./wal` on a $5 VPS or sidecar with zero Postgres/Redis — complete with `fastedge` HTTP/1.1 ingress, **AES-256-GCM encrypted hardware-CRC32C WAL**, automatic **`SIGKILL` pending-event redelivery**, 11-operator zero-alloc JSON filtering, 12 ns SSRF guard + DNS-rebinding dialer, per-route rate limiters & circuit breakers, Slack/Discord/PagerDuty alerts, **`SIGHUP` zero-downtime hot config reload**, Prometheus `/metrics`, and an embedded **Obsidian real-time Control Plane UI** (`:4040`) with live throughput sparkline, DLQ SRE diagnostics, and Filter Simulator. Move the exact same GitOps JSON manifest to a multi-node PostgreSQL + Redis Streams cluster whenever you need horizontal multi-region scale.
- **Durable-first before HTTP `202`:** Every accepted webhook is CRC32C-framed and `fsync`'d to WAL (or batch-inserted via PostgreSQL `UNNEST` + pipelined Redis `XADD`) **strictly before** returning `202 Accepted`.
- **Verify 12 providers once at the edge (0 allocs):** Spec-compliant signature + replay-window verification for **Stripe, GitHub, Shopify, Slack, Standard Webhooks (Svix/Resend/Clerk/OpenAI), Linear, Discord (asymmetric Ed25519), Paddle, Twitch EventSub, GitLab, Sentry, and Generic HMAC** — with zero-downtime key rotation.
- **Verify ONE format internally:** Optional outbound **Standard Webhooks v1.0** signing (`webhook-id`, `webhook-timestamp`, `webhook-signature`) so internal microservices verify a single unified standard.
- **Built for SREs & AI Coding Agents:** Zero-key heuristic SRE root-cause diagnostics + optional redacted LLM triage (xAI Grok, OpenAI, OpenRouter, Ollama) and a **15-tool MCP server** for Claude Code, Cursor, OpenAI Codex, and Grok Build.

| Capability | **HookGuard** | **Svix** | **Convoy** | **Hookdeck Outpost** |
| --- | :---: | :---: | :---: | :---: |
| **OSI Open Source License** | **MIT** | MIT | ELv2 (source-available) | Apache 2.0 |
| **Primary Focus** | **Inbound Gateway** | Outbound SaaS | Inbound & Outbound | Outbound / Event Sinks |
| **Zero-Infra Single Binary (`hookguard serve` + WAL + UI)** | **Yes (6.8 MB)** | No | No | No |
| **Zero-Alloc `fastedge` Engine (2.85M edge / 463K `fsync` req/s)** | **Yes** | No | No | No |
| **Built-In Live Benchmark & `SIGKILL` Chaos Proof (`hookguard bench --chaos`)** | **Yes** | No | No | No |
| **12-Provider Edge Verification (0 allocs, HMAC + Ed25519)** | **Yes (12 built-in)** | Outbound only | Yes | Outbound only |
| **11-Op Zero-Alloc JSON Filter, Rate Limit, Circuit Breaker & `SIGHUP` Reload** | **Yes** | Outbound | Enterprise | Routing rules |
| **AES-256-GCM At-Rest WAL, Payload & Header Encryption** | **Yes (3.6 GB/s)** | Enterprise | Enterprise | No |
| **Zero-Key SRE + Multi-LLM DLQ Triage & 15-Tool MCP Server** | **Yes** | No | No | No |

See the full architectural breakdown in [How HookGuard Compares](docs/COMPARISON.md).

---

## Choose Your Deployment Mode

### Path 1: Zero-Infra Single-Binary Production (`hookguard serve`)

Zero Docker, zero PostgreSQL, zero Redis — ideal for startups, sidecars, and VPS deployments (~15 MB RAM, `fastedge` HTTP/1.1 engine, optional AES-256-GCM encrypted CRC32C WAL, automatic `kill -9` pending redelivery, 11-op JSON filtering, SSRF guard, circuit breakers, rate limiters, `SIGHUP` hot reload, embedded Obsidian Control Plane UI, and Prometheus `/metrics`):

```bash
# Run directly from the exact same GitOps JSON manifest exported by `hookguard export`
HOOKGUARD_ENCRYPTION_KEY="$(openssl rand -hex 32)" \
hookguard serve \
  --config hookguard.endpoints.json \
  --data ./hookguard-wal \
  --alert-webhook "$SLACK_WEBHOOK_URL" \
  --port 8080 --ui-port 4040

# Hot-reload route policies, secrets, filters & rate limits with zero dropped webhooks
kill -HUP $(pgrep -f "hookguard serve")

# Or run headless sidecar mode with inline routes (--allow-localhost for local upstream targets)
hookguard serve \
  --route stripe=http://localhost:4001/billing \
  --route github=http://localhost:4002/ci \
  --provider stripe --secret "$STRIPE_WEBHOOK_SECRET" \
  --data ./hookguard-wal --allow-localhost --no-ui --quiet
```

### Path 2: 5-Second Local Dev Inspector (`hookguard dev`)

```bash
hookguard dev \
  --route stripe=http://localhost:4001/billing \
  --provider stripe \
  --secret dev_stripe_secret

# Fire a real cryptographically signed Stripe, Discord Ed25519, Paddle, or Twitch webhook
hookguard trigger --url http://localhost:8080/i/stripe --provider stripe --secret dev_stripe_secret
```

Open **`http://localhost:4040`** to inspect the live Obsidian Control Plane: real-time throughput sparkline, payload search, Copy-as-cURL, **Edit & Replay**, **DLQ Inbox** with zero-key SRE diagnostics, **Routes & Circuit Breakers**, and the **11-Operator Filter Simulator**. See [`cli/README.md`](cli/README.md) for all CLI commands.

### Path 3: Horizontal Production Cluster (Docker Compose / Kubernetes Helm)

```bash
git clone https://github.com/dimbulg/HookGuard.git
cd HookGuard

# Generate strong local secrets (.env from .env.example)
./scripts/dev/gen-secrets.sh --env-file .env

# Boot PostgreSQL 15+, Redis Streams, Group-Commit Ingress, Forwarder, Management Console & Cron
./scripts/dev/quickstart.sh --env-file .env
```

- **Management Console & API:** `http://localhost:3000`
- **Ingress Webhook Receiver:** `http://localhost:8080/i/{slug}`
- **Prebuilt Multi-Arch GHCR Images (`linux/amd64`, `linux/arm64`):** `docker compose -f docker-compose.prod.yml --env-file .env up -d`
- **Kubernetes Helm Chart:** [`deploy/helm/hookguard/`](deploy/helm/hookguard/README.md) (HPA, probes, Prometheus annotations)
- **One-Click Render Blueprint:** [`render.yaml`](render.yaml)
- **Grafana + Prometheus:** [`monitoring/grafana/hookguard-dashboard.json`](monitoring/grafana/hookguard-dashboard.json) & [`monitoring/prometheus/hookguard-alerts.rules.yml`](monitoring/prometheus/hookguard-alerts.rules.yml)

---

## Control Plane & Local Inspector Preview

<table>
  <tr>
    <td width="50%">
      <strong>Unified Delivery Control Plane</strong><br />
      <img src="docs/assets/dashboard.png" alt="HookGuard Delivery Control Plane Dashboard" />
    </td>
    <td width="50%">
      <strong>Endpoint Explorer, Copy-as-cURL &amp; Replay</strong><br />
      <img src="docs/assets/endpoint-explorer.png" alt="HookGuard Endpoint Explorer" />
    </td>
  </tr>
  <tr>
    <td width="50%">
      <strong>Interactive Webhook Playground &amp; Live Filter Simulator</strong><br />
      <img src="docs/assets/playground.png" alt="HookGuard Interactive Webhook Playground" />
    </td>
    <td width="50%">
      <strong>DLQ Inbox — AI &amp; Local SRE Root-Cause Triage</strong><br />
      <img src="docs/assets/dlq-inbox.png" alt="HookGuard DLQ Inbox with Triage" />
    </td>
  </tr>
  <tr>
    <td width="50%">
      <strong>Zero-Dependency Embedded Control Plane (<code>:4040</code>)</strong><br />
      <img src="docs/assets/local-dev-inspector.png" alt="HookGuard Local Dev Inspector UI" />
    </td>
    <td width="50%">
      <strong>Immutable Control-Plane Audit Trail</strong><br />
      <img src="docs/assets/audit-trail.png" alt="HookGuard Audit Trail" />
    </td>
  </tr>
</table>

---

## Architecture

```mermaid
flowchart LR
  P["Producers (12 Providers)<br/>Stripe · GitHub · Shopify · Slack · Discord<br/>Paddle · Twitch · GitLab · Sentry · Std Webhooks"] -->|"POST /i/{slug}"| EDGE["Single-Binary Mode: hookguard serve (6.8 MB)<br/>fastedge HTTP/1.1 (2.85M req/s, 0 allocs)<br/>11-Op Filter · Rate Limit · 12ns SSRF · SIGHUP Reload"]
  EDGE -->|"Group-Commit fsync (463K/s) + AES-256-GCM"| WAL[("Hardware-CRC32C WAL<br/>State Machine Recovery<br/>0 Loss Across kill -9")]
  EDGE -->|"HTTP/2 + Std Webhooks + CB"| T["Your Services<br/>(Primary + Fanout Targets)"]
  EDGE -->|"Embedded :4040 UI + /metrics"| UI["Obsidian Control Plane<br/>Live Sparkline · DLQ SRE · Filter Sim"]

  P -.->|"Cluster Scale: Same GitOps Manifest"| I["ingress (Go)<br/>Group-Commit PostgreSQL UNNEST<br/>+ Pipelined Redis Streams XADD"]
  I -.-> PG[("PostgreSQL 15+ &amp; Redis Streams")]
  PG -.-> F["forwarder (Go) + management (Next.js 15)<br/>+ 15-Tool MCP Server + cron"]
  F -.-> T
```

---

## Verify HookGuard Webhooks in 3 Lines

HookGuard verifies inbound provider signatures at the edge and optionally re-signs outbound deliveries with **Standard Webhooks v1.0** (`webhook-id`, `webhook-timestamp`, `webhook-signature`).

**TypeScript / Node / Cloudflare Workers / Vercel Edge** ([`sdk/typescript`](sdk/typescript/README.md)):

```ts
import { verifyStandardWebhook } from '@hugart/hookguard-client';

const verified = await verifyStandardWebhook(rawBody, req.headers, process.env.HOOKGUARD_OUTBOUND_SECRET!);
```

**Go `net/http` Middleware** ([`sdk/go`](sdk/go/README.md)):

```go
verify := hookguard.VerifyMiddleware([]string{os.Getenv("HOOKGUARD_OUTBOUND_SECRET")}, 5*time.Minute, 2<<20)
http.Handle("/webhooks", verify(myWebhookHandler))
```

**Python / FastAPI / Flask** ([`sdk/python`](sdk/python/README.md)):

```python
from hookguard import verify_standard_webhook

verified = verify_standard_webhook(raw_body, request.headers, os.environ["HOOKGUARD_OUTBOUND_SECRET"])
```

See [Provider Verification, Edge Deduplication & Outbound Signing Guide](docs/PROVIDERS.md) for all 12 supported providers and key-rotation grace windows.

---

## Universal MCP Server & AI/Heuristic DLQ Triage

HookGuard ships with a **15-tool Model Context Protocol (MCP) server** ([`mcp/`](mcp/README.md)) so AI coding agents can inspect webhook health, simulate filter rules, export GitOps manifests, diagnose DLQ failures, pause misbehaving endpoints, configure filtering/deduplication, and replay single deliveries with mandatory `confirm: true` dry-run safety checks.

```bash
cd mcp && npm ci && npm run build && cd ..

# Claude Code
claude mcp add hookguard -e HOOKGUARD_URL=http://localhost:3000 -e HOOKGUARD_API_KEY="$KEY" -- node "$(pwd)/mcp/dist/index.js"

# Grok Build
grok mcp add hookguard -e HOOKGUARD_URL=http://localhost:3000 -e HOOKGUARD_API_KEY="$KEY" -- node "$(pwd)/mcp/dist/index.js"
```

Ready-to-paste JSON/TOML configs for **Cursor**, **OpenAI Codex**, and **Claude Desktop** are in [`mcp/README.md`](mcp/README.md).

---

## Repository Packages

| Package | Stack | Role |
| --- | --- | --- |
| [`cli/`](cli) | Go 1.24+ (0 deps) | 6.8 MB single binary: `hookguard serve` (`fastedge` HTTP/1.1 + AES-256-GCM CRC32C WAL + `SIGKILL` recovery + 11-op filter + SSRF + CB + rate limit + `SIGHUP` reload + Obsidian Control Plane UI), `hookguard bench` (`--chaos` `kill -9` proof), `hookguard dev`, `trigger`, `verify`, GitOps `export`/`apply` |
| [`ingress/`](ingress) | Go 1.24+ | Zero-alloc 12-provider signature & replay verification (HMAC + Ed25519), sharded edge deduplication, cached 3.6 GB/s AES-256-GCM encryption, adaptive PostgreSQL `UNNEST` + Redis pipelined `XADD` group-commit batcher, singleflight policy cache, recovery worker |
| [`forwarder/`](forwarder) | Go 1.24+ | Zero-alloc compiled byte-level JSON filter (`FILTERED`), 12 ns `net/netip` SSRF guard, HTTP/2 keep-alive connection pools, cached fanout targets, Standard Webhooks signing, circuit breaker, exponential ZSET retries, Slack/Discord/PagerDuty alerts, batch `XACK`, DLQ |
| [`management/`](management) | Next.js 15 / TS | Unified dark control-plane UI, Live Filter & Dedupe Simulator, RBAC/multi-tenant REST API, GitOps sync, local SRE + redacted multi-LLM DLQ triage |
| [`cron/`](cron) | Go 1.24+ | Daily payload partition cleanup (`SUCCESS`/`FAILED`/`FILTERED` terminal safety guard) and audit retention |
| [`mcp/`](mcp) | TypeScript / stdio | 15-tool Universal MCP server for Claude Code, Cursor, Codex, and Grok Build |
| [`sdk/`](sdk) | TS · Go · Python | Zero-dependency typed API clients + Standard Webhooks v1.0 verifiers matching [`openapi/hookguard.v1.yaml`](openapi/hookguard.v1.yaml) |

## Documentation

- [Benchmarks & Performance Engineering](docs/BENCHMARKS.md)
- [Provider Verification, Edge Deduplication & Outbound Signing](docs/PROVIDERS.md)
- [How HookGuard Compares (Svix, Convoy, Outpost)](docs/COMPARISON.md)
- [Load Testing Guide](docs/LOAD_TESTING.md) & [Sizing Guide](docs/SIZING_GUIDE.md)
- [Operations Runbook](docs/OPERATIONS_RUNBOOK.md), [Delivery Invariants](docs/DELIVERY_INVARIANTS.md) & [Security Policy](SECURITY.md)
- [Changelog](CHANGELOG.md) & [Contributing](CONTRIBUTING.md)

## License

MIT — see [LICENSE](LICENSE).
