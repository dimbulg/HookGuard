<p align="center">
  <img src="assets/hookguard-logo.png" alt="HookGuard logo" width="104" height="104" />
</p>

<h1 align="center">HookGuard</h1>

<p align="center">
  <strong>The MIT-licensed, zero-allocation inbound webhook gateway — from a 6.4 MB single binary to a PostgreSQL + Redis cluster.</strong><br />
  Verify 12 providers (Stripe, GitHub, Shopify, Slack, Linear, Discord Ed25519, Paddle, Twitch, GitLab, Sentry &amp; Standard Webhooks) with <strong>0 allocs/op</strong> — persist durably with hardware-CRC32C group-commit WAL or PostgreSQL <code>UNNEST</code> batching — filter, deduplicate, sign, alert, and replay with zero SaaS lock-in.
</p>

<p align="center">
  <a href="https://github.com/dimbulg/HookGuard/actions/workflows/ci.yml"><img src="https://github.com/dimbulg/HookGuard/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-ccff00?labelColor=060911" alt="License: MIT" /></a>
  <img src="https://img.shields.io/badge/Binary-6.4%20MB%20Zero%20Deps-00ADD8?logo=go&logoColor=white" alt="6.4 MB Single Binary" />
  <a href="docs/BENCHMARKS.md"><img src="https://img.shields.io/badge/Verified%20Edge-84K%20req%2Fs-10B981" alt="84K req/s Verified Edge" /></a>
  <a href="docs/PROVIDERS.md"><img src="https://img.shields.io/badge/Providers-12%20(HMAC%20%2B%20Ed25519)-10B981" alt="12 Built-in Providers" /></a>
  <a href="openapi/hookguard.v1.yaml"><img src="https://img.shields.io/badge/OpenAPI-3.1.0-6BA539?logo=openapiinitiative&logoColor=white" alt="OpenAPI 3.1.0" /></a>
  <a href="mcp/README.md"><img src="https://img.shields.io/badge/MCP-15%20Guarded%20Tools-6366F1" alt="Universal MCP Server" /></a>
</p>

---

## Prove It On Your Own Machine In 5 Seconds

Don't trust benchmark slides — install the **6.4 MB static Go binary** (zero Docker, zero CGo, zero Postgres/Redis required) and benchmark real HTTP + Stripe cryptographic verification + crash-safe `fsync` WAL on your own CPU right now:

```bash
# 1. Install HookGuard CLI (SHA-256 verified macOS/Linux installer)
curl -fsSL https://raw.githubusercontent.com/dimbulg/HookGuard/main/scripts/install.sh | sh

# 2. Prove the numbers on your own hardware (~6 seconds)
hookguard bench

# 3. Start a crash-safe, single-binary production webhook gateway right now
hookguard serve \
  --route stripe=http://localhost:4000/webhooks/stripe \
  --provider stripe \
  --secret whsec_live_your_secret \
  --data ./hookguard-wal \
  --dedupe-window 300
```

Actual output measured on an **Apple M2 (`darwin/arm64`, Go 1.26)** — client, server, TCP loopback, Stripe HMAC-SHA256 verification, and APFS `F_FULLFSYNC` running on the same laptop:

```text
  HookGuard Engine Benchmark  (darwin/arm64 · 8 CPUs · go1.26.0)
  ──────────────────────────────────────────────────────────────────────────

  Verified Edge Ingress (in-memory)
  Provider: stripe   Payload: 511 B   Workers: 64   Duration: 3.00s
  Throughput :   84,289 req/s  (41.08 MB/s)   Accepted: 252,912   Errors: 0
  Latency    :   p50=0.56ms    p95=1.73ms     p99=2.70ms

  Verified Edge + Crash-Safe CRC32C WAL (async fsync)
  Provider: stripe   Payload: 511 B   Workers: 64   Duration: 3.00s
  Throughput :   60,780 req/s  (29.62 MB/s)   Accepted: 182,382   Errors: 0
  Latency    :   p50=0.76ms    p95=2.50ms     p99=5.31ms

  Verified Edge + Crash-Safe CRC32C WAL (group-commit fsync before HTTP 202)
  Provider: stripe   Payload: 511 B   Workers: 128  Duration: 3.00s
  Throughput :   19,989 req/s  (9.74 MB/s)    Accepted: 59,989    Errors: 0
  Latency    :   p50=6.37ms    p95=10.21ms    p99=12.40ms
  WAL Group  :   fsyncs=778    avg_batch=77.3 recs/fsync
```

---

## Built Like Systems Infrastructure (Zero-Alloc Hot Paths)

Every hot path in `ingress`, `forwarder`, and the embedded WAL engine is engineered for predictable tail latency and zero GC spikes:

| Component | Operation | Latency | Throughput / Core | Allocations |
| --- | --- | ---: | ---: | ---: |
| `forwarder` | SSRF host guard (`net/netip`, public host) | **`12.9 ns`** | ~77.3M ops/sec | **`0 B / 0 allocs`** |
| `ingress` | Endpoint slug validation (ASCII fast-path) | **`16.9 ns`** | ~59.0M ops/sec | **`0 B / 0 allocs`** |
| `ingress` | Edge JSON idempotency extraction (`evt_*`) | **`148.7 ns`** | ~6.72M ops/sec | `16 B / 1 alloc` |
| `ingress` | Standard Webhooks v1 verify (`whsec_` + replay) | **`438.4 ns`** | ~2.28M ops/sec | **`0 B / 0 allocs`** |
| `ingress` | Paddle signature verify (`ts=...;h1=...` + replay) | **`453.1 ns`** | ~2.21M ops/sec | **`0 B / 0 allocs`** |
| `ingress` | Stripe signature verify (`t=...,v1=...` + replay) | **`486.3 ns`** | ~2.06M ops/sec | **`0 B / 0 allocs`** |
| `ingress` | Discord asymmetric Ed25519 verify | **`40.9 µs`** | ~24.4K ops/sec | **`0 B / 0 allocs`** |
| `forwarder` | Declarative event-type + JSON dot-path filter | **`824 ns`** | ~1.21M ops/sec | **`0 B / 0 allocs`** |
| `ingress` | AES-256-GCM 4 KiB durable encryption (cached AEAD) | **`1,137 ns`** | **3.60 GB/s** | `4.8 KB / 1 alloc` |
| `wal` | Hardware-CRC32C Group-Commit WAL (`256` writers, `F_FULLFSYNC`) | **`12.56 µs`** | **79.6K recs/sec** | **`0 allocs/op`** |
| `wal` | Hardware-CRC32C Async WAL (`512 B` frames) | **`1.76 µs`** | **568K recs/sec (291 MB/s)** | **`0 allocs/op`** |

Full before/after methodology (`v0.3.0` → `v0.4.0`) and reproduction commands are in [Benchmarks & Performance Engineering](docs/BENCHMARKS.md).

---

## Why HookGuard?

Most open-source webhook tools focus on **outbound** customer notifications (Svix, Outpost) or ship under source-available licenses (Convoy ELv2, Hook0 SSPL). **HookGuard** is built for teams that **receive** mission-critical webhooks and refuse to lose or double-process a single event during deploys, traffic spikes, or downstream outages.

- **Start with 1 binary (6.4 MB), scale to Kubernetes with the same config:** Deploy `hookguard serve --config hookguard.endpoints.json --data ./wal` on a $5 VPS or sidecar with zero Postgres/Redis — then move the exact same GitOps manifest onto a multi-node PostgreSQL + Redis Streams cluster when you grow.
- **Durable-first before HTTP `202`:** Adaptive **Group-Commit** coalesces bursts into a single PostgreSQL `UNNEST` batch `INSERT` + pipelined Redis `XADD` (or single CRC32C WAL `write` + `fsync`) with **0 ms** added latency on isolated requests.
- **Verify 12 providers once at the edge (0 allocs):** Spec-compliant signature + replay-window verification for **Stripe, GitHub, Shopify, Slack, Standard Webhooks (Svix/Resend/Clerk/OpenAI), Linear, Discord (asymmetric Ed25519), Paddle, Twitch EventSub, GitLab, Sentry, and Generic HMAC** — with zero-downtime key rotation.
- **Edge deduplication, zero-alloc filtering & encrypted headers:** Suppress duplicate retries via `ingress_dedupe_window_sec`, drop unwanted events cleanly as `FILTERED` via byte-level JSON dot-path rules, inject AES-256-GCM encrypted custom headers, and tune per-endpoint HTTP timeouts.
- **Verify ONE format internally + proactive ops alerts:** Optional outbound **Standard Webhooks v1.0** signing (`webhook-id`, `webhook-timestamp`, `webhook-signature`) and SSRF-safe, cooldown-deduplicated **Slack / Discord / PagerDuty** alerts on DLQ & circuit-breaker opens.
- **Built for SREs & AI Coding Agents:** Instant zero-key heuristic SRE triage + optional redacted LLM triage (xAI Grok, OpenAI, OpenRouter, Ollama) and a **15-tool MCP server** for Claude Code, Cursor, OpenAI Codex, and Grok Build.

| Capability | **HookGuard** | **Svix** | **Convoy** | **Hookdeck Outpost** |
| --- | :---: | :---: | :---: | :---: |
| **OSI Open Source License** | **MIT** | MIT | ELv2 (source-available) | Apache 2.0 |
| **Primary Focus** | **Inbound Gateway** | Outbound SaaS | Inbound & Outbound | Outbound / Event Sinks |
| **Zero-Infra Single Binary (`hookguard serve` + CRC32C WAL)** | **Yes (6.4 MB)** | No | No | No |
| **Built-In Live Load & Crypto Bench (`hookguard bench`)** | **Yes** | No | No | No |
| **12-Provider Edge Verification (0 allocs, HMAC + Ed25519)** | **Yes (12 built-in)** | Outbound only | Yes | Outbound only |
| **Edge Deduplication & Byte-Level JSON Filtering** | **Yes (0 allocs)** | Outbound | Enterprise | Routing rules |
| **Declarative GitOps (`export` / `apply`) & Ops Alerts** | **Yes** | Terraform | CLI / Enterprise | Terraform |
| **AES-256-GCM At-Rest Payload & Header Encryption** | **Yes (3.6 GB/s)** | Enterprise | Enterprise | No |
| **Zero-Key SRE + Multi-LLM DLQ Triage & MCP Server** | **Yes (15 tools)** | No | No | No |

See the full architectural breakdown in [How HookGuard Compares](docs/COMPARISON.md).

---

## Choose Your Deployment Mode

### Path 1: Zero-Infra Single-Binary Production (`hookguard serve`)

Zero Docker, zero PostgreSQL, zero Redis — ideal for startups, sidecars, and VPS deployments (~15 MB RAM, crash-safe hardware-CRC32C group-commit WAL, retries, deduplication, filtering, embedded Web UI, and Prometheus `/metrics`):

```bash
# Run directly from the exact same GitOps JSON manifest exported by `hookguard export`
hookguard serve --config hookguard.endpoints.json --data ./hookguard-wal --port 8080 --ui-port 4040

# Or run headless sidecar mode with inline routes
hookguard serve \
  --route stripe=http://localhost:4001/billing \
  --route github=http://localhost:4002/ci \
  --provider stripe --secret "$STRIPE_WEBHOOK_SECRET" \
  --data ./hookguard-wal --no-ui --quiet
```

### Path 2: 5-Second Local Dev Inspector (`hookguard dev`)

```bash
hookguard dev \
  --route stripe=http://localhost:4001/billing \
  --provider stripe \
  --secret whsec_local_dev

# Fire a real cryptographically signed Stripe, Discord Ed25519, Paddle, or Twitch webhook
hookguard trigger --url http://localhost:8080/i/stripe --provider stripe --secret whsec_local_dev
```

Open **`http://localhost:4040`** to search live payloads, copy any request as `curl`, or use **Edit & Replay** locally. See [`cli/README.md`](cli/README.md) for all CLI commands (`serve`, `dev`, `bench`, `trigger`, `verify`, `export`, `apply`, `dlq`).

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
      <strong>Zero-Dependency Local Dev Inspector (<code>hookguard dev</code>)</strong><br />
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
  P["Producers (12 Providers)<br/>Stripe · GitHub · Shopify · Slack · Discord<br/>Paddle · Twitch · GitLab · Sentry · Std Webhooks"] -->|"POST /i/{slug}"| I["ingress (Go)<br/>0-Alloc 12-Provider Sig · Dedupe<br/>3.6 GB/s AES-256-GCM · Group-Commit Batcher"]
  I -->|"1. Batched UNNEST Write (before 202)"| PG[("PostgreSQL 15+<br/>Daily Payload Partitions<br/>Idempotency &amp; Audit Log")]
  I -->|"2. Pipelined XADD"| RS[("Redis Streams<br/>events_queue")]
  RS --> F["forwarder (Go)<br/>0-Alloc JSON Filter · 12ns SSRF Guard<br/>HTTP/2 Keep-Alive · Std Webhooks Sign · Batch XACK"]
  F -->|"HTTP + webhook-signature"| T["Your Services<br/>(Primary + Fanout Targets)"]
  F -->|"DLQ &amp; CB Alerts"| AL["Ops Alerts<br/>Slack · Discord · PagerDuty"]
  F -->|"Exponential Backoff + Jitter"| RZ[("Redis ZSET<br/>deliveries_retry_zset")]
  F -->|"Terminal Failures"| DLQ[("Redis Stream<br/>events_dlq")]
  M["management (Next.js 15)<br/>Control Plane · GitOps Sync<br/>Playground Simulator · SRE/AI Triage"] <--> PG
  M <--> RS
  M <--> DLQ
  MCP["15-Tool MCP Server + 6.4 MB CLI<br/>serve (WAL) · dev · bench · GitOps"] <--> M
  C["cron (Go)<br/>Partition &amp; Audit Retention"] --> PG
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

- **Works out of the box with zero API keys:** Click **Diagnose** in the DLQ Inbox or call `hookguard dlq diagnose <id> --mode auto` for instant local SRE root-cause classification.
- **Optional LLM Deep Triage:** Set `XAI_API_KEY` (xAI Grok), `OPENAI_API_KEY`, `OPENROUTER_API_KEY`, or `HOOKGUARD_AI_API_KEY` + `HOOKGUARD_AI_BASE_URL` (including local **Ollama**). Server-side redaction strictly strips `Authorization`, `Cookie`, webhook signatures, URL credentials, query tokens, and secret JSON fields before any external LLM call.

---

## Repository Packages

| Package | Stack | Role |
| --- | --- | --- |
| [`cli/`](cli) | Go 1.24+ (0 deps) | 6.4 MB single binary: `hookguard serve` (crash-safe CRC32C WAL standalone gateway), `hookguard bench` (built-in HTTP+crypto+WAL load benchmark), `hookguard dev` (`:4040` live inspector), `trigger`, `verify`, GitOps `export`/`apply`, control-plane CLI |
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
