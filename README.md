<p align="center">
  <img src="assets/hookguard-logo.png" alt="HookGuard logo" width="104" height="104" />
</p>

<h1 align="center">HookGuard</h1>

<p align="center">
  <strong>3.70M req/s verified edge · 1.36M req/s AES-256-GCM <code>fsync</code> WAL · 0.98ms max Keep-Alive tail · 2.6 MB Zero-GC Rust binary (MIT).</strong><br />
  Verify 12 webhook providers (Stripe, GitHub, Shopify, Slack, Linear, Discord Ed25519, Paddle, Twitch, GitLab, Sentry &amp; Standard Webhooks) with hardware-assembly <code>ring</code> crypto — filter &amp; transform payloads at the edge — persist durably with non-blocking group-commit CRC32C/AES-256-GCM WAL or PostgreSQL + Redis Streams — survive <code>kill -9</code> in <strong>55ms</strong> with <strong>zero lost webhooks</strong>.
</p>

<p align="center">
  <a href="https://github.com/dimbulg/HookGuard/actions/workflows/ci.yml"><img src="https://github.com/dimbulg/HookGuard/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-ccff00?labelColor=060911" alt="License: MIT" /></a>
  <img src="https://img.shields.io/badge/Flagship%20CLI-2.6%20MB%20Zero--GC%20Rust-DEA584?logo=rust&logoColor=white" alt="2.6 MB Zero-GC Rust Binary" />
  <a href="docs/BENCHMARKS.md"><img src="https://img.shields.io/badge/Verified%20Edge-3.70M%20req%2Fs-10B981" alt="3.70M req/s Verified Edge" /></a>
  <a href="docs/BENCHMARKS.md"><img src="https://img.shields.io/badge/AES--GCM%20fsync%20WAL-1.36M%20req%2Fs-10B981" alt="1.36M req/s Strict fsync WAL" /></a>
  <a href="docs/PROVIDERS.md"><img src="https://img.shields.io/badge/Providers-12%20(HMAC%20%2B%20Ed25519)-10B981" alt="12 Built-in Providers" /></a>
  <a href="mcp/README.md"><img src="https://img.shields.io/badge/MCP-15%20Guarded%20Tools-6366F1" alt="Universal MCP Server" /></a>
</p>

---

## Prove It On Your Own Machine In 10 Seconds

Don't trust benchmark slides — install the **2.6 MB Zero-GC Rust binary** (zero Docker, zero Postgres, zero Redis required), open a zero-account public HTTPS tunnel, benchmark real TCP HTTP/1.1 + hardware Stripe HMAC-SHA256 verification + strict `fsync` AES-256-GCM WAL, and watch HookGuard survive a live **`kill -9` (`SIGKILL`)** with **0 lost webhooks**:

```bash
# 1. Install HookGuard (SHA-256 verified macOS/Linux installer — 2.6 MB Zero-GC Rust binary)
curl -fsSL https://raw.githubusercontent.com/dimbulg/HookGuard/main/scripts/install.sh | sh

# 2. Benchmark verified edge + strict fsync WAL + AES-256-GCM WAL on your own CPU (~8 seconds)
hookguard bench

# 3. Run the live SIGKILL (kill -9) crash-recovery chaos proof (~2 seconds)
hookguard bench --chaos

# 4. Or get an instant zero-account public HTTPS webhook URL + live inspector UI (replaces ngrok + Hookdeck)
hookguard dev --public --route stripe=http://localhost:3000/webhooks --provider stripe --secret whsec_local
```

Actual unmodified output measured on an **Apple M2 (`macos/aarch64`, 8 CPUs, `rust-zero-gc`)** — client, server, loopback TCP, hardware `ring` Stripe HMAC-SHA256 verification (with automatic `valid=202 / tampered=401` sanity check), hardware AES-256-GCM encryption, and `fsync` all running on the same laptop:

```text
  HookGuard Rust Zero-GC Engine Benchmark  (macos/aarch64 · 8 CPUs · rust-zero-gc)
  ──────────────────────────────────────────────────────────────────────────────

  Verified Edge (Rust Zero-GC Keep-Alive, P=1)
  Provider: stripe        Payload: 511 B  Conns: 64  Pipeline: 1   Dur: 3.00s  ✓ crypto verified (valid=202, tampered=401)
  Throughput :       147,459 req/s  (71.86 MB/s)     Accepted: 442,855     Errors: 0
  Req Latency: min=0.08ms  p50=0.40ms  p95=0.51ms  p99=0.59ms  p99.9=0.73ms  max=0.98ms

  Verified Edge (Rust Zero-GC Pipelined, P=64)
  Provider: stripe        Payload: 511 B  Conns: 64  Pipeline: 64  Dur: 3.00s  ✓ crypto verified (valid=202, tampered=401)
  Throughput :     3,701,021 req/s  (1,803.61 MB/s)  Accepted: 11,110,144  Errors: 0
  Burst(64)  : min=0.09ms  p50=0.89ms  p95=2.18ms  p99=6.45ms

  Verified Edge + Hardware-CRC32C WAL (strict fsync before 202, P=64)
  Provider: stripe        Payload: 511 B  Conns: 64  Pipeline: 64  Dur: 3.01s  ✓ crypto verified (valid=202, tampered=401)
  Throughput :     1,221,859 req/s  (595.45 MB/s)    Accepted: 3,677,504   Errors: 0
  Burst(64)  : min=0.58ms  p50=2.94ms  p95=4.87ms  p99=18.79ms
  WAL Durable: records=3,681,601  fsyncs=1,559  avg_batch=2,361.5 recs/fsync  (CRC32C)

  Verified Edge + AES-256-GCM CRC32C WAL (strict fsync before 202, P=64)
  Provider: stripe        Payload: 511 B  Conns: 64  Pipeline: 64  Dur: 3.01s  ✓ crypto verified (valid=202, tampered=401)
  Throughput :     1,364,391 req/s  (664.91 MB/s)    Accepted: 4,101,504   Errors: 0
  Burst(64)  : min=0.76ms  p50=2.67ms  p95=4.60ms  p99=12.54ms
  WAL Durable: records=4,105,601  fsyncs=1,768  avg_batch=2,322.2 recs/fsync  (AES-256-GCM + CRC32C)

  Verified Edge + Hardware-CRC32C WAL (Apple F_FULLFSYNC / sync_all before 202, P=64)
  Provider: stripe        Payload: 511 B  Conns: 64  Pipeline: 64  Dur: 2.01s  ✓ crypto verified (valid=202, tampered=401)
  Throughput :       599,191 req/s  (292.00 MB/s)    Accepted: 1,206,080   Errors: 0
  Burst(64)  : min=2.10ms  p50=7.55ms  p95=9.13ms  p99=11.80ms  max=15.14ms
  WAL Durable: records=1,210,177  fsyncs=563  avg_batch=2,149.5 recs/fsync  (CRC32C)

  ⚡ CHAOS PROOF — Real SIGKILL (kill -9) Mid-Flight Crash Recovery
  Signed Webhooks Accepted (202) : 200 / 200 (AES-256-GCM CRC32C WAL, strict fsync)
  Delivered Before SIGKILL       : 12  (188 still in-flight in WAL when PID 89322 was killed)
  Delivered After Restart        : 200 / 200 (recovery completed in 55ms)
  Lost Webhooks                  : 0  ✓ ZERO-LOSS DURABILITY PROVEN
```

> **Try it in your browser (zero install):** Open [`docs/playground/index.html`](docs/playground/index.html) for a self-contained offline WebCrypto 12-provider verifier, 11-op Filter + Edge Transform workbench, and interactive benchmark chart.

---

## Built Like Systems Infrastructure (Zero-GC Rust Core + Go/Next.js Horizontal Cluster)

`v0.6.0` introduces the **Zero-GC Rust Core & Flagship CLI (`rust/`)** powered by thread-per-core `mio` (`kqueue`/`epoll`/`IOCP`) reactors, SIMD `memchr` HTTP/1.1 parsing, non-blocking deferred WAL `writev + fsync` commits, and hardware-assembly `ring` cryptography (ARMv8 AES/SHA2 & x86-64 AES-NI/SHA-NI) — while preserving the battle-tested Go horizontal cluster (`ingress/`, `forwarder/`, `cron/`), Next.js 15 console (`management/`), polyglot SDKs, and 15-tool MCP server with **zero regressions**:

| Scenario (Apple M2 · 8 CPUs · 0 Errors) | `v0.4.0` (`net/http`) | `v0.5.0` (Go `fastedge`, 6.8 MB) | **`v0.6.0` (Zero-GC Rust, 2.6 MB)** | Improvement |
| --- | ---: | ---: | ---: | ---: |
| **Verified Edge (Keep-Alive, `P=1`)** | `84,289 req/s` | `151,644 req/s` (`p99=1.22ms`) | **`147,459 req/s` (`p99=0.59ms · max=0.98ms`)** | **Sub-1ms max · Zero GC** |
| **Verified Edge (Pipelined, `P=64`)** | `84,289 req/s` | `2,856,151 req/s` (`1.39 GB/s`) | **`3,701,021 req/s` (`1.80 GB/s`)** | **43.9× vs v0.4 · +30% vs Go** |
| **CRC32C WAL (`strict fsync` before `202`)** | `19,989 req/s` | `463,247 req/s` (`225.8 MB/s`) | **`1,221,859 req/s` (`595.5 MB/s`)** | **61.1× vs v0.4 · 2.64× vs Go** |
| **AES-256-GCM WAL (`strict fsync` before `202`)** | — | `430,793 req/s` (`209.9 MB/s`) | **`1,364,391 req/s` (`664.9 MB/s`)** | **3.17× vs Go** |
| **CRC32C WAL (`Apple F_FULLFSYNC` / `sync_all`)** | — | — | **`599,191 req/s` (`292.0 MB/s`)** | **Full SSD DRAM barrier** |
| **CRC32C WAL (`async` page-cache)** | `60,780 req/s` | `736,292 req/s` (`358.8 MB/s`) | **`993,937 req/s` (`484.4 MB/s`)** | **16.4× vs v0.4 · +35% vs Go** |
| **`SIGKILL` (`kill -9`) Crash Recovery (200 events)** | — | `131 ms` (`0 lost`) | **`55 ms` (`0 lost`)** | **2.38× faster recovery** |
| **Standalone Binary Size** | `6.4 MB` | `6.8 MB` | **`2.6 MB`** | **62% smaller** |

Full `v0.3.0` → `v0.4.0` → `v0.5.0` → `v0.6.0` methodology, POSIX `fsync(2)` vs Apple `F_FULLFSYNC` disclosure, and reproduction commands are in [Benchmarks & Performance Engineering](docs/BENCHMARKS.md). Formal security & durability `requires`/`ensures` contracts inspired by Anthropic Rattle / AnTT are in [`formal/rattle/`](formal/rattle/README.md).

---

## Why HookGuard?

Most open-source webhook tools focus on **outbound** customer notifications (Svix, Outpost) or ship under source-available licenses (Convoy ELv2, Hook0 SSPL). **HookGuard** is built for teams that **receive** mission-critical webhooks and refuse to lose or double-process a single event during deploys, traffic spikes, `kill -9` crashes, or downstream outages.

- **One 2.6 MB Zero-GC Rust binary for local dev AND production (`hookguard serve` / `hookguard dev --public`):**
  - Run **`hookguard dev --public`** for an instant zero-account public HTTPS URL (via Cloudflare Quick Tunnel or SSH fallback) feeding your local server + embedded Obsidian Control Plane UI (`:4040`).
  - Deploy **`hookguard serve --config hookguard.endpoints.json --data ./wal`** (or the ~10 MB multi-arch `ghcr.io/dimbulg/hookguard-standalone` container) on a $5 VPS or sidecar with zero Postgres/Redis — complete with non-blocking group-commit **AES-256-GCM hardware-CRC32C WAL**, automatic **`SIGKILL` pending-event redelivery**, 11-operator zero-alloc JSON filtering, **declarative edge payload transforms** (`redact_fields`, `drop_fields`, `pick_fields`, `rename_fields`, `set_fields`), sub-10ns SSRF guard + DNS-rebinding protection, per-route rate limiters & circuit breakers, Slack/Discord/PagerDuty alerts, **`SIGHUP` zero-downtime hot config reload**, and Prometheus `/metrics`.
  - Move the exact same GitOps JSON manifest to a multi-node PostgreSQL + Redis Streams cluster whenever you need horizontal multi-region scale.
- **Durable-first before HTTP `202`:** Every accepted webhook is CRC32C-framed and `fsync`'d to WAL (or batch-inserted via PostgreSQL `UNNEST` + pipelined Redis `XADD`) **strictly before** returning `202 Accepted`.
- **Verify 12 providers once at the edge:** Hardware-accelerated signature + replay-window verification for **Stripe, GitHub, Shopify, Slack, Standard Webhooks (Svix/Resend/Clerk/OpenAI), Linear, Discord (asymmetric Ed25519), Paddle, Twitch EventSub, GitLab, Sentry, and Generic HMAC** — with zero-downtime key rotation.
- **Filter, redact PII & transform at the edge, verify ONE format internally:** Strip sensitive PII fields (`redact_fields`), drop noisy debug keys (`drop_fields`), rename/reshape JSON (`rename_fields` / `set_fields`), and optionally re-sign outbound deliveries with **Standard Webhooks v1.0** (`webhook-id`, `webhook-timestamp`, `webhook-signature`).
- **Built for SREs & AI Coding Agents:** Zero-key heuristic SRE root-cause diagnostics + optional redacted LLM triage (xAI Grok, OpenAI, OpenRouter, Ollama) and a **15-tool MCP server** for Claude Code, Cursor, OpenAI Codex, and Grok Build.

| Capability | **HookGuard** | **Svix** | **Convoy** | **Hookdeck Outpost** |
| --- | :---: | :---: | :---: | :---: |
| **OSI Open Source License** | **MIT** | MIT | ELv2 (source-available) | Apache 2.0 |
| **Primary Focus** | **Inbound Gateway** | Outbound SaaS | Inbound & Outbound | Outbound / Event Sinks |
| **Zero-Infra Single Binary (`hookguard serve` + WAL + UI)** | **Yes (2.6 MB Rust)** | No | No | No |
| **Zero-Account Local HTTPS Tunnel (`hookguard dev --public`)** | **Yes** | No | No | CLI only |
| **Zero-GC Edge Engine (3.70M edge / 1.36M `fsync` req/s)** | **Yes** | No | No | No |
| **Built-In Live Benchmark & `SIGKILL` Chaos Proof (`hookguard bench --chaos`)** | **Yes** | No | No | No |
| **12-Provider Edge Verification (Hardware `ring` HMAC + Ed25519)** | **Yes (12 built-in)** | Outbound only | Yes | Outbound only |
| **11-Op JSON Filter + Declarative Edge PII Redaction & Transforms** | **Yes** | Outbound | Enterprise | Routing rules |
| **AES-256-GCM At-Rest WAL, Payload & Header Encryption** | **Yes** | Enterprise | Enterprise | No |
| **Zero-Key SRE + Multi-LLM DLQ Triage & 15-Tool MCP Server** | **Yes** | No | No | No |

See the full architectural breakdown in [How HookGuard Compares](docs/COMPARISON.md).

---

## Choose Your Deployment Mode

### Path 1: Zero-Infra Single-Binary Production (`hookguard serve` or Standalone Container)

Zero PostgreSQL, zero Redis — ideal for startups, sidecars, and VPS deployments (~10 MB RAM, **2.6 MB Zero-GC Rust binary**, non-blocking AES-256-GCM CRC32C WAL, automatic `kill -9` pending redelivery, 11-op JSON filtering, declarative edge payload transforms, SSRF guard, circuit breakers, rate limiters, `SIGHUP` hot reload, embedded Obsidian Control Plane UI, and Prometheus `/metrics`):

```bash
# Run directly from the exact same GitOps JSON manifest exported by `hookguard export`
HOOKGUARD_ENCRYPTION_KEY="$(openssl rand -hex 32)" \
hookguard serve \
  --config hookguard.endpoints.json \
  --data ./hookguard-wal \
  --sync group-commit \
  --alert-webhook "$SLACK_WEBHOOK_URL" \
  --port 8080 --ui-port 4040

# Hot-reload route policies, secrets, filters, transforms & rate limits with zero dropped webhooks
kill -HUP $(pgrep -f "hookguard serve")

# Or run the minimal multi-arch Rust standalone container (~10 MB Alpine + 2.6 MB binary)
docker run --rm -p 8080:8080 -p 4040:4040 -v hookguard-wal:/data/wal \
  ghcr.io/dimbulg/hookguard-standalone:latest \
  serve --data /data/wal --provider stripe --secret "$STRIPE_WEBHOOK_SECRET" \
  --forward https://api.yourapp.com/webhooks
```

### Path 2: 5-Second Local Dev Inspector + Public HTTPS Tunnel (`hookguard dev --public`)

```bash
# Start local gateway + Obsidian UI (:4040) + instant zero-account public HTTPS URL
hookguard dev --public \
  --route stripe=http://localhost:4001/billing \
  --provider stripe \
  --secret dev_stripe_secret

# Fire a real cryptographically signed Stripe, Discord Ed25519, Paddle, or Twitch webhook
hookguard trigger --url http://localhost:8080/i/stripe --provider stripe --secret dev_stripe_secret
```

Open **`http://localhost:4040`** to inspect the live Obsidian Control Plane: real-time throughput sparkline, payload search, Copy-as-cURL, **Edit & Replay**, **DLQ Inbox** with zero-key SRE diagnostics, **Routes & Circuit Breakers**, and the **Filter & Transform Simulator**. See [`cli/README.md`](cli/README.md) for all CLI commands.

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
  P["Producers (12 Providers)<br/>Stripe · GitHub · Shopify · Slack · Discord<br/>Paddle · Twitch · GitLab · Sentry · Std Webhooks"] -->|"POST /i/{slug}"| EDGE["Single-Binary Mode: Zero-GC Rust hookguard serve (2.6 MB)<br/>Thread-per-Core mio HTTP/1.1 (3.70M req/s · 0.98ms max P=1)<br/>11-Op Filter · Edge Transforms · SSRF Guard · SIGHUP Reload"]
  EDGE -->|"Non-Blocking Group-Commit fsync (1.36M/s) + AES-256-GCM"| WAL[("Hardware-CRC32C WAL<br/>State Machine Recovery<br/>0 Loss Across kill -9 (55ms)")]
  EDGE -->|"Std Webhooks v1 + CB + Retries"| T["Your Services<br/>(Primary + Fanout Targets)"]
  EDGE -->|"Embedded :4040 UI + /metrics"| UI["Obsidian Control Plane<br/>Live Sparkline · DLQ SRE · Filter &amp; Transform Sim"]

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
| [`rust/`](rust/Cargo.toml) | Rust (Zero-GC) | **2.6 MB flagship `hookguard` binary & crates** (`hookguard-core`, `hookguard-edge`, `hookguard-cli`): thread-per-core `mio` + SIMD `memchr` HTTP/1.1 engine (**3.70M req/s**), hardware `ring` 12-provider crypto, non-blocking AES-256-GCM CRC32C WAL (**1.36M req/s** strict `fsync`, **55ms** `SIGKILL` recovery), 11-op filter, declarative edge payload transforms, `dev --public` HTTPS tunnel, Obsidian UI, `bench --chaos` |
| [`formal/rattle/`](formal/rattle/README.md) | Rattle / AnTT | Formal `requires`/`ensures` security & durability contract specifications for SSRF CIDR blocking, binary WAL frame bounds, and constant-time Stripe replay verification |
| [`docs/playground/`](docs/playground/index.html) | Zero-Backend HTML/JS | Single-file offline interactive browser playground (WebCrypto 12-provider verifier, 11-op Filter + Edge Transform workbench, interactive benchmarks) |
| [`cli/`](cli) | Go 1.24+ (0 deps) | Go companion CLI (`go install github.com/dimbulg/HookGuard/cli/cmd/hookguard@v0.6.0`) with pure-stdlib `fastedge`, WAL, and control-plane commands |
| [`ingress/`](ingress) | Go 1.24+ | Horizontal cluster edge receiver: zero-alloc 12-provider verification, sharded edge deduplication, 3.6 GB/s AES-256-GCM, adaptive PostgreSQL `UNNEST` + Redis pipelined `XADD` batcher |
| [`forwarder/`](forwarder) | Go 1.24+ | Horizontal cluster worker: zero-alloc byte-level JSON filter (`FILTERED`), 12 ns `net/netip` SSRF guard, HTTP/2 keep-alive pools, fanout, Standard Webhooks signing, circuit breaker, ZSET retries, ops alerts, batch `XACK`, DLQ |
| [`management/`](management) | Next.js 15 / TS | Unified dark control-plane UI, Live Filter & Dedupe Simulator, RBAC/multi-tenant REST API, GitOps sync, local SRE + redacted multi-LLM DLQ triage |
| [`cron/`](cron) | Go 1.24+ | Daily payload partition cleanup (`SUCCESS`/`FAILED`/`FILTERED` terminal safety guard) and audit retention |
| [`mcp/`](mcp) | TypeScript / stdio | 15-tool Universal MCP server for Claude Code, Cursor, Codex, and Grok Build |
| [`sdk/`](sdk) | TS · Go · Python | Zero-dependency typed API clients + Standard Webhooks v1.0 verifiers matching [`openapi/hookguard.v1.yaml`](openapi/hookguard.v1.yaml) |

## Documentation

- [Benchmarks & Performance Engineering](docs/BENCHMARKS.md)
- [Interactive Browser Playground (Zero Install)](docs/playground/index.html)
- [Formal Verification Specs (Rattle / AnTT Contracts)](formal/rattle/README.md)
- [Provider Verification, Edge Deduplication & Outbound Signing](docs/PROVIDERS.md)
- [How HookGuard Compares (Svix, Convoy, Outpost)](docs/COMPARISON.md)
- [Load Testing Guide](docs/LOAD_TESTING.md) & [Sizing Guide](docs/SIZING_GUIDE.md)
- [Operations Runbook](docs/OPERATIONS_RUNBOOK.md), [Delivery Invariants](docs/DELIVERY_INVARIANTS.md) & [Security Policy](SECURITY.md)
- [Changelog](CHANGELOG.md) & [Contributing](CONTRIBUTING.md)

## License

MIT — see [LICENSE](LICENSE).
