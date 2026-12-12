<p align="center">
  <img src="assets/hookguard-logo.png" alt="HookGuard logo" width="104" height="104" />
</p>

<h1 align="center">HookGuard</h1>

<p align="center">
  <strong>The MIT-licensed, self-hosted inbound webhook gateway &amp; delivery control plane.</strong><br />
  Verify 12 providers (Stripe, GitHub, Shopify, Slack, Linear, Discord Ed25519, Paddle, Twitch, GitLab, Sentry &amp; Standard Webhooks) at the edge — deduplicate &amp; persist durably in PostgreSQL — filter, sign &amp; deliver reliably with retries, circuit breakers, Slack/Discord/PagerDuty alerts, GitOps config sync, a 5s local dev CLI, and a 15-tool MCP server.
</p>

<p align="center">
  <a href="https://github.com/dimbulg/HookGuard/actions/workflows/ci.yml"><img src="https://github.com/dimbulg/HookGuard/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-ccff00?labelColor=060911" alt="License: MIT" /></a>
  <img src="https://img.shields.io/badge/Go-1.24%2B-00ADD8?logo=go&logoColor=white" alt="Go 1.24+" />
  <img src="https://img.shields.io/badge/Next.js-15-000000?logo=next.js&logoColor=white" alt="Next.js 15" />
  <a href="openapi/hookguard.v1.yaml"><img src="https://img.shields.io/badge/OpenAPI-3.1.0-6BA539?logo=openapiinitiative&logoColor=white" alt="OpenAPI 3.1.0" /></a>
  <a href="docs/PROVIDERS.md"><img src="https://img.shields.io/badge/Providers-12%20(HMAC%20%2B%20Ed25519)-10B981" alt="12 Built-in Providers" /></a>
  <a href="mcp/README.md"><img src="https://img.shields.io/badge/MCP-15%20Guarded%20Tools-6366F1" alt="Universal MCP Server" /></a>
</p>

---

## Why HookGuard?

Most open-source webhook tools focus on **outbound** customer notifications (Svix, Outpost) or ship under source-available licenses (Convoy ELv2, Hook0 SSPL). **HookGuard** is built for teams that **receive** mission-critical webhooks from third-party providers and AI workflows and refuse to lose a single event during deploys, traffic spikes, or downstream outages.

- **Never lose (or double-process) a webhook:** Durable PostgreSQL write (AES-256-GCM at-rest encryption) + optional **edge idempotency deduplication** (`ingress_dedupe_window_sec`) completes *before* publishing to Redis Streams and returning `202 Accepted`.
- **Verify 12 providers once at the edge:** Spec-compliant signature + replay-window verification for **Stripe, GitHub, Shopify, Slack, Standard Webhooks (Svix/Resend/Clerk/OpenAI), Linear, Discord (asymmetric Ed25519), Paddle, Twitch EventSub, GitLab, Sentry, and Generic HMAC** — with zero-downtime key rotation.
- **Content-based filtering & encrypted headers:** Declarative `event_types` wildcards and JSON dot-path rules mark non-matching traffic `FILTERED` without DLQ noise; inject AES-256-GCM encrypted custom headers and per-endpoint HTTP timeouts.
- **Verify ONE format internally + proactive ops alerts:** Optional outbound **Standard Webhooks v1.0** signing (`webhook-id`, `webhook-timestamp`, `webhook-signature`) and SSRF-safe, cooldown-deduplicated **Slack / Discord / PagerDuty** alerts on DLQ & circuit-breaker opens.
- **GitOps & 5-second local dev CLI:** Single-binary `hookguard dev` (multi-service `--route` + live **Edit & Replay** inspector on `:4040`), plus `hookguard export` / `hookguard apply --dry-run` config-as-code.
- **Built for SREs & AI Coding Agents:** Instant zero-key heuristic SRE triage + optional redacted LLM triage (xAI Grok, OpenAI, OpenRouter, Ollama) and a **15-tool MCP server** for Claude Code, Cursor, OpenAI Codex, and Grok Build.

| Capability | **HookGuard** | **Svix** | **Convoy** | **Hookdeck Outpost** |
| --- | :---: | :---: | :---: | :---: |
| **OSI Open Source License** | **MIT** | MIT | ELv2 (source-available) | Apache 2.0 |
| **Primary Focus** | **Inbound Gateway** | Outbound SaaS | Inbound & Outbound | Outbound / Event Sinks |
| **12-Provider Edge Verification (HMAC + Ed25519)** | **Yes (12 built-in)** | Outbound only | Yes | Outbound only |
| **Edge Idempotency Deduplication & Event Filtering** | **Yes** | Outbound | Enterprise | Routing rules |
| **Declarative GitOps (`export` / `apply`) & Ops Alerts** | **Yes** | Terraform | CLI / Enterprise | Terraform |
| **AES-256-GCM At-Rest Payload & Header Encryption** | **Yes** | Enterprise | Enterprise | No |
| **Zero-Dependency Local Dev Inspector (`hookguard dev`)** | **Yes (multi-route + Edit & Replay)** | CLI | CLI | No |
| **Zero-Key SRE + Multi-LLM DLQ Triage & MCP Server** | **Yes (15 tools)** | No | No | No |

See the full architectural breakdown in [How HookGuard Compares](docs/COMPARISON.md).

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
      <strong>Interactive Webhook Playground</strong><br />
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

## Quickstart — Choose Your Path

### Path 1: 5-Second Local Dev Mode (Zero Docker, Zero Postgres, Zero Redis)

Install the single-binary Go CLI (`cli/`) and start a local webhook gateway + live web inspector immediately:

```bash
# Universal macOS/Linux binary installer (SHA-256 verified, zero Go required)
curl -fsSL https://raw.githubusercontent.com/dimbulg/HookGuard/main/scripts/install.sh | sh

# Or install via Go 1.24+
go install github.com/dimbulg/HookGuard/cli/cmd/hookguard@latest

# Start local ingress (:8080), Stripe signature verifier, forwarder, and embedded Web Inspector (:4040)
hookguard dev \
  --forward http://localhost:4000/webhooks \
  --provider stripe \
  --secret whsec_local_dev

# In another terminal, fire a real cryptographically signed Stripe (or Discord Ed25519 / Paddle / Twitch) webhook
hookguard trigger \
  --url http://localhost:8080/i/payments \
  --provider stripe \
  --secret whsec_local_dev
```

Open **`http://localhost:4040`** to search live payloads, copy any request as `curl`, or use **Edit & Replay** to tweak and re-fire events locally. See [`cli/README.md`](cli/README.md) for multi-service `--route` and GitOps `export` / `apply` commands.

### Path 2: 60-Second Self-Hosted Production Stack (Docker Compose)

```bash
git clone https://github.com/dimbulg/HookGuard.git
cd HookGuard

# Generate strong local secrets (.env from .env.example)
./scripts/dev/gen-secrets.sh --env-file .env

# Validate configuration and boot PostgreSQL, Redis Streams, Ingress, Forwarder, Management & Cron
./scripts/dev/quickstart.sh --env-file .env
```

- **Management Console & API:** `http://localhost:3000`
- **Ingress Webhook Receiver:** `http://localhost:8080/i/{slug}`
- **Prebuilt GHCR images (no local build):** `docker compose -f docker-compose.prod.yml --env-file .env up -d`

Run the automated end-to-end walkthrough (**ingest -> success -> retry -> DLQ -> replay -> test-delivery**):

```bash
HOOKGUARD_API_KEY="$(grep '^HOOKGUARD_API_KEY=' .env | cut -d= -f2-)" \
  ./scripts/dev/e2e_walkthrough.sh
```

### Path 3: Kubernetes (Helm) & Render

- **Kubernetes Helm Chart:** [`deploy/helm/hookguard/`](deploy/helm/hookguard/README.md) (HPA, readiness/liveness probes, Prometheus annotations)
- **One-Click Render Blueprint:** [`render.yaml`](render.yaml)
- **Grafana + Prometheus:** [`monitoring/grafana/hookguard-dashboard.json`](monitoring/grafana/hookguard-dashboard.json) & [`monitoring/prometheus/hookguard-alerts.rules.yml`](monitoring/prometheus/hookguard-alerts.rules.yml)

---

## Architecture

```mermaid
flowchart LR
  P["Producers (12 Providers)<br/>Stripe · GitHub · Shopify · Slack · Discord<br/>Paddle · Twitch · GitLab · Sentry · Std Webhooks"] -->|"POST /i/{slug}"| I["ingress (Go)<br/>12-Provider Sig (HMAC+Ed25519)<br/>Edge Dedupe · AES-256-GCM"]
  I -->|"1. Durable Write (before 202)"| PG[("PostgreSQL 15+<br/>Daily Payload Partitions<br/>Idempotency &amp; Audit Log")]
  I -->|"2. Compact Event Ref"| RS[("Redis Streams<br/>events_queue")]
  RS --> F["forwarder (Go)<br/>Event Filter · Custom Headers · Timeout<br/>SSRF Guard · Std Webhooks Sign · CB"]
  F -->|"HTTP + webhook-signature"| T["Your Services<br/>(Primary + Fanout Targets)"]
  F -->|"DLQ &amp; CB Alerts"| AL["Ops Alerts<br/>Slack · Discord · PagerDuty"]
  F -->|"Exponential Backoff + Jitter"| RZ[("Redis ZSET<br/>deliveries_retry_zset")]
  F -->|"Terminal Failures"| DLQ[("Redis Stream<br/>events_dlq")]
  M["management (Next.js 15)<br/>Control Plane · GitOps Sync<br/>Playground Simulator · SRE/AI Triage"] <--> PG
  M <--> RS
  M <--> DLQ
  MCP["15-Tool MCP Server + CLI<br/>Claude Code · Cursor · Codex · Grok"] <--> M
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

### Works With Every Major AI Coding Agent

```bash
cd mcp && npm ci && npm run build && cd ..

# Claude Code
claude mcp add hookguard -e HOOKGUARD_URL=http://localhost:3000 -e HOOKGUARD_API_KEY="$KEY" -- node "$(pwd)/mcp/dist/index.js"

# Grok Build
grok mcp add hookguard -e HOOKGUARD_URL=http://localhost:3000 -e HOOKGUARD_API_KEY="$KEY" -- node "$(pwd)/mcp/dist/index.js"
```

Ready-to-paste JSON/TOML configs for **Cursor**, **OpenAI Codex**, and **Claude Desktop** are in [`mcp/README.md`](mcp/README.md).

### Zero-Key SRE Triage + Any OpenAI-Compatible LLM

- **Works out of the box with zero API keys:** Click **Diagnose** in the DLQ Inbox or call `hookguard dlq diagnose <id> --mode auto` for instant local SRE root-cause classification (5xx outages, 401/403 signature mismatches, 429 rate limits, SSRF blocks, DNS/timeout errors, replay safety verdict).
- **Optional LLM Deep Triage:** Set `XAI_API_KEY` (xAI Grok), `OPENAI_API_KEY`, `OPENROUTER_API_KEY`, or `HOOKGUARD_AI_API_KEY` + `HOOKGUARD_AI_BASE_URL` (including local **Ollama**). Server-side redaction (`management/src/lib/dlqDiagnostics.ts`) strictly strips `Authorization`, `Cookie`, webhook signatures, URL credentials, query tokens, and secret JSON fields before any external LLM call.

---

## Measured Hot-Path Benchmarks

Measured on Apple M2 (`darwin/arm64`, Go 1.26) — reproduce anytime with `go test -bench=. -benchmem`:

| Component | Operation | Latency | Throughput / Core |
| --- | --- | ---: | ---: |
| `ingress` | Stripe signature verification (`t=...,v1=...` + replay check) | `682 ns/op` | ~1.47M ops/sec |
| `ingress` | Paddle signature verification (`ts=...;h1=...` + replay check) | `688 ns/op` | ~1.45M ops/sec |
| `ingress` | Standard Webhooks v1 verification (`whsec_` + replay check) | `880 ns/op` | ~1.14M ops/sec |
| `ingress` | Discord asymmetric Ed25519 verification (`crypto/ed25519`) | `42.3 µs/op` | ~23.6K ops/sec |
| `ingress` | Edge idempotency key extraction (JSON `evt_*`) | `922 ns/op` | ~1.08M ops/sec |
| `ingress` | AES-256-GCM encryption (4 KiB JSON payload) | `4,782 ns/op` | **856.6 MB/s** |
| `ingress` | Local fallback rate limiter (per-slug + per-IP) | `95 ns/op` | ~10.5M ops/sec |
| `forwarder` | Outbound Standard Webhooks v1 signing | `874 ns/op` | ~1.14M ops/sec |
| `forwarder` | Declarative event-type + JSON-path filter evaluation | `2,162 ns/op` | ~463K ops/sec |
| `forwarder` | SSRF host policy check | `159 ns/op` | ~6.31M ops/sec |

See [Hot-Path Benchmarks](docs/BENCHMARKS.md), [Load Testing Guide](docs/LOAD_TESTING.md), and [Sizing Guide](docs/SIZING_GUIDE.md).

---

## Repository Packages

| Package | Stack | Role |
| --- | --- | --- |
| [`ingress/`](ingress) | Go 1.24+ | Edge HTTP receiver, 12-provider signature & replay verification (HMAC + Ed25519), edge idempotency deduplication, policy engine, AES-256-GCM encryption, durable PostgreSQL write, Redis Streams publish, recovery worker |
| [`forwarder/`](forwarder) | Go 1.24+ | Async delivery worker, declarative event filter (`FILTERED`), encrypted custom outbound headers, per-endpoint timeout, SSRF guard, Standard Webhooks signing, fanout, circuit breaker, exponential ZSET retries, Slack/Discord/PagerDuty ops alerts, DLQ, Prometheus metrics |
| [`cron/`](cron) | Go 1.24+ | Daily payload partition retention (`event_payloads_*`) & audit pruning |
| [`management/`](management) | Next.js 15 / TS | Unified Control Plane UI (Dashboard, Endpoint Explorer, Playground + Live Filter Simulator, DLQ Inbox, Audit Trail), RBAC/multi-tenant API, GitOps `export`/`sync`, guarded replay, SRE & LLM DLQ triage |
| [`cli/`](cli/README.md) | Go 1.24+ | Zero-dependency `hookguard` CLI (`dev` multi-route + Edit & Replay inspector, `trigger`, `verify`, `export`, `apply`, `status`, `endpoints`, `events`, `dlq`) |
| [`mcp/`](mcp/README.md) | TypeScript | Universal 15-tool stdio MCP server for Claude Code, Cursor, Codex, Claude Desktop, and Grok Build |
| [`sdk/typescript/`](sdk/typescript/README.md) | TypeScript | Runtime-agnostic Web Crypto Standard Webhooks verifier & typed client |
| [`sdk/go/`](sdk/go/README.md) | Go 1.24+ | Zero-dependency Go client & `net/http` `VerifyMiddleware` |
| [`sdk/python/`](sdk/python/README.md) | Python 3.10+ | Zero-dependency Python client & Standard Webhooks verifier |
| [`deploy/helm/hookguard/`](deploy/helm/hookguard/README.md) | Helm / K8s | Production Kubernetes chart with HPA, probes, and Prometheus scrape config |

---

## Documentation & Security

- Architecture & Guarantees: [Delivery Invariants](docs/DELIVERY_INVARIANTS.md) · [Provider Verification](docs/PROVIDERS.md) · [Comparison](docs/COMPARISON.md)
- Operations: [Operations Runbook](docs/OPERATIONS_RUNBOOK.md) · [Configuration Guide](docs/CONFIG_GUIDE.md) · [Sizing Guide](docs/SIZING_GUIDE.md) · [Benchmarks](docs/BENCHMARKS.md)
- Developer DX: [OpenAPI 3.1.0 Spec](openapi/hookguard.v1.yaml) · [DX Guide](docs/DX_GUIDE.md) · [CLI Guide](cli/README.md) · [AGENTS.md](AGENTS.md)
- Governance: [MIT License](LICENSE) · [Security Policy](SECURITY.md) · [Contributing](CONTRIBUTING.md) · [Code of Conduct](CODE_OF_CONDUCT.md) · [Changelog](CHANGELOG.md) · [Releasing](docs/RELEASING.md)
