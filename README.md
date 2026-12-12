<p align="center">
  <img src="assets/hookguard-logo.png" alt="HookGuard logo" width="104" height="104" />
</p>

<h1 align="center">HookGuard</h1>

<p align="center">
  <strong>The MIT-licensed, self-hosted inbound webhook gateway &amp; delivery control plane.</strong><br />
  Verify Stripe, GitHub, Shopify, Slack, Linear &amp; Standard Webhooks at the edge — persist durably in PostgreSQL — deliver reliably with retries, circuit breakers, fanout, DLQ triage, a zero-dependency local CLI, and a universal MCP server.
</p>

<p align="center">
  <a href="https://github.com/dimbulg/HookGuard/actions/workflows/ci.yml"><img src="https://github.com/dimbulg/HookGuard/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-ccff00?labelColor=060911" alt="License: MIT" /></a>
  <img src="https://img.shields.io/badge/Go-1.24%2B-00ADD8?logo=go&logoColor=white" alt="Go 1.24+" />
  <img src="https://img.shields.io/badge/Next.js-15-000000?logo=next.js&logoColor=white" alt="Next.js 15" />
  <a href="openapi/hookguard.v1.yaml"><img src="https://img.shields.io/badge/OpenAPI-3.1.0-6BA539?logo=openapiinitiative&logoColor=white" alt="OpenAPI 3.1.0" /></a>
  <a href="docs/PROVIDERS.md"><img src="https://img.shields.io/badge/Standard%20Webhooks-v1.0-10B981" alt="Standard Webhooks v1.0" /></a>
  <a href="mcp/README.md"><img src="https://img.shields.io/badge/MCP-12%20Guarded%20Tools-6366F1" alt="Universal MCP Server" /></a>
</p>

---

## Why HookGuard?

Most open-source webhook tools focus on **outbound** customer notifications (Svix, Outpost) or ship under source-available licenses (Convoy ELv2, Hook0 SSPL). **HookGuard** is built for teams that **receive** mission-critical webhooks from third-party providers and AI workflows and refuse to lose a single event during deploys, traffic spikes, or downstream outages.

- **Never lose a webhook:** Durable PostgreSQL write (with AES-256-GCM at-rest encryption) completes *before* publishing to Redis Streams and returning `202 Accepted`.
- **Verify 7 providers once at the edge:** Spec-compliant signature + replay-window verification for **Stripe, GitHub, Shopify, Slack, Standard Webhooks (Svix/Resend/Clerk/OpenAI), Linear, and Generic HMAC** — with zero-downtime secret rotation.
- **Verify ONE format internally:** Optional outbound **Standard Webhooks v1.0** signing (`webhook-id`, `webhook-timestamp`, `webhook-signature`) lets every internal service validate one standard header set.
- **Try in 5 seconds, zero Docker required:** Single-binary `hookguard dev` runs a local webhook gateway, signature verifier, auto-retrying forwarder, and embedded live web inspector (`http://localhost:4040`).
- **Built for SREs & AI Coding Agents:** Instant zero-key heuristic SRE triage + optional redacted LLM triage (xAI Grok, OpenAI, OpenRouter, Ollama) and a 12-tool **MCP server** for Claude Code, Cursor, OpenAI Codex, and Grok Build.

| Capability | **HookGuard** | **Svix** | **Convoy** | **Hookdeck Outpost** |
| --- | :---: | :---: | :---: | :---: |
| **OSI Open Source License** | **MIT** | MIT | ELv2 (source-available) | Apache 2.0 |
| **Primary Focus** | **Inbound Gateway** | Outbound SaaS | Inbound & Outbound | Outbound / Event Sinks |
| **7-Provider Edge Signature Verification** | **Yes** | Outbound only | Yes | Outbound only |
| **Unified Outbound Standard Webhooks Signing** | **Yes** | Yes | Yes | Yes |
| **AES-256-GCM At-Rest Payload Encryption** | **Yes** | Enterprise | Enterprise | No |
| **Zero-Dependency Local Dev Inspector (`hookguard dev`)** | **Yes** | CLI | CLI | No |
| **Zero-Key SRE + Multi-LLM DLQ Triage & MCP Server** | **Yes** | No | No | No |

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
go install github.com/dimbulg/HookGuard/cli/cmd/hookguard@latest

# Start local ingress (:8080), Stripe signature verifier, forwarder, and embedded Web Inspector (:4040)
hookguard dev \
  --forward http://localhost:4000/webhooks \
  --provider stripe \
  --secret whsec_local_dev

# In another terminal, fire a real cryptographically signed Stripe webhook
hookguard trigger \
  --url http://localhost:8080/i/payments \
  --provider stripe \
  --secret whsec_local_dev
```

Open **`http://localhost:4040`** to inspect live headers/payloads, copy any request as `curl`, or replay deliveries with one click. See [`cli/README.md`](cli/README.md) for all commands.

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
  P["Producers<br/>Stripe · GitHub · Shopify · Slack<br/>Std Webhooks · Linear · AI Agents"] -->|"POST /i/{slug}"| I["ingress (Go)<br/>7-Provider Sig Check · Rate Limit<br/>AES-256-GCM Encrypt"]
  I -->|"1. Durable Write (before 202)"| PG[("PostgreSQL 15+<br/>Daily Payload Partitions<br/>Deliveries &amp; Audit Log")]
  I -->|"2. Compact Event Ref"| RS[("Redis Streams<br/>events_queue")]
  RS --> F["forwarder (Go)<br/>SSRF Guard · Std Webhooks Sign<br/>Fanout · Circuit Breaker"]
  F -->|"HTTP + webhook-signature"| T["Your Services<br/>(Primary + Fanout Targets)"]
  F -->|"Exponential Backoff + Jitter"| RZ[("Redis ZSET<br/>deliveries_retry_zset")]
  F -->|"Terminal Failures"| DLQ[("Redis Stream<br/>events_dlq")]
  M["management (Next.js 15)<br/>Control Plane UI · RBAC API<br/>Playground · SRE/AI Triage"] <--> PG
  M <--> RS
  M <--> DLQ
  MCP["MCP Server + CLI<br/>Claude Code · Cursor · Codex · Grok"] <--> M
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

See [Provider Verification & Outbound Signing Guide](docs/PROVIDERS.md) for all 7 supported providers and key-rotation grace windows.

---

## Universal MCP Server & AI/Heuristic DLQ Triage

HookGuard ships with a **12-tool Model Context Protocol (MCP) server** ([`mcp/`](mcp/README.md)) so AI coding agents can inspect webhook health, diagnose DLQ failures, pause misbehaving endpoints, and replay single deliveries with mandatory `confirm: true` dry-run safety checks.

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
| `ingress` | Stripe signature verification (`t=...,v1=...` + replay check) | `724 ns/op` | ~1.38M ops/sec |
| `ingress` | Standard Webhooks v1 verification (`whsec_` + replay check) | `871 ns/op` | ~1.15M ops/sec |
| `ingress` | AES-256-GCM encryption (4 KiB JSON payload) | `4,798 ns/op` | **853.7 MB/s** |
| `ingress` | Local fallback rate limiter (per-slug + per-IP) | `102 ns/op` | ~9.83M ops/sec |
| `forwarder` | Outbound Standard Webhooks v1 signing | `876 ns/op` | ~1.14M ops/sec |
| `forwarder` | SSRF host policy check | `153 ns/op` | ~6.53M ops/sec |

See [Hot-Path Benchmarks](docs/BENCHMARKS.md), [Load Testing Guide](docs/LOAD_TESTING.md), and [Sizing Guide](docs/SIZING_GUIDE.md).

---

## Repository Packages

| Package | Stack | Role |
| --- | --- | --- |
| [`ingress/`](ingress) | Go 1.24+ | Edge HTTP receiver, 7-provider signature & replay verification, policy engine, AES-256-GCM encryption, durable PostgreSQL write, Redis Streams publish, recovery worker |
| [`forwarder/`](forwarder) | Go 1.24+ | Async delivery worker, SSRF guard, Standard Webhooks outbound signing, multi-target fanout, circuit breaker, exponential ZSET retries, DLQ, Prometheus metrics |
| [`cron/`](cron) | Go 1.24+ | Daily payload partition retention (`event_payloads_*`) & audit pruning |
| [`management/`](management) | Next.js 15 / TS | Unified Control Plane UI (Dashboard, Endpoint Explorer, Playground, DLQ Inbox, Audit Trail), RBAC/multi-tenant API, guarded replay, SRE & LLM DLQ triage |
| [`cli/`](cli/README.md) | Go 1.24+ | Zero-dependency `hookguard` CLI (`dev` local inspector, `trigger`, `verify`, `status`, `endpoints`, `events`, `dlq`) |
| [`mcp/`](mcp/README.md) | TypeScript | Universal 12-tool stdio MCP server for Claude Code, Cursor, Codex, Claude Desktop, and Grok Build |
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
