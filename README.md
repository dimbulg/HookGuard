<p align="center">
  <img src="assets/hookguard-logo.png" alt="HookGuard logo" width="112" height="112" />
</p>

<h1 align="center">HookGuard</h1>

<p align="center">
  <strong>Self-hosted webhook gateway, delivery control plane, and native MCP server for Grok Build.</strong>
</p>

<p align="center">
  <a href="https://github.com/dimbulg/HookGuard/actions/workflows/ci.yml"><img src="https://github.com/dimbulg/HookGuard/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-emerald.svg" alt="License: MIT" /></a>
  <img src="https://img.shields.io/badge/Go-1.24%2B-00ADD8?logo=go&logoColor=white" alt="Go 1.24+" />
  <img src="https://img.shields.io/badge/Next.js-15-000000?logo=next.js&logoColor=white" alt="Next.js 15" />
  <a href="openapi/hookguard.v1.yaml"><img src="https://img.shields.io/badge/OpenAPI-3.1.0-6BA539?logo=openapiinitiative&logoColor=white" alt="OpenAPI 3.1.0" /></a>
  <a href="mcp/README.md"><img src="https://img.shields.io/badge/MCP-Grok%20Build%20Ready-6366F1" alt="MCP Ready" /></a>
</p>

HookGuard accepts inbound webhooks, persists them durably in **PostgreSQL** before publishing to **Redis Streams**, forwards them asynchronously with retries, backpressure, fanout, and circuit breaking, exposes a **Dead-Letter Queue (DLQ)** + guarded replay control plane, and integrates natively with **Grok Build** via an official **MCP server** and optional **xAI Grok AI DLQ triage**.

---

## Live Console Preview

<table>
  <tr>
    <td width="50%">
      <strong>Operations Dashboard</strong><br />
      <img src="docs/assets/dashboard.png" alt="HookGuard Operations Dashboard" />
    </td>
    <td width="50%">
      <strong>Endpoint Explorer &amp; Delivery Timeline</strong><br />
      <img src="docs/assets/endpoint-explorer.png" alt="HookGuard Endpoint Explorer" />
    </td>
  </tr>
  <tr>
    <td width="50%">
      <strong>DLQ Inbox — Grok AI Triage &amp; Safe Replay</strong><br />
      <img src="docs/assets/dlq-inbox.png" alt="HookGuard DLQ Inbox with Diagnose with Grok" />
    </td>
    <td width="50%">
      <strong>Immutable Control-Plane Audit Trail</strong><br />
      <img src="docs/assets/audit-trail.png" alt="HookGuard Audit Trail" />
    </td>
  </tr>
</table>

---

## 60-Second Quickstart (Docker)

Prerequisites: **Docker + Docker Compose**, `curl`, `jq`, `openssl`.

```bash
# 1. Clone
git clone https://github.com/dimbulg/HookGuard.git
cd HookGuard

# 2. Generate strong local secrets (.env from .env.example)
./scripts/dev/gen-secrets.sh --env-file .env

# 3. Validate config and start the full stack
./scripts/dev/quickstart.sh --env-file .env
```

Endpoints:
- **Management UI / API:** `http://localhost:3000`
- **Ingress Webhook Receiver:** `http://localhost:8080/i/{slug}`

Run the guided end-to-end walkthrough (verifies **ingest -> success -> retry -> DLQ -> replay -> test-delivery**):

```bash
HOOKGUARD_API_KEY="$(grep '^HOOKGUARD_API_KEY=' .env | cut -d= -f2-)" \
  ./scripts/dev/e2e_walkthrough.sh
```

---

## Using HookGuard with Grok Build (MCP + AI DLQ Triage)

HookGuard ships with a first-class **Model Context Protocol (MCP)** stdio server ([`mcp/`](mcp/README.md)), an optional **xAI Grok DLQ Root-Cause Triage** module, and [`AGENTS.md`](AGENTS.md) so **Grok Build** (`xai-org/grok-build`) can inspect, diagnose, verify, and safely replay failed webhooks directly from your terminal.

### 1. Build & Register the HookGuard MCP Server

```bash
cd mcp && npm ci && npm run build && cd ..

grok mcp add hookguard \
  -e HOOKGUARD_URL=http://localhost:3000 \
  -e HOOKGUARD_API_KEY="$(grep '^HOOKGUARD_API_KEY=' .env | cut -d= -f2-)" \
  -- node "$(pwd)/mcp/dist/index.js"

grok mcp doctor hookguard
```

Verified `grok mcp doctor hookguard` output:

```text
  hookguard (stdio: node /path/to/HookGuard/mcp/dist/index.js)
    ✓ command found (/usr/local/bin/node)
    ✓ server started (0.0s)
    ✓ handshake OK (protocol 2025-06-18)
    ✓ 8 tools discovered

Found 1 healthy, 0 failing.
```

### 2. Optional: Enable Grok AI DLQ Root-Cause Triage (`XAI_API_KEY`)

AI diagnostics is **opt-in and disabled by default** (zero breaking changes when `XAI_API_KEY` is unset). To enable **Diagnose with Grok** in the Management UI and `hookguard_diagnose_dlq` in MCP, set in `.env`:

```bash
XAI_API_KEY=your-xai-api-key
XAI_MODEL=grok-3-mini # optional override
```

**Security before LLM calls:** HookGuard's server-side sanitizer (`management/src/lib/dlqDiagnostics.ts`) strictly redacts `Authorization`, `Cookie`, `Stripe-Signature`, `X-HookGuard-Signature-*`, `X-Hub-Signature-*`, `X-Shopify-Hmac-*`, URL credentials, sensitive query parameters, and secret JSON keys/tokens, and caps payload excerpts (`2048 B`) before calling `https://api.x.ai/v1/chat/completions`.

### 3. Example Terminal Triage Session in Grok Build

```text
> grok "Check HookGuard DLQ for failed payments webhooks, diagnose the root cause, verify target health, and replay if safe."

1. Grok calls hookguard_health()
   -> Management ready, 1 failure in DLQ (queue_lag=0, dlq_depth=1).

2. Grok calls hookguard_list_dlq(endpoint="payments", replayable_only=true)
   -> Found delivery 0e4388ab-... (reason: max_retries_exceeded_initial_delivery).

3. Grok calls hookguard_diagnose_dlq(delivery_id="0e4388ab-...")
   -> xAI Grok (redacted 3 headers, 412B sent):
      category: "upstream_5xx" | safe_to_replay: true
      root_cause: "Downstream receiver returned HTTP 503 during brief deployment window."

4. Grok calls hookguard_replay_delivery(delivery_id="0e4388ab-...")
   -> Dry-run safety check returned (confirm=false by default).

5. After confirmation, Grok calls hookguard_replay_delivery(delivery_id="0e4388ab-...", confirm=true)
   -> HTTP 202 QUEUED through HookGuard's guarded Redis Streams replay path.
```

See [`mcp/README.md`](mcp/README.md) for all 8 MCP tools and safety annotations.

---

## Architecture

```text
External Producer (Stripe, GitHub, Shopify, AI Agent)
   |
   | POST /i/{slug}  (HMAC + IP/CIDR + content-type + rate limits)
   v
[ingress (Go)] -----> PostgreSQL (durable source of truth + AES-256-GCM payloads)
   |                         ^
   | Redis Stream            |
   | (events_queue)          +---> [management (Next.js 15 UI/API + RBAC + Audit)]
   v                         |            |
[forwarder (Go)] ------------+            +---> xAI Grok API (optional redacted DLQ triage)
   |  |                      |            ^
   |  +--> Target Endpoints  |            |
   |       (SSRF guard,      |      [mcp/ (@hookguard/mcp-server)] <--- Grok Build CLI
   |        fanout, CB)      |
   +--> Redis ZSET (retries) +---> [cron (Go retention & partition cleanup)]
   +--> Redis Stream (events_dlq)
```

| Service / Package | Language | Responsibility |
| --- | --- | --- |
| [`ingress/`](ingress) | Go 1.24+ | Validates endpoint policies, encrypts payloads/headers (AES-256-GCM), persists durably to PostgreSQL, publishes compact references to Redis Streams, runs recovery worker. |
| [`forwarder/`](forwarder) | Go 1.24+ | Consumes `events_queue`, enforces SSRF guards and circuit breakers, fans out to multiple targets, schedules exponential retries, writes terminal failures to `events_dlq`, exports Prometheus metrics. |
| [`cron/`](cron) | Go 1.24+ | Drops expired daily payload partitions (`event_payloads_*`) and prunes old audit records based on retention policy. |
| [`management/`](management) | Next.js 15 / TS | Operations console (Dashboard, Endpoint Explorer, DLQ Inbox, Audit Trail), RBAC/multi-tenant REST API, guarded replay admission, optional xAI Grok DLQ triage. |
| [`mcp/`](mcp/README.md) | TypeScript | Stdio MCP server (`@hookguard/mcp-server`) exposing 6 read-only and 2 single-item `confirm: true`-guarded mutating tools for Grok Build and AI agents. |
| [`sdk/typescript/`](sdk/typescript/README.md) | TypeScript | Typed client (`@hugart/hookguard-client`) covering ingress, endpoints, events, deliveries, DLQ, diagnostics, dashboard, and audit endpoints. |

---

## Capabilities

| Area | Features in `v0.1.0` |
| --- | --- |
| **Ingest & Policies** | Durable-first PostgreSQL write before `202`, HMAC verification with key-rotation grace window, IP/CIDR allowlists, method & content-type allowlists, payload caps, per-slug/per-IP rate limiting, backlog shedding |
| **Delivery & Resilience** | At-least-once async forwarding, multi-target fanout with per-target attempt tracking, per-endpoint circuit breaker, exponential backoff with jitter via Redis ZSET, Dead-Letter Queue (`events_dlq`), guarded single & bulk replay |
| **Security & Multi-Tenancy** | AES-256-GCM encryption at rest, SSRF host/DNS/private-range protection, permission-based RBAC + endpoint-slug scoping (`HOOKGUARD_AUTH_KEYS_JSON`), CSRF protection for cookie sessions, immutable audit log |
| **AI & Developer DX** | Native **Grok Build MCP server** (`mcp/`), opt-in **Grok AI DLQ diagnostics** with strict secret redaction, **OpenAPI 3.1.0** contract (`openapi/hookguard.v1.yaml`), typed **TypeScript SDK**, `AGENTS.md`, provider webhook playground (`generic`, `stripe`, `github`, `shopify`, `agent`) |
| **Operations & Quality** | `/livez`, `/readyz`, `/healthz`, `/api/readyz` probes, Prometheus alerts ([`monitoring/prometheus/`](monitoring/prometheus/hookguard-alerts.rules.yml)), sizing/config/ops runbooks, strict preflight validator, full CI + Docker Compose smoke E2E |

See [Delivery Invariants](docs/DELIVERY_INVARIANTS.md) and [Operations Runbook](docs/OPERATIONS_RUNBOOK.md) for architectural guarantees.

---

## Developer Playground & SDK

Send signed test webhooks using built-in provider templates (`generic`, `stripe`, `github`, `shopify`, `agent`):

```bash
# AI agent workflow webhook with HookGuard HMAC signature
./scripts/dev/webhook_sender.sh \
  --slug "<endpoint-slug>" \
  --provider agent \
  --secret "<endpoint-hmac-secret>"

# Stripe-style envelope and signature
./scripts/dev/webhook_sender.sh \
  --slug "<endpoint-slug>" \
  --provider stripe \
  --secret "<endpoint-hmac-secret>"
```

- OpenAPI 3.1 contract: [`openapi/hookguard.v1.yaml`](openapi/hookguard.v1.yaml)
- TypeScript SDK: [`sdk/typescript/README.md`](sdk/typescript/README.md)
- Developer DX guide: [`docs/DX_GUIDE.md`](docs/DX_GUIDE.md)
- Configuration & presets (`small`, `medium`, `large`): [`docs/CONFIG_GUIDE.md`](docs/CONFIG_GUIDE.md), [`docs/SIZING_GUIDE.md`](docs/SIZING_GUIDE.md)

---

## Local Development (Without Full Docker)

Toolchain: **Go 1.24+**, **Node.js 22+**, **npm 10+**, **PostgreSQL 15+**, **Redis 7+**.

```bash
docker compose up -d postgres redis

# Run each component in its own terminal
(cd ingress && go run main.go)
(cd forwarder && go run main.go)
(cd cron && go run main.go)
(cd management && npm ci && npm run dev)
```

Full validation suite (matches GitHub Actions CI):

```bash
./scripts/security/scan_secrets.sh
./scripts/ci/check_english_only.sh
./scripts/ci/check_docs_links.sh
(cd ingress && go vet ./... && go test ./...)
(cd forwarder && go vet ./... && go test ./...)
(cd cron && go vet ./... && go test ./...)
(cd management && npm ci && npm run lint && npm test && npm run build && npm audit --omit=dev && npm audit --audit-level=high)
(cd sdk/typescript && npm ci && npm run typecheck && npm run build)
(cd mcp && npm ci && npm run typecheck && npm run build && npm test && npm audit --omit=dev)
SMOKE_MODE=quick ./scripts/ci/compose_smoke.sh
```

---

## Roadmap (`v0.1.0` -> `v0.2.0`)

- [x] **`v0.1.0`** — Durable Go ingress/forwarder/cron, Next.js 15 Management UI & RBAC API, OpenAPI 3.1.0, TypeScript SDK, HookGuard MCP Server for Grok Build, opt-in xAI Grok DLQ triage, full CI + Compose smoke gates.
- [ ] **`v0.2.0`** — Prebuilt multi-arch GHCR Docker images & Homebrew tap for `hookguard-mcp`, native Go & Python SDKs generated from OpenAPI, one-click signature verifier presets (Stripe/GitHub/Shopify/Svix), OIDC/SSO login for multi-tenant teams, and packaged Grok Build plugin bundle.

---

## Open Source & Security

- License: [MIT](LICENSE)
- Security Policy & Vulnerability Disclosure: [SECURITY.md](SECURITY.md)
- Contributing Guide: [CONTRIBUTING.md](CONTRIBUTING.md)
- Code of Conduct: [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)
- Changelog: [CHANGELOG.md](CHANGELOG.md)
- Releasing Process: [`docs/RELEASING.md`](docs/RELEASING.md)
