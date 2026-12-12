# Changelog

All notable changes to HookGuard will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.3.0] - 2026-12-12

Flagship gateway intelligence, asymmetric cryptography, declarative GitOps, and developer-experience release.

### Added

- **12-Provider Edge Cryptographic Verification including Asymmetric Ed25519 (`ingress/providers.go`):**
  - Added native edge verifiers (with key-rotation grace windows) for **Discord** (asymmetric **Ed25519** via stdlib `crypto/ed25519` + `X-Signature-Timestamp` replay tolerance), **Paddle Billing** (`Paddle-Signature: ts=...;h1=...` + replay check), **Twitch EventSub** (`Twitch-Eventsub-Message-Signature` + RFC3339 replay check), **GitLab** (constant-time SHA-256 digest token check on `X-Gitlab-Token`), and **Sentry** (`Sentry-Hook-Signature`) alongside Stripe, GitHub, Shopify, Slack, Standard Webhooks, Linear, and Generic HMAC.
- **Durable Edge Idempotency & Replay Deduplication (`ingress/dedupe.go`):**
  - Added per-endpoint `ingress_dedupe_window_sec` (0–86400s) and `events.idempotency_key` (with partial PostgreSQL index) plus automatic provider delivery-ID extraction (`Idempotency-Key`, `webhook-id`, `X-GitHub-Delivery`, `X-Shopify-Webhook-Id`, `Linear-Delivery`, `Twitch-Eventsub-Message-Id`, `X-Gitlab-Event-UUID`, `Request-ID`, Stripe/Paddle/Slack JSON `id`/`event_id`, and SHA-256 fallback).
  - Duplicate retries inside the configured window return `202 Accepted` with `{"delivery_id": "<original_id>", "deduplicated": true}` without re-queuing duplicate downstream side effects.
- **Declarative Content-Based Event Filtering, Encrypted Custom Outbound Headers & Per-Endpoint Timeouts (`forwarder/filter.go`, `management/src/lib/filterRules.ts`):**
  - Filter inbound traffic by `event_types` wildcards (`payment_intent.*`, `invoice.paid`) and ReDoS-safe JSON dot-path predicates (`eq`, `neq`, `exists`, `not_exists`, `prefix`, `contains`, `in`, `gt`, `gte`, `lt`, `lte`, `match_mode: all|any`).
  - Non-matching webhooks are stored durably and marked terminal `FILTERED` (also recognized by daily partition retention) without consuming retries or polluting the DLQ; manual operator replays bypass filters cleanly.
  - Added AES-256-GCM encrypted `outbound_custom_headers` (exposing only `outbound_custom_header_keys` over the API) and per-endpoint `delivery_timeout_ms` (`500`–`30000` ms).
- **Proactive Operational Incident Alert Sinks (`forwarder/alerts.go`):**
  - Non-blocking, SSRF-validated, cooldown-deduplicated alerts (`HOOKGUARD_ALERT_WEBHOOK_URL`) auto-formatted for **Slack Block Kit**, **Discord Embeds**, **PagerDuty Events v2**, or generic JSON webhooks whenever deliveries enter the DLQ or a circuit breaker opens.
- **Declarative GitOps Config-as-Code & Custom Slugs:**
  - Added optional custom `slug` (`^[a-zA-Z0-9_-]{3,32}$`) on `POST /api/endpoints`, `GET /api/endpoints/export` (secret-redacted `hookguard/v1` manifest), `POST /api/endpoints/sync` (atomic transactional create/update/unchanged with `dry_run: true`, RBAC, SSRF checks, and audit logging), and CLI `hookguard export` / `hookguard apply -f <manifest.json> [--dry-run]` with local `${ENV_VAR}` secret expansion.
- **Live Filter & Dedupe Simulator + Control Plane UI Upgrades:**
  - Added `POST /api/playground/simulate` and interactive **Live Filter & Dedupe Simulator** in `/playground`, 12-provider modal with Ed25519 generator, custom slug, dedupe presets, filter builder, `Filtered` Explorer tab & `idempotency_key` display, and 1-click **Export GitOps** on `/` (`127.72 KB / 180 KB` gzip).
- **Upgraded `hookguard dev`, Universal Installer & 15-Tool MCP Server:**
  - Added repeatable `--route <slug>=<target_url>`, live search, and **Edit & Replay** in the embedded `:4040` inspector UI.
  - Added SHA-256 verified POSIX installer `scripts/install.sh` and automatic Go submodule tags (`cli/v*`, `sdk/go/v*`) in `.github/workflows/release.yml` so both `curl ... | sh` and `go install ...@latest` work cleanly.
  - Expanded `@hookguard/mcp-server` from 12 to **15 tools** (`hookguard_export_config`, `hookguard_simulate_filter`, `hookguard_configure_endpoint_rules`) and synced OpenAPI 3.1.0 + TypeScript, Go, and Python SDKs (`0.3.0`).

## [0.2.0] - 2026-12-12

Major developer-experience, protocol-interop, and production-readiness release turning HookGuard into a complete open-source inbound webhook gateway ecosystem.

### Added

- **7-Provider Cryptographic Edge Verification (`ingress/providers.go`):**
  - Native, spec-compliant signature verification with zero-downtime key-rotation grace windows for **Stripe** (`Stripe-Signature: t=...,v1=...`), **GitHub** (`X-Hub-Signature-256`), **Shopify** (`X-Shopify-Hmac-Sha256` Base64), **Slack** (`X-Slack-Signature: v0=...` + `X-Slack-Request-Timestamp`), **Standard Webhooks v1.0** (`webhook-id`, `webhook-timestamp`, `webhook-signature: v1,<base64>`, `whsec_` keys), **Linear** (`Linear-Signature`), and **Generic HMAC**.
  - Replay-attack timestamp tolerance window enforcement (`ingress_timestamp_tolerance_sec`, default 300s) for timestamped providers.
- **Unified Outbound Standard Webhooks Signing (`forwarder/signing.go`):**
  - Optional per-endpoint encrypted `outbound_signing_secret` signs every outbound delivery, retry, and replay with Standard Webhooks v1.0 headers (`webhook-id`, `webhook-timestamp`, `webhook-signature`) plus `X-HookGuard-Event` and `X-HookGuard-Signature-256`.
- **Standalone Zero-Dependency Go CLI (`cli/`):**
  - `hookguard dev`: zero-Docker/Postgres/Redis local webhook gateway, signature verifier, auto-retrying forwarder, and embedded live web inspector (`http://localhost:4040`) with 1-click replay and Copy-as-cURL.
  - `hookguard trigger`, `hookguard verify`, plus full production control-plane commands (`status`, `endpoints`, `events`, `dlq`, `test-delivery`).
- **Full Endpoint Lifecycle API (`GET/PATCH/DELETE /api/endpoints/{id}`):**
  - Edit primary/fanout targets (SSRF-checked), pause/resume endpoints, change provider verification schemes, set/rotate outbound signing secrets, and delete endpoints with RBAC, tenant scoping, and immutable audit logging.
- **Unified Dark-Mode Control Plane UI & Interactive Webhook Playground (`/playground`):**
  - Unified `/login`, `/`, `/endpoints/[id]`, `/playground`, `/dlq`, and `/audit` under a cohesive obsidian + `#CCFF00` control plane while slashing `/` first-load JS to `124 KB` gzip (`180 KB` budget).
  - Added Create/Edit Endpoint modal with 1-click provider presets & `whsec_` key generator, Pause/Resume/Delete controls, Copy-as-cURL, receiver integration snippets, and interactive `/playground`.
- **Universal AI + Zero-Key Local SRE Heuristic DLQ Triage:**
  - Supports **xAI Grok**, **OpenAI**, **OpenRouter**, or any **OpenAI-compatible endpoint** (including local Ollama via `HOOKGUARD_AI_*`) with strict pre-LLM secret redaction, PLUS instant zero-key local heuristic SRE triage (`mode="heuristic"` / `mode="auto"`).
- **Polyglot SDKs & Universal MCP Server:**
  - Runtime-agnostic Web Crypto `verifyStandardWebhook` / `signStandardWebhook` added to `sdk/typescript` (Node 20+, Cloudflare Workers, Vercel Edge, Deno, Bun).
  - New zero-dependency **Go SDK** (`sdk/go`, including `net/http` `VerifyMiddleware`) and **Python SDK** (`sdk/python`, Python 3.10+).
  - Expanded `@hookguard/mcp-server` (`mcp/`) from 8 to 12 tools with setup guides for **Claude Code, Cursor, OpenAI Codex, Claude Desktop, and Grok Build**.
- **Production DevOps, Observability & Benchmarks:**
  - Kubernetes Helm chart (`deploy/helm/hookguard/`), importable Grafana dashboard (`monitoring/grafana/hookguard-dashboard.json`), `docker-compose.prod.yml` (prebuilt GHCR images), `.goreleaser.yaml`, automated multi-arch release workflow (`.github/workflows/release.yml`), and measured Go micro-benchmarks (`docs/BENCHMARKS.md`).

### Fixed

- Added missing `DATABASE_URL` env binding to `hookguard-ingress` in `render.yaml`.
- Updated `scripts/dev/webhook_sender.sh` so `shopify` emits real Base64 HMAC signatures and added `slack`, `standard_webhooks`, and `linear` presets.

## [0.1.0] - 2026-12-06

Initial public Open Source release of **HookGuard** — a self-hosted webhook gateway, delivery control plane, TypeScript SDK, and native MCP server for **Grok Build**.

### Added

- **Durable Webhook Gateway & Control Plane:**
  - `ingress` (Go): durable-first PostgreSQL ingest before Redis Streams publish (`events_queue`), AES-256-GCM at-rest encryption, endpoint-level policies (HMAC signature verification with key-rotation grace window, IP/CIDR allowlist, content-type/method allowlists, payload caps, per-slug/per-IP rate limits), backlog shedding, and pending-event recovery worker.
  - `forwarder` (Go): asynchronous at-least-once delivery worker, SSRF-safe outbound client, multi-target fanout, per-endpoint circuit breaker, exponential retry ZSET scheduler with jitter, Dead-Letter Queue (`events_dlq`), and Prometheus metrics.
  - `cron` (Go): automated daily partition retention (`event_payloads_*`) and audit log cleanup worker.
  - `management` (Next.js 15 / TypeScript): real-time operations console (Dashboard, Endpoint Explorer, DLQ Inbox, Audit Trail), RBAC & multi-tenant org/endpoint-scoped API keys, CSRF-protected cookie sessions, guarded single/bulk replay, and `GET /api/v1/deliveries/{id}`.
- **Native Grok Build & xAI Ecosystem Integration:**
  - **HookGuard MCP Server (`mcp/`, `@hookguard/mcp-server`):** TypeScript stdio MCP server exposing 8 annotated tools (`hookguard_health`, `hookguard_list_endpoints`, `hookguard_list_dlq`, `hookguard_inspect_event`, `hookguard_inspect_delivery`, `hookguard_diagnose_dlq`, and single-item `confirm: true`-guarded `hookguard_replay_delivery` & `hookguard_send_test_delivery`), verified with `grok mcp doctor`.
  - **Optional AI DLQ Root-Cause Triage via xAI / Grok API:** `GET/POST /api/dlq/diagnose` and inline **Diagnose with Grok** UI triage in both the DLQ drawer and `/dlq` inbox. Disabled by default when `XAI_API_KEY` is unset; strictly redacts `Authorization`, `Cookie`, signature headers, URL credentials, query tokens, and sensitive JSON fields with payload byte caps before calling `https://api.x.ai/v1/chat/completions`.
  - **Agent DX:** `AGENTS.md` repository guide for coding agents and `config/playground/templates/agent.workflow.completed.json` (`--provider agent` in `scripts/dev/webhook_sender.sh`).
- **Developer Experience & Quality Gates:**
  - Canonical OpenAPI 3.1.0 contract (`openapi/hookguard.v1.yaml`) and typed TypeScript SDK (`sdk/typescript`).
  - One-command Docker Quickstart (`scripts/dev/quickstart.sh`), secret generator (`gen-secrets.sh`), strict preflight checks (`preflight.sh`), and guided E2E walkthrough (`e2e_walkthrough.sh`).
  - GitHub Actions CI covering shell syntax, secret scanning, English-only checks, docs link validation, Go vet/tests, Next.js build/lint/Vitest/audit, TypeScript SDK, MCP server tests, and live Docker Compose E2E smoke tests.

### Fixed

- Fixed cold-start `ioredis` connection handling (`ensureRedisConnected`) across replay admission, DLQ reads, and dashboard queue telemetry to prevent `Stream isn't writeable` 503 errors on first request.
- Hardened `scripts/security/scan_secrets.sh` and `scripts/ci/check_english_only.sh` with strict `rg --pcre2` exit-code handling and a portable `python3` fallback.
- Upgraded `management` runtime/dev dependencies (`next@15.5.29`, `vitest@4.1.12`, `@lhci/cli@0.16.1`, Node 22 LTS) to resolve security advisories (`0` production vulnerabilities).
