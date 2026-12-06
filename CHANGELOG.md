# Changelog

All notable changes to HookGuard will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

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
