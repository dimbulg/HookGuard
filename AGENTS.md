# AGENTS.md — HookGuard Engineering Guide for Coding Agents

This file gives Grok Build and other coding agents a fast, accurate map of the HookGuard polyglot repository.

## Architecture Overview

HookGuard is a self-hosted webhook gateway and control plane composed of four core runtime services plus a TypeScript SDK and an MCP server:

```text
Producer -> POST /i/{slug} -> [ingress (Go)] -> PostgreSQL (durable source of truth)
                                   |
                            Redis Stream (events_queue)
                                   v
                            [forwarder (Go)] -> Customer Targets (HTTP + fanout + circuit breaker)
                                   |
                                   +--> Redis ZSET (delayed exponential retries)
                                   +--> Redis Stream (events_dlq)

[management (Next.js 15 / TS)] <---> PostgreSQL + Redis (+ optional xAI Grok API for DLQ triage)
[cron (Go)]                    <---> PostgreSQL (partition + audit retention cleanup)
[mcp (TypeScript / stdio)]     <---> Management API (for Grok Build & MCP agents)
[sdk/typescript]               <---> Typed client matching openapi/hookguard.v1.yaml
```

## Repository Layout

- `ingress/` — Go HTTP receiver (`POST /i/{slug}`), endpoint policy validation (HMAC with rotation grace window, IP/CIDR allowlist, content-type/method/size caps, per-slug/per-IP rate limits), AES-256-GCM encryption, durable PostgreSQL write, Redis Streams publish, and recovery worker.
- `forwarder/` — Go worker consuming `events_queue`, SSRF-safe outbound HTTP delivery, fanout targets, per-endpoint circuit breaker, exponential retry ZSET scheduler, DLQ writer, Prometheus metrics.
- `cron/` — Go retention worker cleaning up expired payload partitions (`event_payloads_*`) and audit rows.
- `management/` — Next.js 15 App Router UI + control-plane REST API (RBAC, multi-tenant org/endpoint scoping, CSRF protection, audit trail, DLQ inbox, optional xAI Grok DLQ triage).
- `mcp/` — TypeScript stdio MCP server (`@hookguard/mcp-server`) exposing read-only inspection, Grok DLQ diagnostics, and guarded single-delivery replay/test tools.
- `sdk/typescript/` — Typed TypeScript SDK (`@hugart/hookguard-client`).
- `openapi/hookguard.v1.yaml` — Canonical OpenAPI 3.1.0 API specification.
- `docker/postgres/init.sql` — Canonical PostgreSQL schema & daily payload partition helpers.
- `config/playground/templates/` — Sample webhook payloads (`generic`, `stripe`, `github`, `shopify`, `agent`).
- `scripts/` — Operational scripts (`dev/`, `config/`, `ci/`, `security/`, `load/`, `release/`).

## Build & Validation Commands

Run these checks before opening a PR or tagging a release:

```bash
# 1. Static repo hygiene & security
./scripts/security/scan_secrets.sh
./scripts/ci/check_english_only.sh
./scripts/ci/check_docs_links.sh

# 2. Go services (Go 1.24+)
(cd ingress && go vet ./... && go test ./...)
(cd forwarder && go vet ./... && go test ./...)
(cd cron && go vet ./... && go test ./...)

# 3. Management UI / API (Node.js 22+)
(cd management && npm ci && \
  DATABASE_URL=postgres://ci:ci@localhost:5432/hookguard \
  HOOKGUARD_API_KEY=ci-build-admin-key \
  HOOKGUARD_SESSION_SECRET=ci-build-session-secret \
  npx tsc --noEmit && \
  npm run lint && npm test && \
  DATABASE_URL=postgres://ci:ci@localhost:5432/hookguard \
  HOOKGUARD_API_KEY=ci-build-admin-key \
  HOOKGUARD_SESSION_SECRET=ci-build-session-secret \
  npm run build && \
  npm audit --omit=dev && \
  npm audit --audit-level=high)

# 4. TypeScript SDK
(cd sdk/typescript && npm ci && npm run typecheck && npm run build)

# 5. HookGuard MCP Server
(cd mcp && npm ci && npm run typecheck && npm run build && npm test && npm audit --omit=dev)

# 6. Full Docker Compose E2E smoke test (requires Docker / OrbStack)
SMOKE_MODE=quick ./scripts/ci/compose_smoke.sh
```

## Security & Delivery Invariants (Do Not Break)

1. **Durable-first ingest:** Events MUST be persisted in PostgreSQL before queuing to Redis Streams and returning `202`.
2. **Queue-based replay only:** Management replay endpoints MUST enqueue via Redis Streams (`enforceReplayAdmission` + `enqueueStreamEvent`), never call downstream targets directly.
3. **SSRF protection:** Never weaken host/IP/DNS validation in `forwarder/` or `management/src/lib/ssrf.ts`.
4. **RBAC & tenant scoping:** Every management API route must enforce `requirePermission`, `requireOrganizationID`, `getRequestEndpointScope`, and wire explicit permission mappings in `management/src/middleware.ts`.
5. **Redaction before external LLMs:** `management/src/lib/dlqDiagnostics.ts` must remain disabled when `XAI_API_KEY` is unset and must strictly redact `Authorization`, `Cookie`, webhook signature headers, query tokens, URL credentials, and secret JSON fields before calling xAI.
6. **ioredis cold-start safety:** Any `ioredis` client using `lazyConnect: true` + `enableOfflineQueue: false` must await `ensureRedisConnected(redis)` (`management/src/lib/redisConnect.ts`) before issuing commands.
7. **English-only public repo & clean secrets:** Public files must stay in English (enforced by `check_english_only.sh`), and never commit `.env` files or real credentials (enforced by `scan_secrets.sh`).

## Coding & Documentation Conventions

- Keep `openapi/hookguard.v1.yaml`, `sdk/typescript/`, and `mcp/` in sync whenever adding or changing Management API routes.
- For MCP mutating tools, require explicit single-item confirmation (`confirm: true`) and never add unbounded bulk-replay loops.
- Update `CHANGELOG.md` for user-visible features and fixes.
