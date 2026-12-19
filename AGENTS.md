# AGENTS.md — HookGuard Engineering Guide for Coding Agents

This file gives coding agents (Claude Code, Cursor, OpenAI Codex, Grok Build, Windsurf, Antigravity) an accurate map of the HookGuard polyglot repository.

## Architecture Overview

HookGuard is an MIT-licensed, self-hosted inbound webhook gateway and delivery control plane composed of four Go/Next.js runtime services, a standalone zero-dependency Go CLI, polyglot SDKs (TypeScript, Go, Python), and a universal MCP server:

```text
Producer (Stripe/GitHub/Shopify/Slack/Std Webhooks/Linear)
  -> POST /i/{slug} -> [ingress (Go)] -> PostgreSQL (durable source of truth + AES-256-GCM)
                             |
                      Redis Stream (events_queue)
                             v
                      [forwarder (Go)] -> Targets (SSRF guard + Std Webhooks outbound signing + fanout + CB)
                             |
                             +--> Redis ZSET (delayed exponential retries)
                             +--> Redis Stream (events_dlq)

[management (Next.js 15 / TS)] <---> PostgreSQL + Redis (+ local SRE heuristics & optional LLM DLQ triage)
[cron (Go)]                    <---> PostgreSQL (partition + audit retention cleanup)
[cli (Go)]                     <---> Standalone local dev inspector (`hookguard dev`) + control-plane CLI
[mcp (TypeScript / stdio)]     <---> Universal MCP server (12 tools for Claude Code, Cursor, Codex, Grok Build)
[sdk/{typescript,go,python}]   <---> Typed clients + Standard Webhooks v1.0 verifiers matching openapi/hookguard.v1.yaml
```

## Repository Layout

- `ingress/` — Go HTTP receiver (`POST /i/{slug}`), zero-alloc 12-provider cryptographic verification (`providers.go`, `crypto_fast.go`: Stripe, GitHub, Shopify, Slack, Standard Webhooks, Linear, Discord Ed25519, Paddle, Twitch EventSub, GitLab, Sentry, Generic) with timestamp replay protection & key-rotation grace window, 64-shard edge idempotency deduplication (`dedupe.go`), singleflight policy cache, cached AES-256-GCM encryption, adaptive group-commit PostgreSQL `UNNEST` + Redis pipelined `XADD` batcher (`batcher.go`), and recovery worker.
- `forwarder/` — Go worker consuming `events_queue`, zero-alloc precompiled byte-level JSON dot-path filter engine (`filter.go`, terminal `FILTERED` status), AES-256-GCM encrypted outbound custom headers, per-endpoint delivery timeouts, 12 ns `net/netip` SSRF guard (`perf_fast.go`), unified Standard Webhooks v1.0 outbound signing (`signing.go`), HTTP/2 keep-alive pooling, cached fanout targets, coalesced batch `XACK`, circuit breaker, exponential retry ZSET scheduler, DLQ writer, SSRF-safe Slack/Discord/PagerDuty ops alert sinks (`alerts.go`), and Prometheus metrics.
- `cron/` — Go retention worker cleaning up expired payload partitions (`event_payloads_*`, treating `SUCCESS`, `FAILED`, and `FILTERED` as terminal) and audit rows.
- `rust/` — **Flagship Zero-GC Rust workspace (`v0.8.0`)** producing the ~3 MB `hookguard` binary (`hookguard-core`: hardware-assembly `ring` 16-provider crypto, vectored CRC32C/AES-256-GCM WAL, 11-op JSON filter, declarative edge payload transforms, sub-10ns SSRF guard, W3C `traceparent` + OTLP/HTTP tracer, HMAC portal session tokens, Active-Active Redis Streams HA coordinator `cluster.rs`, and **12 native Event Sinks** for HTTP, Kafka, RabbitMQ/AMQP, AWS SQS/EventBridge SigV4, GCP Pub/Sub, Azure Service Bus SAS, Redis Streams, NATS, NDJSON, Slack, Discord; `hookguard-edge`: thread-per-core `mio` + SIMD `memchr` HTTP/1.1 engine with non-blocking reactor WAL commits; `hookguard-cli`: bidirectional `serve` with `/o/publish`, white-label embeddable `/portal`, enterprise mTLS/Custom CA/proxy `tls.rs`, Active-Active `--cluster-redis` HA clustering, delivery pacing/auto-disable, `dev --public`, `bench --chaos`, and embedded Obsidian UI).
- `sdk/rust/`, `sdk/typescript/`, `sdk/go/`, `sdk/python/` — Zero-dependency typed SDKs + Standard Webhooks v1.0 verifiers matching `openapi/hookguard.v1.yaml`.
- `deploy/helm/hookguard/` & `deploy/terraform/` — Kubernetes Helm chart (including turnkey 3-node Zero-GC Rust HA profile `values-rust-ha.yaml`) and official Terraform / OpenTofu IaC modules.
- `Formula/hookguard.rb` — Homebrew formula for macOS & Linux installation.
- `.github/workflows/pages.yml` — Automated GitHub Pages deployment of `docs/playground/index.html` to `https://dimbulg.github.io/HookGuard/`.
- `formal/rattle/` — Formal `requires`/`ensures` security & durability specifications (Anthropic Rattle / AnTT notation) for SSRF CIDR blocking, binary WAL frame layout, and constant-time Stripe replay verification.
- `docs/playground/index.html` — Single-file zero-backend interactive browser playground (WebCrypto 12-provider verifier, 11-op Filter + Edge Transform workbench, and benchmark explorer).
- `Dockerfile.standalone` — Multi-arch standalone Rust gateway container (`ghcr.io/dimbulg/hookguard-standalone`).
- `cli/` — Pure-Go companion CLI (`cli/v0.6.0` submodule) with stdlib `fastedge`, WAL, `dev`, `trigger`, `verify`, GitOps `export` / `apply`, and control-plane commands.
- `management/` — Next.js 15 App Router UI (unified dark obsidian console: Dashboard, Endpoint Explorer, Interactive Playground + Live Filter Simulator, DLQ Inbox, Audit Trail) + RBAC/multi-tenant REST API (`GET/POST /api/endpoints`, `GET/PATCH/DELETE /api/endpoints/{id}`, `GET /api/endpoints/export`, `POST /api/endpoints/sync`, `POST /api/playground/simulate`, guarded replay, local SRE heuristic + multi-provider AI DLQ triage).
- `mcp/` — Universal TypeScript stdio MCP server (`@hookguard/mcp-server`) exposing 10 read-only and 5 single-item `confirm: true`-guarded mutating tools.
- `sdk/typescript/`, `sdk/go/`, `sdk/python/` — Zero-dependency typed SDKs + Standard Webhooks v1.0 verifiers.
- `deploy/helm/hookguard/` — Kubernetes Helm chart with HPA, probes, and Prometheus scrape annotations.
- `monitoring/` — Prometheus alert rules and importable Grafana dashboard JSON.
- `openapi/hookguard.v1.yaml` — Canonical OpenAPI 3.1.0 API specification.
- `docker/postgres/init.sql` — Canonical PostgreSQL schema & daily payload partition helpers (kept in sync with `management/src/lib/db.ts`).

## Build & Validation Commands

```bash
# 1. Static repo hygiene & security
./scripts/security/scan_secrets.sh
./scripts/ci/check_english_only.sh
./scripts/ci/check_docs_links.sh

# 2. Rust Zero-GC workspace (Rust 1.83+)
(cd rust && cargo test --workspace && cargo build --release --bin hookguard)

# 3. Go services, CLI & Go SDK (Go 1.24+)
(cd ingress && go vet ./... && go test ./...)
(cd forwarder && go vet ./... && go test ./...)
(cd cron && go vet ./... && go test ./...)
(cd cli && go vet ./... && go test ./...)
(cd sdk/go && go vet ./... && go test ./...)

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
  npm run perf:bundle && \
  npm audit --omit=dev && \
  npm audit --audit-level=high)

# 4. TypeScript & Python SDKs
(cd sdk/typescript && npm ci && npm run typecheck && npm test)
(cd sdk/python && python3 -m unittest discover -s tests -v)

# 5. Universal HookGuard MCP Server
(cd mcp && npm ci && npm run typecheck && npm run build && npm test && npm audit --omit=dev)

# 6. Full Docker Compose E2E smoke test (requires Docker / OrbStack)
SMOKE_MODE=quick ./scripts/ci/compose_smoke.sh
```

## Security & Delivery Invariants (Do Not Break)

1. **Durable-first ingest:** Events MUST be persisted in PostgreSQL before queuing to Redis Streams and returning `202`.
2. **Queue-based replay only:** Management replay and test-delivery endpoints MUST enqueue via Redis Streams (`enforceReplayAdmission` + `enqueueStreamEvent`), never call downstream targets directly.
3. **SSRF protection:** Never weaken host/IP/DNS validation in `forwarder/` or `management/src/lib/ssrf.ts`.
4. **RBAC & tenant scoping:** Every management API route must enforce `requirePermission`, `requireOrganizationID`, `getRequestEndpointScope`, and wire explicit permission mappings in `management/src/middleware.ts`.
5. **Redaction before external LLMs:** `management/src/lib/dlqDiagnostics.ts` must keep external LLM calls disabled when no AI API key (`HOOKGUARD_AI_API_KEY` / `XAI_API_KEY` / `OPENAI_API_KEY` / `OPENROUTER_API_KEY`) is configured and must strictly redact `Authorization`, `Cookie`, webhook signature headers, query tokens, URL credentials, and secret JSON fields before any external LLM request.
6. **ioredis cold-start safety:** Any `ioredis` client using `lazyConnect: true` + `enableOfflineQueue: false` must await `ensureRedisConnected(redis)` (`management/src/lib/redisConnect.ts`) before issuing commands.
7. **English-only public repo & clean secrets:** Public files must stay in English (enforced by `check_english_only.sh`), and never commit `.env` files or real credentials (enforced by `scan_secrets.sh`).

## Coding & Documentation Conventions

- Keep `docker/postgres/init.sql` and `management/src/lib/db.ts` schema migrations in sync.
- Keep `openapi/hookguard.v1.yaml`, `sdk/{typescript,go,python}/`, `cli/`, and `mcp/` in sync whenever adding or changing Management API routes.
- For MCP mutating tools, require explicit single-item confirmation (`confirm: true`) and never add unbounded bulk-replay loops.
- Update `CHANGELOG.md` for user-visible features and fixes.
