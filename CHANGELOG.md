# Changelog

All notable changes to HookGuard will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.8.0] - 2026-12-19

**Enterprise HA Cluster, 12 Native Event Sinks, mTLS, Official Rust SDK & IaC Release.** Closes every remaining production gap between single-node speed and multi-node enterprise operations — 100% MIT with zero paywalls.

### Added

- **Active-Active Multi-Node Zero-GC Rust HA Clustering (`hookguard-core/src/cluster.rs`, `--cluster-redis`, `--cluster-mode all|ingress|worker`, `--node-id`):**
  - Native zero-dependency RESP2 Redis Streams HA coordinator supporting shared durable event streams (`XADD` + `XGROUP` + `XREADGROUP` + `XACK`), automatic dead-pod failover (`XAUTOCLAIM`), cluster-wide atomic deduplication (`SET ... NX EX`), live distributed Portal/Route table convergence across pods, node heartbeats (`GET /api/cluster/nodes`), graceful `SIGTERM` drain + unregister, and cluster Prometheus metrics.
- **12 Native Multi-Destination Event Sinks (`hookguard-core/src/sinks.rs` — surpasses Hookdeck Outpost with zero heavy SDK bloat):**
  - Added **Apache Kafka / Redpanda** (`kafka://`, native binary `ProduceRequest` v1 + IEEE CRC32), **RabbitMQ / AMQP 0-9-1** (`amqp://`, native handshake + PLAIN SASL + persistent `Basic.Publish`), **AWS EventBridge** (`eventbridge+https://`, hardware `ring` AWS SigV4 `PutEvents`), **Google Cloud Pub/Sub** (`pubsub+https://`, REST `:publish` + `traceparent` attributes), and **Azure Service Bus** (`servicebus+https://`, native `ring` HMAC-SHA256 `SharedAccessSignature`) alongside HTTP/HTTPS, AWS SQS, Redis Streams, NATS, NDJSON File, Slack, and Discord.
- **Enterprise Outbound mTLS, Custom Root CA & Corporate Proxy (`hookguard-cli/src/tls.rs`):**
  - Added `--ca-cert` (`HOOKGUARD_CA_CERT`), `--mtls-cert` (`HOOKGUARD_MTLS_CERT`), `--mtls-key` (`HOOKGUARD_MTLS_KEY`), and `--outbound-proxy` (`HOOKGUARD_OUTBOUND_PROXY`) powered by `rustls` + `ring` (zero OpenSSL dynamic dependency).
- **Turnkey Kubernetes 3-Node Rust HA Helm Profile & Terraform / OpenTofu Modules:**
  - Added `deploy/helm/hookguard/templates/rust-ha.yaml` + `values-rust-ha.yaml` (3-replica Active-Active HA, HPA, PodDisruptionBudget, Prometheus scrape) and official Terraform / OpenTofu modules (`deploy/terraform/hookguard-ha-k8s`, `deploy/terraform/hookguard-gitops`).
- **Official Zero-Dependency Rust SDK (`sdk/rust/` — `hookguard-sdk`):**
  - Hardware-accelerated `ring` Standard Webhooks v1 verification & signing (including key rotation) plus typed `HookGuardClient` for `/o/publish`, `/api/portal-sessions`, `/api/routes`, `/api/cluster/nodes`, and `/api/dlq/{id}/replay`.
- **Go `forwarder/` W3C `traceparent` Parity, Automated Registry Publishing & Visual Docs:**
  - Added automatic W3C `traceparent` child-span propagation in `forwarder/signing.go`.
  - Added `.github/workflows/publish-registries.yml` (automated optional publishing to `npm`, `PyPI`, and `crates.io`), hardened `release.yml` with `timeout-minutes: 45`, added animated SVG hero (`assets/demo-hero.svg`), SVG architecture diagram (`assets/architecture-v08.svg`), interactive 12-Sink Builder in `docs/playground/index.html`, and [`docs/HA_CLUSTERING.md`](docs/HA_CLUSTERING.md) + [`docs/SINKS.md`](docs/SINKS.md).

## [0.7.0] - 2026-12-19

**The Complete Bidirectional Webhook OS — MIT, Zero Paywalls.** Unifies every capability previously paywalled behind Convoy ($999/mo), Hookdeck ($499/mo), Svix ($490/mo), Hookdeck Outpost, and Hook0 inside the 2.8 MB Zero-GC Rust flagship binary (with zero regression on 3.70M req/s edge / 1.36M req/s strict `fsync` WAL performance).

### Added

- **Bidirectional Outbound Webhooks-as-a-Service (`POST /o/publish` & `POST /api/publish`):**
  - Publish tenant-scoped outbound events (`tenant_id`, `event_type`, `idempotency_key`, `payload`) backed by strict-`fsync` AES-256-GCM CRC32C WAL, topic glob matching (`invoice.*`), 11-op filters, edge payload transforms, and Standard Webhooks v1 signing (`webhook-id`, `webhook-timestamp`, `webhook-signature`).
- **White-Label Embeddable Customer Portal (`GET /portal?token=...`, `POST /api/portal-sessions`, `/api/portal/*`):**
  - Constant-time HMAC-SHA256 tenant-scoped session tokens (`hg_ptl_...` via `hookguard-core/src/portal.rs`) with configurable `brand_name`, `accent_color`, `ttl_sec`, and `read_only` mode.
  - Self-contained, iframe-ready zero-CDN portal (`rust/crates/hookguard-cli/src/portal.html`) letting SaaS customers self-manage endpoints (with strict SSRF checks), subscribed event types, delivery rate caps, 1-click `whsec_` secret rotation, synthetic test events, and tenant-isolated delivery logs & replays.
- **Multi-Destination Event Sinks (`hookguard-core/src/sinks.rs` — zero heavy SDK bloat):**
  - Deliver any inbound route or outbound tenant subscription directly to **`https://`** (Standard Webhooks v1 + `Retry-After`), **`sqs+https://`** (native hardware `ring` **AWS Signature Version 4** `SendMessage`), **`redis://`** (native RESP2 Redis Streams `XADD`), **`nats://`** (native NATS `PUB`), **`file://`** (atomic NDJSON sink for DuckDB/ClickHouse), **`slack://`** (Block Kit), and **`discord://`** (Embeds).
- **Native OpenTelemetry OTLP/HTTP Tracing & W3C `traceparent` (`hookguard-core/src/otel.rs`):**
  - End-to-end W3C `traceparent` extraction/generation/propagation across ingress, publish, and outbound delivery, plus a non-blocking batched OTLP/HTTP JSON span exporter (`--otlp-endpoint` / `OTEL_EXPORTER_OTLP_ENDPOINT`) compatible with Jaeger, Grafana Tempo, Datadog, Honeycomb, and SigNoz.
- **Downstream Delivery Pacing, Concurrency Caps, `Retry-After` Respect & Poison Auto-Disable:**
  - Per-endpoint `delivery_rate_per_sec` token-bucket pacing, `max_in_flight` concurrency semaphore (`ConcurrencyCap`), HTTP `Retry-After` header honoring, configurable `linear`/`exponential` retry backoff, and automatic poison-endpoint disabling (`auto_disable_after`) with ops alerting.
- **16 Built-In Webhook Providers (Synced Across Zero-GC Rust Core, Go `ingress/`, Go `cli/`, and Browser Playground):**
  - Added **Vercel** (`x-vercel-signature`, HMAC-SHA1), **Twilio** (`X-Twilio-Signature`, HMAC-SHA1 Base64), **Telegram** (`X-Telegram-Bot-Api-Secret-Token`, constant-time SHA-256), and **Bitbucket Cloud** (`X-Hub-Signature`, HMAC-SHA256), plus first-class `StandardWebhooks` aliases for **Resend, Clerk, OpenAI, and Supabase**.
- **GitHub Pages Live Playground, Homebrew Formula & Migration Guides:**
  - Added `.github/workflows/pages.yml` deploying [`docs/playground/index.html`](docs/playground/index.html) live to `https://dimbulg.github.io/HookGuard/`.
  - Added [`Formula/hookguard.rb`](Formula/hookguard.rb), [`docs/MIGRATION.md`](docs/MIGRATION.md) (5-minute drop-in guides from Hookdeck, Svix, Convoy, Outpost, ngrok), and full market/TCO matrix in [`docs/COMPARISON.md`](docs/COMPARISON.md).

## [0.6.0] - 2026-12-19

**Zero-GC Rust Core + Zero-Regression Hybrid Release** — **3.70M req/s** verified edge (**1.80 GB/s**), **1.36M req/s** AES-256-GCM strict `fsync` WAL (**599K req/s** under Apple `F_FULLFSYNC`), **0.98 ms max** Keep-Alive tail latency across 442K requests, **55 ms** `SIGKILL` crash recovery with zero lost events, **2.6 MB** Rust flagship binary, instant zero-account **`hookguard dev --public`** HTTPS tunnel, declarative **edge payload transforms & PII redaction**, formal Rattle/AnTT security contracts, zero-backend interactive browser playground, and a minimal multi-arch standalone Rust container (`ghcr.io/dimbulg/hookguard-standalone`).

### Added

- **Zero-GC Rust Cargo Workspace (`rust/`):**
  - `rust/crates/hookguard-core`: Hardware-assembly `ring` 12-provider cryptographic verifier (HMAC-SHA256 + asymmetric Ed25519 + replay-window protection + key rotation), parallel-encoded vectored `writev` hardware-CRC32C + hardware AES-256-GCM WAL with crash-recovery state machine, explicit `--sync group-commit` (POSIX `fsync`/`fdatasync`) and `--sync full-fsync` (`sync_all` / macOS `F_FULLFSYNC`), 11-operator zero-alloc byte-level JSON dot-path filter, sub-10ns SSRF guard + DNS-rebinding resolver, circuit breaker, token-bucket rate limiter, 64-shard edge dedupe cache, and Zero-Key SRE DLQ root-cause diagnostician.
  - **Declarative Edge Payload Transform Pipeline (`hookguard-core/src/transform.rs`):** Supports `redact_fields`, `drop_fields`, `pick_fields`, `rename_fields`, and `set_fields` (with `${slug}`, `${event_id}`, `${provider}` template expansion) applied at the edge before outbound delivery and Standard Webhooks v1 re-signing.
  - `rust/crates/hookguard-edge`: Thread-per-core `mio` (`kqueue`/`epoll`/`IOCP`) + `SO_REUSEPORT` HTTP/1.1 edge server with O(1) connection slabs, SIMD `memchr` (`NEON`/`AVX2`) parsing, L1-stack fast-path views, cross-connection super-batching, **non-blocking reactor-level WAL commit permits** (zero thread blocking during `fsync`), and a multi-reactor `mio` pipelined TCP load client.
  - `rust/crates/hookguard-cli`: **2.6 MB** stripped Zero-GC flagship `hookguard` binary delivering **3,701,021 req/s** (`1.80 GB/s`) verified edge (`P=64`), **147,459 req/s** (`p99=0.59ms`, **`max=0.98ms`**) Keep-Alive (`P=1`), **1,221,859 req/s** CRC32C strict `fsync` WAL, **1,364,391 req/s** AES-256-GCM strict `fsync` WAL, **599,191 req/s** `F_FULLFSYNC` WAL, **993,937 req/s** async WAL, and **55 ms** live `SIGKILL` (`kill -9`) crash recovery (`200/200`, `0 lost`).
- **Instant Zero-Account Public HTTPS Tunnel (`hookguard dev --public`):**
  - Automatically opens an ephemeral public HTTPS tunnel (`trycloudflare.com` via `cloudflared` or SSH tunnel fallback) routing live Stripe, GitHub, Shopify, Slack, or Discord webhooks directly to `localhost` and the `:4040` Obsidian Control Plane UI without signup or ngrok accounts.
- **Formal Security & Durability Specifications (`formal/rattle/`):**
  - Added Rattle/AnTT `requires`/`ensures` formal specification modules ([`ssrf_guard.rt`](formal/rattle/ssrf_guard.rt), [`wal_frame.rt`](formal/rattle/wal_frame.rt), [`stripe_sig.rt`](formal/rattle/stripe_sig.rt)) documenting HookGuard's core SSRF, binary WAL framing/torn-tail, and constant-time replay verification invariants alongside production Rust code.
- **Zero-Backend Interactive Browser Playground (`docs/playground/index.html`):**
  - Self-contained offline HTML/JS playground featuring live WebCrypto HMAC-SHA256 12-provider signing/verification (including 1-byte tamper & timestamp-expiry rejection), live 11-op Filter + Edge Transform workbench, and interactive `v0.4.0` → `v0.5.0` → `v0.6.0` benchmark charts.
- **Minimal Multi-Arch Standalone Rust Container & Native Rust Release Matrix:**
  - Added [`Dockerfile.standalone`](Dockerfile.standalone) publishing `ghcr.io/dimbulg/hookguard-standalone` (`linux/amd64`, `linux/arm64`) alongside the 4 cluster images (`ingress`, `forwarder`, `management`, `cron`).
  - Upgraded `.github/workflows/ci.yml` with `Rust Zero-GC Core & CLI` tests + live Linux `SIGKILL` chaos verification, and upgraded `.github/workflows/release.yml` to build and publish native Zero-GC Rust archives for `linux_amd64` (static musl), `linux_arm64`, `darwin_arm64`, `darwin_amd64`, and `windows_amd64` + SHA-256 `checksums.txt` while preserving automatic Go submodule tags (`cli/v0.6.0`, `sdk/go/v0.6.0`).

## [0.5.0] - 2026-12-18

Extreme-performance zero-allocation HTTP/1.1 edge engine (**2.85M req/s** verified edge, **463K req/s** strict `fsync` WAL, **430K req/s** AES-256-GCM encrypted `fsync` WAL), real `SIGKILL` (`kill -9`) crash-recovery state machine, full production single-binary `hookguard serve`, upgraded embedded Obsidian Control Plane UI, and live `hookguard bench --chaos` proof.

### Added

- **Zero-Allocation Pure-Stdlib HTTP/1.1 Fast-Path Edge Engine (`cli/internal/fastedge/`):**
  - Custom TCP HTTP/1.1 server (`Server`) and zero-alloc pipelined benchmark client (`PipeConn`) with 128 KiB pooled buffers, flat per-connection header/body arenas, `TCP_NODELAY`, once-per-second deadline updates, RFC 9112 chunked transfer encoding, `Expect: 100-continue`, and batched HTTP/1.1 pipelining (`BatchHandler`).
  - Delivers **2,856,151 req/s (1.39 GB/s)** cryptographically verified Stripe HMAC-SHA256 webhooks (`P=64`, `0 allocs/op`) and **151,644 req/s** (`p50=0.39ms`) single-request Keep-Alive (`P=1`) on Apple M2 — **33.9× faster** than `v0.4.0`.
- **Sharded / Batched AES-256-GCM Hardware-CRC32C WAL & Real Crash-Recovery State Machine (`cli/internal/wal/sharded.go`):**
  - Added `AppendBatch` for single-fsync multi-record bursts (**488,936 strict `fsync` recs/s**, **438,621 AES-256-GCM encrypted `fsync` recs/s**, **1,220,730 async recs/s**, `0 allocs/op`).
  - Added optional 32-byte AES-256-GCM at-rest WAL frame encryption (`formatVersionEnc = 2`) with pooled 4 KiB CSPRNG nonces and automatic torn-tail healing.
  - Added crash-recovery state machine records (`RecordEvent`, `RecordDelivered`, `RecordFiltered`, `RecordDLQ`) and `RecoverState()` so `hookguard serve` automatically re-enqueues and redelivers every HTTP-`202`-accepted pending event after a hard `kill -9` / power loss while preserving the DLQ Inbox.
- **Full Production Single-Binary `hookguard serve` (`cli/internal/devserver/`):**
  - Wired `fastedge.Server` as the default ingress engine (`--fast-edge=true`), plus `--encryption-key` / `HOOKGUARD_ENCRYPTION_KEY`, `--shards`, `--allow-localhost`, and `--alert-webhook`.
  - Added full 11-operator zero-alloc byte-level JSON dot-path filter engine (`filter.go`: `eq`, `neq`, `exists`, `not_exists`, `prefix`, `contains`, `in`, `gt`, `gte`, `lt`, `lte`, `match_mode: all|any`) matching `forwarder/` and `management/`.
  - Added 12 ns `net/netip` SSRF guard + DNS-rebinding-safe dialer (enabled by default in `serve`), per-route token-bucket rate limiter (`429`), per-route circuit breaker (`CLOSED` / `OPEN` / `HALF_OPEN`), SSRF-safe Slack/Discord/PagerDuty ops alert sinks, custom outbound headers, zero-key local SRE DLQ root-cause diagnostician, and **zero-downtime hot config reload** (`SIGHUP` + `POST /api/reload` via `atomic.Pointer`).
- **Upgraded Embedded Obsidian Control Plane UI (`cli/internal/devserver/inspector.html`):**
  - Zero-CDN self-contained Obsidian + Acid Lime console (`:4040`) featuring live throughput HTML5 Canvas sparkline, WAL fsync/batch telemetry, Live Stream with Edit & Replay + Copy-as-cURL, DLQ Inbox with Zero-Key SRE Diagnostics + Bulk Replay, Routes & Circuit Breaker matrix with 1-click Hot Reload, and interactive 11-Operator Filter Simulator (`/api/stats`, `/api/routes`, `/api/dlq`, `/api/dlq/{id}/diagnose`, `/api/dlq/{id}/replay`, `/api/dlq/replay-all`, `/api/reload`, `/api/simulate`).
- **Live `SIGKILL` (`kill -9`) Chaos Proof & Upgraded `hookguard bench` (`cli/internal/bench/`):**
  - Upgraded `hookguard bench` with `fastedge` pipelining (`--pipeline`), AES-256-GCM WAL benchmark scenario (`--mode wal-encrypted`), automatic cryptographic sanity check (`valid=202, tampered=401`), and **`hookguard bench --chaos`** which spawns a real `hookguard serve` OS process, kills it mid-flight with `SIGKILL`, restarts it on the same encrypted WAL, and proves **0 lost webhooks** (`200/200` delivered in `131 ms`).
  - Added real process chaos integration test `TestChaos_SIGKILLZeroEventLoss` (`cli/cmd/hookguard/chaos_test.go`).

## [0.4.0] - 2026-12-18

Systems-engineering performance overhaul, zero-allocation hot paths, embedded crash-safe hardware-CRC32C WAL, single-binary standalone gateway (`hookguard serve`), and built-in HTTP + crypto + WAL benchmark (`hookguard bench`).

### Added

- **Zero-Dependency Crash-Safe Hardware-CRC32C WAL Engine (`cli/internal/wal/`):**
  - Pure Go stdlib segmented binary WAL (20-byte frames with hardware-accelerated Castagnoli `CRC32C`), adaptive group-commit `fsync` (0 ms delay for isolated requests, up to 256 records/fsync under burst — **~79.6K strict `F_FULLFSYNC` recs/sec** and **~568K async recs/sec**, `0 allocs/op` on Apple M2), automatic segment rotation & retention pruning, and deterministic torn-tail crash healing on startup.
- **Single-Binary Zero-Infra Production Gateway (`hookguard serve`):**
  - Run a full crash-safe inbound webhook gateway from one **6.4 MB** static binary without Docker, PostgreSQL, or Redis.
  - Consumes the exact same GitOps `hookguard.endpoints.json` manifest exported by `hookguard export` (with `${ENV_VAR}` expansion), providing per-slug 12-provider signature verification, edge deduplication, event-type filtering, bounded delivery worker pool with exponential retries, DLQ logging, embedded `:4040` Inspector UI (optional `--no-ui`), and Prometheus `/metrics`.
- **Built-In Webhook Engine & Live Load Benchmark (`hookguard bench`):**
  - Self-contained 5-second loopback benchmark proving real HTTP/1.1 keep-alive + Stripe/Discord/Standard Webhooks verification + crash-safe CRC32C WAL throughput (**84,289 req/s** verified edge in-memory, **60,780 req/s** async WAL, **19,989 req/s** strict group-commit `fsync` before HTTP `202` on Apple M2), plus `--url` mode to load-test any live webhook receiver with fresh provider signatures and `--json` CI output.
- **Adaptive Group-Commit Batch Ingest Engine (`ingress/batcher.go`):**
  - Coalesces concurrent bursts into a single PostgreSQL `UNNEST` multi-row `INSERT` (one WAL `fsync`) plus a single pipelined Redis `XADD` strictly **before** HTTP `202 Accepted`, with automatic per-row isolation fallback and zero artificial delay on isolated requests (`INGRESS_BATCH_INGEST_ENABLED`, `INGRESS_BATCH_MAX_SIZE`, `INGRESS_BATCH_MAX_WAIT_MS`, `INGRESS_BATCH_WORKERS`, `INGRESS_ACCESS_LOG`).

### Changed & Optimized

- **`ingress/` Zero-Allocation Cryptography & Hot Path (`ingress/crypto_fast.go`, `ingress/providers.go`, `ingress/dedupe.go`):**
  - Cached `cipher.AEAD` (`atomic.Pointer`) + pooled 4 KiB CSPRNG nonce reader + raw durable encryption without intermediate base64 round-trips (**3.60 GB/s** on 4 KiB AES-256-GCM, 3.1–4.2× faster, 8× fewer allocations).
  - Zero-copy streaming HMAC with pooled keyed `hmac.Hash` states and stack-allocated signature parsing across all 12 providers (**`0 B/op, 0 allocs/op`** for Stripe, Standard Webhooks, Paddle, and Discord Ed25519).
  - Byte-level top-level JSON idempotency extractor (**6.3× faster**, `148.7 ns`, 23.5× less memory), 64-shard `RWMutex` dedupe cache, zero-alloc ASCII slug validation (`16.9 ns`, `0 allocs`), `singleflight` + `RWMutex` policy cache eliminating thundering-herd DB lookups, `uuid.EnableRandPool()`, pooled body reader, and zero-alloc `202 Accepted` JSON writer.
- **`forwarder/` Zero-Alloc Filter Engine, 12 ns SSRF Guard & Keep-Alive Discipline (`forwarder/perf_fast.go`, `forwarder/filter.go`, `forwarder/signing.go`):**
  - Precompiled filter plans + byte-level raw JSON dot-path walker (**`0 B/op, 0 allocs/op`**, down from 34 allocs / 1,560 B, 2.5× faster).
  - `net/netip`-based SSRF host guard (`12.9 ns`, **`0 B/op, 0 allocs/op`**, **12.2× faster**).
  - Cached `cipher.AEAD` decryption, single-HMAC reset reuse for outbound Standard Webhooks signing (12× less RAM, 10.5× fewer allocs), bounded `resp.Body` draining + `MaxIdleConns: 512` / `MaxIdleConnsPerHost: 128` / HTTP/2 keep-alive pooling, cached fanout targets, and coalesced multi-ID Redis `XACK` batching.
- **`cron/` Retention Consistency:**
  - Treated terminal `FILTERED` deliveries consistently in `deleteEventsQuery`, schema tests, and OpenAPI `DeliveryDetailNested.status` enum.
- **Upgraded `hookguard dev`:**
  - Replaced `O(N)` slice-prepend history with an `O(1)` ring buffer + ID index, precompiled zero-alloc verifiers, tuned HTTP/2 keep-alive client, and added optional `--wal`, `--dedupe-window`, and `--filter-events` flags.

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
