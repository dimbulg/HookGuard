# How HookGuard Compares (Paid & Open-Source Webhook Market)

Most webhook platforms force an impossible trade-off:
- **Svix** ($490+/mo cloud) excels at **outbound** SaaS webhooks & customer portals, but does **not** handle inbound webhooks from Stripe/GitHub/Shopify.
- **Hookdeck** ($39–$499+/mo closed SaaS + metered usage + $2.50/M even on discarded/filtered events) excels at **inbound** queueing and rate pacing, but is closed-source SaaS with strict retention limits.
- **Convoy** handles bidirectional traffic, but uses a non-OSI source-available license (**ELv2**) and paywalls **Portal Links, Payload Transforms, Circuit Breakers, OpenTelemetry OTLP, and RBAC behind a $999/mo self-hosted license**.
- **Hook0** ships Rust + OpenTelemetry, but only handles outbound webhooks and uses **SSPL v1** (restricted in many corporate legal reviews).
- **Hookdeck Outpost** routes outbound events to cloud queues (SQS/PubSub/RabbitMQ), but has no inbound 16-provider verification, no embedded UI, and no customer portal.

**HookGuard v0.8.0** unifies **all of them** into a single **MIT-licensed** Bidirectional Webhook OS: a **~3 MB Zero-GC Rust binary** that scales from a zero-infra single node (**3.70M req/s** edge / **1.36M req/s** strict `fsync` WAL) to an **Active-Active Multi-Node Kubernetes HA Cluster** (`--cluster-redis` with `XREADGROUP` + `XAUTOCLAIM` dead-pod failover, **12 Native Event Sinks**, **Enterprise mTLS/CA/Proxy**, **4 Official SDKs**, **Helm HA**, and **Terraform/OpenTofu modules**) — alongside the Go + Next.js 15 PostgreSQL cluster sharing the exact same GitOps config.

---

## Feature-by-Feature Matrix

| Capability | **HookGuard `v0.8.0`** | **Hookdeck** | **Convoy** | **Svix** | **Hookdeck Outpost** | **Hook0** |
| --- | :---: | :---: | :---: | :---: | :---: | :---: |
| **OSI Open Source License** | **MIT (0 paywalls)** | Closed SaaS | ELv2 (source-avail) | MIT / Closed Cloud | Apache 2.0 | SSPL v1 |
| **Self-Hosted Enterprise Price** | **$0 forever** | Not self-hosted ($39–$499+/mo) | **$999/mo** (Premium) | $490+/mo Cloud | $0 | $0 (SSPL) |
| **Direction** | **Bidirectional (Inbound + Outbound WaaS)** | Inbound only | Bidirectional | Outbound only | Outbound only | Outbound only |
| **Zero-Infra Single Binary (`hookguard serve` + WAL + UI)** | **Yes (~3 MB Zero-GC Rust)** | No | No | No | No | No |
| **Active-Active Multi-Node HA Cluster (Helm + Terraform)** | **Yes (Zero-GC Rust HA + Go/PG Cluster)** | Managed Cloud | Yes | Yes | Yes | Yes |
| **Published Verified Edge Speed (Apple M2, 0 errors)** | **3.70M req/s (1.80 GB/s)** | Unlisted | Unlisted | Unlisted | Unlisted | Unlisted |
| **Published Strict `fsync` AES-256-GCM WAL Speed** | **1.36M req/s (599K `F_FULLFSYNC`)** | Unlisted | Unlisted | Unlisted | Unlisted | Unlisted |
| **Live `SIGKILL` (`kill -9`) Zero-Loss Proof Built Into CLI** | **Yes (`55ms` · 0 lost)** | No | No | No | No | No |
| **Inbound Edge Verification (16 Built-in + Std Webhooks)** | **Yes (HMAC-SHA256/SHA1 + Ed25519)** | Yes | Yes | No | No | No |
| **Outbound WaaS (`POST /o/publish` + Topic Fanout)** | **Yes (MIT)** | No | Yes | Yes | Yes | Yes |
| **White-Label Embeddable Customer Portal (`<iframe>`)** | **Yes (MIT, HA-synced)** | No | **$999/mo** | **$490+/mo** | No | No |
| **12 Native Event Sinks (HTTP, Kafka, RabbitMQ, AWS SQS & EventBridge, GCP Pub/Sub, Azure SB, Redis, NATS, NDJSON, Slack, Discord)** | **Yes (MIT, zero heavy SDK bloat)** | Cloud Destinations | Partial | HTTP only | 7 sinks | HTTP only |
| **Enterprise Outbound mTLS, Custom Root CA & Corporate Proxy** | **Yes (MIT, `rustls` + `ring`)** | Enterprise | Enterprise | Enterprise | No | No |
| **Native OpenTelemetry OTLP/HTTP + W3C `traceparent`** | **Yes (MIT)** | Enterprise | **$999/mo** | Enterprise | Partial | Yes |
| **Declarative Edge Payload Transforms & PII Redaction** | **Yes (MIT)** | Paid tiers | **$999/mo** | Paid tiers | No | No |
| **Downstream Delivery Pacing (`delivery_rate_per_sec`, `max_in_flight`, `Retry-After`)** | **Yes (MIT)** | Core paid feature | Yes | Partial | Yes | No |
| **Per-Endpoint Circuit Breaker & Poison Auto-Disable** | **Yes (MIT)** | Paid | **$999/mo** | Yes | No | No |
| **At-Rest AES-256-GCM WAL, Payload & Header Encryption** | **Yes (MIT, hardware `ring`)** | Enterprise | Enterprise | Enterprise | No | No |
| **Zero-Account Public HTTPS Dev Tunnel (`dev --public`)** | **Yes (replaces ngrok)** | CLI (account req) | CLI | CLI | No | No |
| **Zero-Key SRE + Redacted Multi-LLM DLQ Triage** | **Yes (MIT)** | No | No | No | No | No |
| **Official SDKs & Terraform / OpenTofu Modules** | **Rust · Go · TS · Python + Terraform + Helm** | JS/CLI | Go/JS/Py + TF | 10+ SDKs | Go/TS | Rust/TS |
| **Universal 15-Tool MCP Server for AI Coding Agents** | **Yes (Claude/Cursor/Codex/Grok)** | No | No | No | MCP sink | No |
| **Interactive Zero-Backend Browser Playground** | **Yes (GitHub Pages)** | Account req | No | Yes | No | No |

---

## Annual Total Cost of Ownership (TCO) Comparison

For a typical SaaS team receiving **50M inbound webhooks/month** (Stripe, GitHub, Shopify, Twilio, Vercel) and sending **20M outbound customer webhooks/month** with an embeddable customer portal, payload redaction, circuit breakers, and OpenTelemetry traces:

| Solution | Estimated Annual Software Cost | License / Lock-in Risk |
| --- | ---: | --- |
| **HookGuard `v0.8.0` (MIT)** | **$0** (runs on a single $10–$40/mo VPS or 3-node K8s HA cluster) | **Zero** — true OSI MIT license |
| **Convoy Self-Hosted Premium** | **$11,988 / year** ($999/mo license key) | ELv2 source-available |
| **Hookdeck Growth + Svix Pro** | **$11,868 – $24,000+ / year** (two separate vendors + metered overages) | Closed-source SaaS lock-in |

---

## Ready to Migrate?

See [5-Minute Migration Guides (Hookdeck, Convoy, Svix, Outpost, ngrok)](MIGRATION.md) for side-by-side drop-in replacements.
