# How HookGuard Compares

Most open-source webhook servers focus on **outbound** customer webhooks (sending events from your SaaS to customers). HookGuard was built primarily to solve the **inbound webhook gateway** problem under a true **MIT license** — receiving mission-critical webhooks from Stripe, GitHub, Shopify, Slack, Linear, and AI agents without ever losing an event, verifying every signature at the edge, and forwarding reliably to your internal services.

## Feature & Architecture Comparison

| Capability | **HookGuard** | **Svix** | **Convoy** | **Hookdeck Outpost** | **ngrok / smee** |
| --- | :---: | :---: | :---: | :---: | :---: |
| **OSI Open Source License** | **MIT** | MIT | ELv2 (source-available) | Apache 2.0 | Proprietary / MIT |
| **Primary Direction** | **Inbound Gateway** | Outbound SaaS | Inbound & Outbound | Outbound / Event Sinks | Local dev tunnel |
| **Runtime Language** | **Go + Next.js** | Rust | Go | Go | Go / Node |
| **Durable Postgres Write Before `202`** | Yes | Yes | Optional | Queue-backed | No |
| **Edge Provider Verification (Stripe/GitHub/Shopify/Slack/Linear/Std Webhooks)** | **Yes (7 built-in)** | Outbound only | Yes | Outbound only | No |
| **Unified Outbound Standard Webhooks Signing** | **Yes (`v1` + `whsec_`)** | Yes | Yes | Yes | No |
| **At-Rest AES-256-GCM Payload Encryption** | **Yes** | Enterprise | Enterprise | No | No |
| **SSRF / DNS-Rebinding Protection** | **Yes** | Yes | Yes | Yes | N/A |
| **Per-Endpoint Circuit Breaker & Fanout** | **Yes** | Retries | Yes | Yes | No |
| **Zero-Dependency Local Dev Mode (`hookguard dev`)** | **Yes (single binary + UI)** | CLI | CLI | No | Yes (tunnel) |
| **Zero-Key Heuristic + Multi-LLM DLQ Triage** | **Yes (local + any LLM)** | No | No | No | No |
| **Native MCP Server for AI Coding Agents** | **Yes (12 guarded tools)** | No | No | No | No |
| **SDKs** | **TS, Go, Python** | 10+ languages | Go, JS, Python, Ruby | Go, JS, Python | CLI |

## When to Pick HookGuard

- You receive webhooks from third-party providers (Stripe, GitHub, Shopify, Slack, Linear, Svix/Resend/Clerk) and never want a deployment blip or 503 outage to drop revenue or workflow events.
- You want a **true MIT-licensed** self-hosted alternative to Hookdeck Cloud or Convoy's ELv2-licensed inbound gateway.
- You want to verify disparate provider signature schemes **once at the edge** and let every internal microservice verify a single **Standard Webhooks v1.0** signature.
- You want a single Go binary (`hookguard dev`) for local webhook inspection/replay that scales seamlessly into PostgreSQL + Redis Streams + Kubernetes in production.
- Your team uses AI coding agents (**Claude Code, Cursor, OpenAI Codex, Grok Build**) and wants safe, read-first MCP inspection and single-item guarded DLQ replay.

## When Another Tool Fits Better

- Pick **[Svix](https://github.com/svix/svix-webhooks)** if you primarily need an embeddable customer-facing outbound webhook portal for B2B SaaS customers.
- Pick **[Hookdeck Outpost](https://github.com/hookdeck/outpost)** if your primary goal is publishing outbound events into cloud message brokers (Kafka, SQS, EventBridge, RabbitMQ, Pub/Sub).
