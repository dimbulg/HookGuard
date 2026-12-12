# HookGuard CLI (`hookguard`)

Zero-dependency Go binary for local webhook development, 12-provider cryptographic signature testing (including Ed25519), GitOps endpoint synchronization, and production HookGuard control-plane operations.

## Install

```bash
# Universal macOS/Linux installer (verifies SHA-256 checksums automatically — zero Go required)
curl -fsSL https://raw.githubusercontent.com/dimbulg/HookGuard/main/scripts/install.sh | sh

# Or install via Go 1.24+
go install github.com/dimbulg/HookGuard/cli/cmd/hookguard@latest

# Or build locally in this repository
cd cli && go build -o /usr/local/bin/hookguard ./cmd/hookguard
```

Prebuilt macOS, Linux, and Windows binaries (`amd64` + `arm64`) are also attached to every [GitHub Release](https://github.com/dimbulg/HookGuard/releases).

## 5-Second Local Dev Mode (No Docker / Postgres / Redis Needed)

Start a local webhook gateway, multi-service router, signature verifier, auto-retrying forwarder, and embedded live web inspector with **Edit & Replay** and live search:

```bash
# Single service with Stripe verification & Standard Webhooks outbound signing
hookguard dev \
  --port 8080 \
  --ui-port 4040 \
  --forward http://localhost:4000/webhooks \
  --provider stripe \
  --secret whsec_local_dev \
  --outbound-secret whsec_your_base64_signing_key

# Multi-service local routing (route /i/stripe and /i/github to separate local ports)
hookguard dev \
  --route stripe=http://localhost:4001/billing \
  --route github=http://localhost:4002/ci
```

Open `http://localhost:4040` to inspect incoming payloads in real time, filter by path/payload, copy any event as `curl`, or use **Edit & Replay** to tweak payloads and re-fire at your local server.

## Send Signed Test Webhooks (`trigger`) — 12 Providers

```bash
# Stripe (t=...,v1=...)
hookguard trigger --url http://localhost:8080/i/payments --provider stripe --secret whsec_local_dev

# Discord (Asymmetric Ed25519), Paddle (ts;h1), Twitch EventSub, GitLab, Sentry, GitHub, Shopify, Slack, Standard Webhooks, Linear
hookguard trigger --url http://localhost:8080/i/bot --provider discord --secret discord_dev_seed
hookguard trigger --url http://localhost:8080/i/billing --provider paddle --secret pdl_dev_key
hookguard trigger --url http://localhost:8080/i/stream --provider twitch --secret twitch_dev_key

# Mini load burst (25 events)
hookguard trigger --url http://localhost:8080/i/demo --provider generic --count 25
```

## Debug Webhook Signatures Offline (`verify`)

```bash
cat webhook.json | hookguard verify \
  --provider stripe \
  --secret whsec_local_dev \
  --signature "t=1750000000,v1=..."
```

## Declarative GitOps Config-as-Code (`export` & `apply`)

Export endpoints (with secrets redacted) and declaratively sync across environments with `${ENV_VAR}` secret expansion:

```bash
export HOOKGUARD_URL=http://localhost:3000
export HOOKGUARD_API_KEY=your-api-key

# Export current org endpoints to JSON
hookguard export -o hookguard.endpoints.json

# Preview create/update/unchanged diff safely
hookguard apply -f hookguard.endpoints.json --dry-run

# Apply declaratively (expands ${STRIPE_WEBHOOK_SECRET} etc. locally before syncing)
hookguard apply -f hookguard.endpoints.json
```

## Production Control Plane Commands

```bash
hookguard status
hookguard endpoints list
hookguard endpoints create \
  --slug stripe-prod \
  --target https://api.yourapp.com/webhooks \
  --provider stripe \
  --secret whsec_live \
  --dedupe-window 3600 \
  --filter-events "payment_intent.*,invoice.paid" \
  --timeout-ms 5000
hookguard endpoints pause <endpoint-id>
hookguard endpoints resume <endpoint-id>
hookguard endpoints rotate-secret --secret new-secret --grace-sec 900 <endpoint-id>
hookguard events list --status filtered <endpoint-id>
hookguard dlq list --replayable
hookguard dlq diagnose <delivery-id> --mode auto
hookguard dlq replay <delivery-id>
hookguard test-delivery <endpoint-id>
```
