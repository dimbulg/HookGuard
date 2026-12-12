# HookGuard CLI (`hookguard`)

Zero-dependency Go binary for local webhook development, cryptographic signature testing, and production HookGuard control-plane operations.

## Install

```bash
# Build from source (Go 1.24+, zero external dependencies)
go install github.com/dimbulg/HookGuard/cli/cmd/hookguard@latest

# Or build locally in this repository
cd cli && go build -o /usr/local/bin/hookguard ./cmd/hookguard
```

Prebuilt macOS, Linux, and Windows binaries are also published on [GitHub Releases](https://github.com/dimbulg/HookGuard/releases).

## 5-Second Local Dev Mode (No Docker / Postgres / Redis Needed)

Start a local webhook gateway, signature verifier, auto-retrying forwarder, and embedded live web inspector:

```bash
hookguard dev \
  --port 8080 \
  --ui-port 4040 \
  --forward http://localhost:4000/webhooks \
  --provider stripe \
  --secret whsec_local_dev \
  --outbound-secret whsec_your_base64_signing_key
```

Open `http://localhost:4040` to inspect incoming payloads in real time, copy any event as `curl`, or replay deliveries with one click.

## Send Signed Test Webhooks (`trigger`)

```bash
# Stripe (t=...,v1=...)
hookguard trigger --url http://localhost:8080/i/payments --provider stripe --secret whsec_local_dev

# GitHub, Shopify (Base64), Slack (v0 + timestamp), Standard Webhooks (whsec_), Linear, AI Agent
hookguard trigger --url http://localhost:8080/i/orders --provider shopify --secret shpss_test
hookguard trigger --url http://localhost:8080/i/billing --provider standard_webhooks --secret whsec_your_base64_signing_key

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

## Production Control Plane Commands

Set `HOOKGUARD_URL` and `HOOKGUARD_API_KEY` (or pass `--url` and `--api-key`):

```bash
export HOOKGUARD_URL=http://localhost:3000
export HOOKGUARD_API_KEY=your-api-key

hookguard status
hookguard endpoints list
hookguard endpoints create --target https://api.yourapp.com/webhooks --provider stripe --secret whsec_live --outbound-secret whsec_...
hookguard endpoints pause <endpoint-id>
hookguard endpoints resume <endpoint-id>
hookguard endpoints rotate-secret --secret new-secret --grace-sec 900 <endpoint-id>
hookguard events list --status failed <endpoint-id>
hookguard dlq list --replayable
hookguard dlq diagnose <delivery-id> --mode auto
hookguard dlq replay <delivery-id>
hookguard test-delivery <endpoint-id>
```
