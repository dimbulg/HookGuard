# HookGuard MCP Server (`@hookguard/mcp-server`)

Universal **Model Context Protocol (MCP)** stdio server for HookGuard — works with **Claude Code**, **Cursor**, **OpenAI Codex**, **Claude Desktop**, **Windsurf**, and **Grok Build**.

Inspect webhook health, list endpoints and events, triage Dead-Letter Queue (DLQ) failures with local SRE heuristics or any OpenAI-compatible AI model, and safely replay or pause endpoints directly from your coding agent.

## Build

```bash
cd mcp
npm ci
npm run build
```

## Register with Your AI Coding Agent

### Claude Code

```bash
claude mcp add hookguard \
  -e HOOKGUARD_URL=http://localhost:3000 \
  -e HOOKGUARD_API_KEY="your-api-key" \
  -- node "$(pwd)/mcp/dist/index.js"
```

### Cursor (`.cursor/mcp.json`) & Claude Desktop

```json
{
  "mcpServers": {
    "hookguard": {
      "command": "node",
      "args": ["/absolute/path/to/HookGuard/mcp/dist/index.js"],
      "env": {
        "HOOKGUARD_URL": "http://localhost:3000",
        "HOOKGUARD_API_KEY": "your-api-key"
      }
    }
  }
}
```

### OpenAI Codex (`~/.codex/config.toml`)

```toml
[mcp_servers.hookguard]
command = "node"
args = ["/absolute/path/to/HookGuard/mcp/dist/index.js"]

[mcp_servers.hookguard.env]
HOOKGUARD_URL = "http://localhost:3000"
HOOKGUARD_API_KEY = "your-api-key"
```

### Grok Build (`xai-org/grok-build`)

```bash
grok mcp add hookguard \
  -e HOOKGUARD_URL=http://localhost:3000 \
  -e HOOKGUARD_API_KEY="your-api-key" \
  -- node "$(pwd)/mcp/dist/index.js"

grok mcp doctor hookguard
```

## Available Tools (15)

### Read-Only Inspection & Simulation Tools (10)

| Tool | Description |
| --- | --- |
| `hookguard_health` | Readiness, liveness, RBAC identity, SLO summary, queue lag, retry & DLQ depth, AI diagnostics status |
| `hookguard_list_endpoints` | List endpoints with optional `slug_filter` and `active_only` filters |
| `hookguard_get_endpoint` | Inspect a single endpoint's provider verification scheme, deduplication window, filter rules, outbound signing, fanout targets, and circuit breaker |
| `hookguard_list_events` | List persisted webhook events for an endpoint (`status` including `filtered`, `search`, `limit`) |
| `hookguard_list_dlq` | Inspect Dead-Letter Queue failures (`endpoint`, `reason`, `replayable_only`, cursor pagination) |
| `hookguard_inspect_event` | Inspect redacted headers, `idempotency_key`, bounded payload preview, and all delivery attempts for an event |
| `hookguard_inspect_delivery` | Inspect a single delivery attempt (HTTP status, latency, response body, retries) |
| `hookguard_diagnose_dlq` | Redacted root-cause triage (`mode="auto"` uses configured AI provider or zero-key local SRE rules) |
| `hookguard_export_config` | Export the organization's declarative `hookguard/v1` GitOps endpoint manifest (all secrets redacted) |
| `hookguard_simulate_filter` | Dry-run test declarative `delivery_filter_rules`, event-type extraction, and idempotency keys against sample payloads |

### Guarded Single-Item Mutating Tools (5)

All mutating tools default to **`confirm=false` (dry-run preview)** and intentionally refuse unbounded bulk loops:

| Tool | Description |
| --- | --- |
| `hookguard_replay_delivery` | Queue a single failed delivery through HookGuard's guarded Redis Streams replay path (`confirm=true`) |
| `hookguard_send_test_delivery` | Queue a single synthetic test webhook to verify downstream health (`confirm=true`) |
| `hookguard_create_endpoint` | Create a single SSRF-validated endpoint with any of the 12 provider presets, custom `slug`, and dedupe window (`confirm=true`) |
| `hookguard_set_endpoint_active` | Pause (`is_active=false`) or resume (`is_active=true`) an endpoint during incidents (`confirm=true`) |
| `hookguard_configure_endpoint_rules` | Configure or clear `delivery_filter_rules`, `ingress_dedupe_window_sec`, and `delivery_timeout_ms` on one endpoint (`confirm=true`) |
