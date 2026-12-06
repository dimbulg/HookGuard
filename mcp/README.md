# HookGuard MCP Server (`@hookguard/mcp-server`)

Model Context Protocol (MCP) stdio server for [HookGuard](../README.md). Designed for **Grok Build** (`xai-org/grok-build`) and MCP-compatible coding agents to inspect webhook health, triage Dead-Letter Queue (DLQ) incidents, diagnose root causes via xAI Grok API, and safely replay single deliveries directly from the terminal.

## Build & Test

```bash
cd mcp
npm ci
npm run build
npm test
```

## Configuration

| Environment Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `HOOKGUARD_URL` | No | `http://localhost:3000` | HookGuard Management API base URL |
| `HOOKGUARD_API_KEY` | Yes (for authenticated tools) | — | Management API Bearer token (admin or scoped readonly key) |

## Register with Grok Build

```bash
grok mcp add hookguard \
  -e HOOKGUARD_URL=http://localhost:3000 \
  -e HOOKGUARD_API_KEY="$HOOKGUARD_API_KEY" \
  -- node /path/to/HookGuard/mcp/dist/index.js

grok mcp doctor hookguard
```

For project-scoped registration (writes `./.grok/config.toml` — keep keys out of Git by referencing env vars or local overrides):

```bash
grok mcp add --scope project hookguard -- node ./mcp/dist/index.js
```

## Exposed MCP Tools

### Read-Only Tools (`readOnlyHint: true`)

| Tool | Description |
| --- | --- |
| `hookguard_health` | Management `/api/healthz`, `/api/readyz`, auth role/permissions, queue lag, retry depth, DLQ depth, and xAI Grok diagnostics status |
| `hookguard_list_endpoints` | List webhook endpoints, target URLs, fanout targets, HMAC rotation state, and ingress policies |
| `hookguard_list_dlq` | List Dead-Letter Queue entries with cursor pagination and filters (`endpoint`, `reason`, `replayable_only`) |
| `hookguard_inspect_event` | Inspect a persisted event with redacted headers, bounded payload preview, and all delivery attempts |
| `hookguard_inspect_delivery` | Inspect a single delivery attempt by `delivery_id` (HTTP status, latency, response body, retries, parent event) |
| `hookguard_diagnose_dlq` | Run optional redacted root-cause triage via xAI Grok API (`POST /api/dlq/diagnose`, requires `XAI_API_KEY` on management) |

### Guarded Mutating Tools (`readOnlyHint: false`)

Both mutating tools enforce an explicit **`confirm: true`** guardrail and intentionally operate on a **single** delivery or endpoint at a time (never bulk loops) so an agent cannot accidentally trigger replay storms:

| Tool | Safety Guardrail |
| --- | --- |
| `hookguard_replay_delivery` | Single `delivery_id` UUID only. Calling with `confirm: false` (default) performs a read-only dry-run preview; pass `confirm: true` to enqueue the replay through HookGuard's guarded queue path. |
| `hookguard_send_test_delivery` | Single `endpoint_id` UUID only, payload capped at 16 KiB. Calling with `confirm: false` (default) returns a dry-run preview; pass `confirm: true` to queue the synthetic webhook. |

## Security Notes

- The MCP server talks strictly to HookGuard's Management API using RBAC-enforced Bearer keys — you can give an agent a `readonly` key (or an endpoint-scoped key via `HOOKGUARD_AUTH_KEYS_JSON`) if you want read-only triage without replay permissions.
- All diagnostic logs are written to `stderr`; `stdout` is reserved exclusively for MCP JSON-RPC frames.
- When `hookguard_diagnose_dlq` is invoked, HookGuard's server-side redactor strips `Authorization`, `Cookie`, signature headers, query tokens, and secret JSON fields before calling `https://api.x.ai/v1/chat/completions`.
