## Summary

<!-- Describe what this PR changes and why. Link related issues (e.g. Closes #12). -->

## Scope

- [ ] `ingress` / `forwarder` / `cron` (Go)
- [ ] `management` (Next.js UI / API)
- [ ] `mcp` (HookGuard MCP Server)
- [ ] `sdk/typescript` / `openapi/hookguard.v1.yaml`
- [ ] `docs/` / `scripts/` / CI

## Security & Delivery Invariants Checklist

- [ ] No secrets, tokens, or `.env` files committed (`./scripts/security/scan_secrets.sh` passes)
- [ ] Public docs/UI/comments remain English-only (`./scripts/ci/check_english_only.sh` passes)
- [ ] Local docs links verified (`./scripts/ci/check_docs_links.sh` passes)
- [ ] Durable-first ingest, queue-based replay, SSRF protection, and RBAC/tenant scoping preserved
- [ ] OpenAPI contract, TypeScript SDK, and MCP server updated if Management API changed

## Verification

<!-- Paste commands run and test results (Go tests, Vitest, MCP tests, compose smoke). -->
