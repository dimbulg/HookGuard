# Contributing to HookGuard

Thanks for contributing.

## Prerequisites

- Go 1.24+
- Node.js 22+
- npm 10+
- Docker + Docker Compose (for smoke/E2E)
- `jq` and `curl` for helper scripts

## Development Setup

```bash
cp .env.example .env
# set at minimum: HOOKGUARD_ENCRYPTION_KEY and HOOKGUARD_API_KEY
./scripts/dev/bootstrap.sh
```

For local non-Docker iteration:

- `ingress`: `cd ingress && go run main.go`
- `forwarder`: `cd forwarder && go run main.go`
- `cron`: `cd cron && go run main.go`
- `management`: `cd management && npm ci && npm run dev`

## Validation Checklist (before PR)

Run all of the following:

```bash
# static/security checks
./scripts/security/scan_secrets.sh
./scripts/ci/check_english_only.sh
./scripts/ci/check_docs_links.sh

# backend
(cd ingress && go vet ./... && go test ./...)
(cd forwarder && go vet ./... && go test ./...)
(cd cron && go vet ./... && go test ./...)

# management
(cd management && npm ci && npm run lint && npm test && npm run build)
(cd management && npm audit --omit=dev)
(cd management && npm audit --audit-level=high)
```

Recommended when Docker is available:

```bash
SMOKE_MODE=quick ./scripts/ci/compose_smoke.sh
SMOKE_MODE=extended ./scripts/ci/compose_smoke.sh
```

## Pull Request Rules

- Keep PRs focused and reviewable.
- Do not commit real secrets, access tokens, or private infrastructure URLs.
- Keep docs and examples in English.
- Update `CHANGELOG.md` and relevant docs for behavior/config changes.
- Add/adjust tests for bug fixes and non-trivial features.

## Commit and Branch Guidance

- Branch naming (recommended): `feature/...`, `fix/...`, `chore/...`.
- Commit style (recommended): short imperative summary.
- Rebase/squash before merge if history is noisy.

## Versioning and Release Participation

HookGuard follows SemVer once stable tags are established.

- Breaking changes: major
- Backward-compatible features: minor
- Fixes/docs/chore: patch

See [`docs/RELEASING.md`](docs/RELEASING.md) for release steps.

For first public publication with clean history, use:

```bash
./scripts/release/create_fresh_public_repo.sh ../hookguard-public
```
