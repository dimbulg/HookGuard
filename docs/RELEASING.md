# Releasing HookGuard

This document defines the minimal safe release workflow.

## Release Preconditions

- CI is green on `main`.
- Secret scan is clean.
- `npm audit --omit=dev` is clean.
- `npm audit --audit-level=high` has no high/critical findings.
- Compose smoke quick passed in CI.
- Extended smoke passed in nightly/manual run.

## Versioning

HookGuard uses Semantic Versioning:

- `MAJOR`: breaking API/behavior changes
- `MINOR`: backward-compatible features
- `PATCH`: fixes/docs/chore

## Release Steps

1. Verify changelog updates under `## [Unreleased]`.
2. Run full validation locally (or in release branch CI):

```bash
./scripts/security/scan_secrets.sh
./scripts/ci/check_english_only.sh
./scripts/ci/check_docs_links.sh
./scripts/config/doctor.sh --env-file .env
./scripts/config/preflight.sh --env-file .env --strict
(cd ingress && go test ./...)
(cd forwarder && go test ./...)
(cd cron && go test ./...)
(cd management && npm ci && npm run lint && npm test && npm run build)
(cd sdk/typescript && npm ci && npm run typecheck && npm run build)
(ruby -e 'require "yaml"; YAML.load_file("openapi/hookguard.v1.yaml")')
./scripts/dev/webhook_sender.sh --help
(cd management && npm audit --omit=dev)
(cd management && npm audit --audit-level=high)
```

3. Create release commit updating:
- `CHANGELOG.md`
- any release notes docs

4. Tag release:

```bash
git tag -a vX.Y.Z -m "HookGuard vX.Y.Z"
git push origin vX.Y.Z
```

5. Publish GitHub Release notes from changelog entries.

## Fresh Public Repository Flow

This project uses a clean-history publication strategy for first public release.

Create a sanitized repository snapshot:

```bash
./scripts/release/create_fresh_public_repo.sh ../hookguard-public
```

Then in the generated directory:

```bash
cd ../hookguard-public
git remote add origin https://github.com/dimbulg/HookGuard.git
git push -u origin main
```

## Post-Release Verification

- Confirm GitHub Release artifacts/notes are correct.
- Confirm docs links are still valid.
- Confirm scheduled workflows (`compose-smoke-extended`, `load-nightly`, `quickstart-walkthrough`) still run.
- Capture workflow artifact links for:
  - `hookguard-preflight-report`
  - `hookguard-compose-smoke-quick-report`
  - `hookguard-compose-smoke-extended-report`
  - `hookguard-load-baseline-report`
  - `hookguard-load-results-json`
  - `hookguard-quickstart-walkthrough-logs` (from `quickstart-walkthrough.yml`, includes `preflight-post-start.json` + `walkthrough-report.json`)
  - `hookguard-quickstart-preflight-report`
  - `hookguard-quickstart-walkthrough-report`
  - `playwright-report-ui-live-fanout` (from `ui-live-fanout.yml`)
- Attach or link workflow verification artifacts in the GitHub Release notes when applicable.

## Emergency Patch Flow

- Branch from latest release tag.
- Apply minimal patch + tests.
- Run mandatory validation subset.
- Tag patch version (`vX.Y.(Z+1)`).
