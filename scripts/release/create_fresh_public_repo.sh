#!/usr/bin/env bash
set -euo pipefail

DEST_DIR="${1:-../hookguard-public}"
INITIAL_BRANCH="${INITIAL_BRANCH:-main}"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

if [[ -e "${DEST_DIR}" ]]; then
  echo "destination already exists: ${DEST_DIR}" >&2
  exit 1
fi

mkdir -p "${DEST_DIR}"

rsync -a --delete \
  --include='.env.example' \
  --exclude='.git/' \
  --exclude='.agent/' \
  --exclude='.env' \
  --exclude='.env.*' \
  --exclude='*.local.env' \
  --exclude='*.override.env' \
  --exclude='.quickstart.env' \
  --exclude='.run.env' \
  --exclude='.load.env' \
  --exclude='REPOSITORY_GUIDE.md' \
  --exclude='artifacts/' \
  --exclude='*.log' \
  --exclude='**/.DS_Store' \
  --exclude='**/node_modules/' \
  --exclude='**/.next/' \
  --exclude='**/dist/' \
  --exclude='**/coverage/' \
  --exclude='**/tsconfig.tsbuildinfo' \
  --exclude='**/.npm-cache/' \
  --exclude='management/tmp/' \
  --exclude='management/playwright-report/' \
  --exclude='management/.lighthouseci/' \
  --exclude='management/test-results/' \
  "${REPO_ROOT}/" "${DEST_DIR}/"

cd "${DEST_DIR}"

git init
git checkout -b "${INITIAL_BRANCH}"
git add .
git commit -m "Initial public release snapshot"

echo "Fresh public repository snapshot created at: ${DEST_DIR}"
echo "Next steps:"
echo "  1) git remote add origin https://github.com/dimbulg/HookGuard.git"
echo "  2) git push -u origin ${INITIAL_BRANCH}"
