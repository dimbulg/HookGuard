#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${REPO_ROOT}"

md_files_tmp="$(mktemp -t hookguard-docs-files.XXXXXX)"
links_tmp="$(mktemp -t hookguard-docs-links.XXXXXX)"
trap 'rm -f "${md_files_tmp}" "${links_tmp}" >/dev/null 2>&1 || true' EXIT

git ls-files '*.md' >"${md_files_tmp}"

if [[ ! -s "${md_files_tmp}" ]]; then
  echo "[docs-links] no markdown files found"
  exit 0
fi

errors=0

while IFS= read -r md_file; do
  perl -ne 'while(/\[[^\]]+\]\(([^)]+)\)/g){print "$ARGV\t$1\n"}' "${md_file}" >>"${links_tmp}"
done <"${md_files_tmp}"

while IFS= read -r line; do
  file="${line%%$'\t'*}"
  raw_target="${line#*$'\t'}"

  target="${raw_target%% *}"
  target="${target#<}"
  target="${target%>}"

  [[ -z "${target}" ]] && continue
  [[ "${target}" == \#* ]] && continue
  [[ "${target}" =~ ^https?:// ]] && continue
  [[ "${target}" =~ ^mailto: ]] && continue
  [[ "${target}" =~ ^tel: ]] && continue

  path_part="${target%%#*}"
  [[ -z "${path_part}" ]] && continue

  if [[ "${path_part}" == /* ]]; then
    resolved="${REPO_ROOT}/${path_part#/}"
  else
    resolved="$(cd "$(dirname "${file}")" && pwd)/${path_part}"
  fi

  if [[ ! -e "${resolved}" ]]; then
    echo "[docs-links] missing target: ${file} -> ${target}" >&2
    errors=$((errors + 1))
  fi
done <"${links_tmp}"

if (( errors > 0 )); then
  echo "[docs-links] FAILED (${errors} missing link targets)" >&2
  exit 1
fi

echo "[docs-links] PASS"
