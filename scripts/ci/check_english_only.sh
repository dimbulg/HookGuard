#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
ALLOWLIST_FILE="${SCRIPT_DIR}/english_allowlist.txt"

cd "${REPO_ROOT}"

file_list="$(mktemp -t hookguard-english-files.XXXXXX)"
tmp="$(mktemp -t hookguard-english-check.XXXXXX)"
trap 'rm -f "${file_list}" "${tmp}" "${tmp}.filtered" >/dev/null 2>&1 || true' EXIT

git ls-files -z '*.md' '*.yml' '*.yaml' '*.sh' '*.sql' '*.go' '*.ts' '*.tsx' '*.js' '*.mjs' '*.json' '.env.example' 'render.yaml' 'docker-compose.yml' 'docker-compose.smoke.yml' >"${file_list}"

if [[ ! -s "${file_list}" ]]; then
  echo "[english-check] no tracked text files found"
  exit 0
fi

has_rg_pcre2() {
  command -v rg >/dev/null 2>&1 && printf '' | rg --pcre2 '' >/dev/null 2>&1
}

scan_with_rg() {
  local -a batch=()
  local f rc

  : >"${tmp}"
  while IFS= read -r -d '' f; do
    [[ -f "${f}" ]] || continue
    batch+=("${f}")
    if (( ${#batch[@]} >= 200 )); then
      rc=0
      rg -n -H --pcre2 '[\p{Cyrillic}]' -- "${batch[@]}" >>"${tmp}" || rc=$?
      if (( rc > 1 )); then
        echo "[english-check] rg failed with exit code ${rc}" >&2
        exit "${rc}"
      fi
      batch=()
    fi
  done <"${file_list}"

  if (( ${#batch[@]} > 0 )); then
    rc=0
    rg -n -H --pcre2 '[\p{Cyrillic}]' -- "${batch[@]}" >>"${tmp}" || rc=$?
    if (( rc > 1 )); then
      echo "[english-check] rg failed with exit code ${rc}" >&2
      exit "${rc}"
    fi
  fi
}

scan_with_python() {
  python3 - "${file_list}" "${tmp}" <<'PY'
import os
import re
import sys

file_list_path, out_path = sys.argv[1], sys.argv[2]
pattern = re.compile(r"[\u0400-\u04FF\u0500-\u052F\u2DE0-\u2DFF\uA640-\uA69F]")

with open(file_list_path, "rb") as fh:
    raw_paths = fh.read().split(b"\0")

matches = []
for raw in raw_paths:
    if not raw:
        continue
    path = raw.decode("utf-8", errors="surrogateescape")
    if not os.path.isfile(path):
        continue
    try:
        with open(path, "rb") as f:
            data = f.read()
    except OSError as exc:
        print(f"[english-check] failed reading {path}: {exc}", file=sys.stderr)
        sys.exit(2)
    if b"\x00" in data[:8192]:
        continue
    text = data.decode("utf-8", errors="replace")
    for lineno, line in enumerate(text.splitlines(), start=1):
        if pattern.search(line):
            matches.append(f"{path}:{lineno}:{line}")

with open(out_path, "w", encoding="utf-8") as out:
    if matches:
        out.write("\n".join(matches) + "\n")
PY
}

if has_rg_pcre2; then
  scan_with_rg
elif command -v python3 >/dev/null 2>&1; then
  echo "[english-check] rg (--pcre2) unavailable; using python3 scanner"
  scan_with_python
else
  echo "[english-check] ERROR: neither rg (--pcre2) nor python3 is installed" >&2
  exit 2
fi

if [[ -f "${ALLOWLIST_FILE}" ]]; then
  while IFS= read -r rule || [[ -n "${rule}" ]]; do
    [[ -z "${rule}" || "${rule}" =~ ^[[:space:]]*# ]] && continue
    grep -E -v "${rule}" "${tmp}" >"${tmp}.filtered" || true
    mv "${tmp}.filtered" "${tmp}"
  done <"${ALLOWLIST_FILE}"
fi

if [[ -s "${tmp}" ]]; then
  echo "[english-check] non-English (Cyrillic) content detected:" >&2
  cat "${tmp}" >&2
  exit 1
fi

echo "[english-check] PASS"
