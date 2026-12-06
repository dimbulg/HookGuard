#!/usr/bin/env bash
set -euo pipefail

MODE="all"
if [[ "${1:-}" == "--fallback-only" ]]; then
  MODE="fallback"
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
ALLOWLIST_FILE="${SCRIPT_DIR}/secret_allowlist.txt"

cd "${REPO_ROOT}"

SECRET_PATTERN='(AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|-----BEGIN (RSA|EC|OPENSSH|DSA|PGP) PRIVATE KEY-----|sk_(live|test)_[A-Za-z0-9]{10,}|AIza[0-9A-Za-z_-]{20,}|(?i:(api[_-]?key|token|secret|password)\s*[:=]\s*["'"'"']?[A-Za-z0-9_+/=]{24,}["'"'"']?))'

has_rg_pcre2() {
  command -v rg >/dev/null 2>&1 && printf '' | rg --pcre2 '' >/dev/null 2>&1
}

collect_files() {
  local out_file="$1"
  if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    git ls-files -z >"${out_file}"
  else
    find . -path './.git' -prune -o -type f -print0 >"${out_file}"
  fi
}

scan_with_rg() {
  local file_list="$1"
  local out_file="$2"
  local -a batch=()
  local f rc

  : >"${out_file}"
  while IFS= read -r -d '' f; do
    [[ -f "${f}" ]] || continue
    batch+=("${f}")
    if (( ${#batch[@]} >= 200 )); then
      rc=0
      rg -n -H --pcre2 "${SECRET_PATTERN}" -- "${batch[@]}" >>"${out_file}" || rc=$?
      if (( rc > 1 )); then
        echo "[secret-scan] rg failed with exit code ${rc}" >&2
        return "${rc}"
      fi
      batch=()
    fi
  done <"${file_list}"

  if (( ${#batch[@]} > 0 )); then
    rc=0
    rg -n -H --pcre2 "${SECRET_PATTERN}" -- "${batch[@]}" >>"${out_file}" || rc=$?
    if (( rc > 1 )); then
      echo "[secret-scan] rg failed with exit code ${rc}" >&2
      return "${rc}"
    fi
  fi
}

scan_with_python() {
  local file_list="$1"
  local out_file="$2"
  python3 - "${file_list}" "${out_file}" "${SECRET_PATTERN}" <<'PY'
import os
import re
import sys

file_list_path, out_path, pattern_str = sys.argv[1], sys.argv[2], sys.argv[3]
pattern = re.compile(pattern_str)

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
        print(f"[secret-scan] failed reading {path}: {exc}", file=sys.stderr)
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

run_fallback_scan() {
  local file_list tmp
  file_list="$(mktemp -t hookguard-secret-files.XXXXXX)"
  tmp="$(mktemp -t hookguard-secret-scan.XXXXXX)"
  trap 'rm -f "${file_list:-}" "${tmp:-}" "${tmp:-}.filtered" >/dev/null 2>&1 || true' RETURN

  collect_files "${file_list}"

  if has_rg_pcre2; then
    scan_with_rg "${file_list}" "${tmp}"
  elif command -v python3 >/dev/null 2>&1; then
    echo "[secret-scan] rg (--pcre2) unavailable; using python3 scanner"
    scan_with_python "${file_list}" "${tmp}"
  else
    echo "[secret-scan] ERROR: neither rg (--pcre2) nor python3 is installed" >&2
    return 2
  fi

  if [[ -f "${ALLOWLIST_FILE}" ]]; then
    while IFS= read -r rule || [[ -n "${rule}" ]]; do
      [[ -z "${rule}" || "${rule}" =~ ^[[:space:]]*# ]] && continue
      grep -E -v "${rule}" "${tmp}" >"${tmp}.filtered" || true
      mv "${tmp}.filtered" "${tmp}"
    done <"${ALLOWLIST_FILE}"
  fi

  if [[ -s "${tmp}" ]]; then
    echo "[secret-scan] potential secret-like matches found:" >&2
    cat "${tmp}" >&2
    return 1
  fi

  echo "[secret-scan] fallback regex scan passed"
}

if [[ "${MODE}" == "all" ]] && command -v gitleaks >/dev/null 2>&1; then
  echo "[secret-scan] running gitleaks history scan"
  gitleaks git --redact --log-opts="--all" --source .
  echo "[secret-scan] running gitleaks working tree scan"
  gitleaks detect --redact --source .
elif [[ "${MODE}" == "all" ]]; then
  echo "[secret-scan] gitleaks not found; using fallback regex scan"
fi

run_fallback_scan

echo "[secret-scan] PASS"
