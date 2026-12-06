#!/usr/bin/env bash
set -euo pipefail

if [[ $# -lt 1 ]]; then
  echo "Usage: $0 <small|medium|large> [--base <path>] [--output <path>]" >&2
  exit 1
fi

PRESET="$1"
shift

BASE_FILE=".env.example"
OUTPUT_FILE=".env.preset"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --base)
      shift
      BASE_FILE="${1:-}"
      ;;
    --output)
      shift
      OUTPUT_FILE="${1:-}"
      ;;
    *)
      echo "Unknown argument: $1" >&2
      exit 1
      ;;
  esac
  shift

done

PRESET_FILE="config/presets/${PRESET}.env"
if [[ ! -f "${PRESET_FILE}" ]]; then
  echo "preset file not found: ${PRESET_FILE}" >&2
  exit 1
fi
if [[ ! -f "${BASE_FILE}" ]]; then
  echo "base env file not found: ${BASE_FILE}" >&2
  exit 1
fi

cp "${BASE_FILE}" "${OUTPUT_FILE}"

overlay_key() {
  local key="$1"
  local value="$2"

  if grep -Eq "^[[:space:]]*${key}=" "${OUTPUT_FILE}"; then
    perl -0pi -e "s#(?m)^[[:space:]]*${key}=.*\$#${key}=${value}#" "${OUTPUT_FILE}"
  else
    printf '\n%s=%s\n' "${key}" "${value}" >>"${OUTPUT_FILE}"
  fi
}

while IFS= read -r line || [[ -n "${line}" ]]; do
  [[ -z "${line}" || "${line}" =~ ^[[:space:]]*# ]] && continue
  if [[ ! "${line}" =~ ^[A-Za-z_][A-Za-z0-9_]*= ]]; then
    continue
  fi
  key="${line%%=*}"
  value="${line#*=}"
  overlay_key "${key}" "${value}"
done <"${PRESET_FILE}"

echo "[apply_preset] applied preset '${PRESET}'"
echo "[apply_preset] base: ${BASE_FILE}"
echo "[apply_preset] output: ${OUTPUT_FILE}"
echo "[apply_preset] effective overrides:"
grep -vE '^[[:space:]]*#|^[[:space:]]*$' "${PRESET_FILE}" | sed 's/^/  - /'
