#!/usr/bin/env bash
set -euo pipefail

ENV_FILE=".env"
FORCE=false

while [[ $# -gt 0 ]]; do
  case "$1" in
    --env-file)
      shift
      ENV_FILE="${1:-}"
      ;;
    --force)
      FORCE=true
      ;;
    *)
      echo "Unknown argument: $1" >&2
      echo "Usage: $0 [--env-file <path>] [--force]" >&2
      exit 1
      ;;
  esac
  shift
done

if ! command -v openssl >/dev/null 2>&1; then
  echo "openssl is required" >&2
  exit 1
fi

if [[ ! -f "${ENV_FILE}" ]]; then
  if [[ -f ".env.example" ]]; then
    cp ".env.example" "${ENV_FILE}"
    echo "[gen-secrets] created ${ENV_FILE} from .env.example"
  else
    touch "${ENV_FILE}"
    echo "[gen-secrets] created empty ${ENV_FILE}"
  fi
fi

upsert_env_key() {
  local key="$1"
  local value="$2"
  local file="$3"
  local tmp_file
  tmp_file="$(mktemp -t hookguard-env-upsert.XXXXXX)"

  awk -v key="${key}" -v value="${value}" '
BEGIN { done=0 }
{
  if ($0 ~ "^[[:space:]]*#?[[:space:]]*" key "=") {
    if (done == 0) {
      print key "=" value
      done=1
    }
    next
  }
  print
}
END {
  if (done == 0) {
    print key "=" value
  }
}
' "${file}" >"${tmp_file}"

  mv "${tmp_file}" "${file}"
}

current_value() {
  local key="$1"
  local file="$2"
  awk -F= -v key="${key}" '
    $0 ~ "^[[:space:]]*" key "=" {
      value=$0
      sub(/^[[:space:]]*[^=]+=/, "", value)
      print value
      exit
    }
  ' "${file}"
}

set_secret_key() {
  local key="$1"
  local generator="$2"
  local existing
  existing="$(current_value "${key}" "${ENV_FILE}" || true)"

  if [[ -n "${existing}" && "${FORCE}" != true ]]; then
    echo "[gen-secrets] keep existing ${key}"
    return
  fi

  local generated=""
  case "${generator}" in
    base64_32)
      generated="$(openssl rand -base64 32)"
      ;;
    hex_32)
      generated="$(openssl rand -hex 32)"
      ;;
    *)
      echo "Unknown generator: ${generator}" >&2
      exit 1
      ;;
  esac

  upsert_env_key "${key}" "${generated}" "${ENV_FILE}"
  echo "[gen-secrets] generated ${key}"
}

set_secret_key "HOOKGUARD_ENCRYPTION_KEY" "base64_32"
set_secret_key "HOOKGUARD_API_KEY" "hex_32"
set_secret_key "HOOKGUARD_SESSION_SECRET" "hex_32"

echo "[gen-secrets] completed for ${ENV_FILE}"
