#!/usr/bin/env bash
set -euo pipefail

ENV_FILE=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --env-file)
      shift
      ENV_FILE="${1:-}"
      ;;
    *)
      echo "Unknown argument: $1" >&2
      echo "Usage: $0 [--env-file <path>]" >&2
      exit 1
      ;;
  esac
  shift

done

if [[ -n "${ENV_FILE}" ]]; then
  if [[ ! -f "${ENV_FILE}" ]]; then
    echo "env file not found: ${ENV_FILE}" >&2
    exit 1
  fi
  set -a
  # shellcheck disable=SC1090
  source "${ENV_FILE}"
  set +a
fi

errors=0
warnings=0

int_in_range() {
  local key="$1"
  local value="$2"
  local min="$3"
  local max="$4"

  if [[ -z "${value}" ]]; then
    return 0
  fi
  if ! [[ "${value}" =~ ^-?[0-9]+$ ]]; then
    echo "[doctor] ERROR ${key}: expected integer, got '${value}'" >&2
    errors=$((errors + 1))
    return
  fi
  if (( value < min || value > max )); then
    echo "[doctor] ERROR ${key}: ${value} is outside allowed range [${min}, ${max}]" >&2
    errors=$((errors + 1))
  fi
}

warn_if_true() {
  local condition="$1"
  local message="$2"
  if [[ "${condition}" == "true" ]]; then
    echo "[doctor] WARN ${message}" >&2
    warnings=$((warnings + 1))
  fi
}

int_in_range "INGRESS_RATE_LIMIT_PER_SLUG_RPS" "${INGRESS_RATE_LIMIT_PER_SLUG_RPS:-}" 0 500000
int_in_range "INGRESS_RATE_LIMIT_PER_IP_RPS" "${INGRESS_RATE_LIMIT_PER_IP_RPS:-}" 0 500000
int_in_range "INGRESS_MAX_STREAM_BACKLOG" "${INGRESS_MAX_STREAM_BACKLOG:-}" 0 10000000
int_in_range "INGRESS_STREAM_BACKLOG_POLL_INTERVAL_MS" "${INGRESS_STREAM_BACKLOG_POLL_INTERVAL_MS:-}" 50 5000
int_in_range "INGRESS_BACKLOG_GUARD_HYSTERESIS_PERCENT" "${INGRESS_BACKLOG_GUARD_HYSTERESIS_PERCENT:-}" 0 90

int_in_range "FORWARDER_STREAM_CONCURRENCY" "${FORWARDER_STREAM_CONCURRENCY:-}" 1 4096
int_in_range "FORWARDER_ENDPOINT_RPS" "${FORWARDER_ENDPOINT_RPS:-}" 1 500000
int_in_range "FORWARDER_ENDPOINT_MAX_INFLIGHT" "${FORWARDER_ENDPOINT_MAX_INFLIGHT:-}" 1 100000
int_in_range "FORWARDER_MAX_RETRIES" "${FORWARDER_MAX_RETRIES:-}" 0 100
int_in_range "FORWARDER_RETRY_BASE_DELAY_SEC" "${FORWARDER_RETRY_BASE_DELAY_SEC:-}" 1 86400

int_in_range "MANAGEMENT_REPLAY_GLOBAL_RPS" "${MANAGEMENT_REPLAY_GLOBAL_RPS:-}" 0 100000
int_in_range "MANAGEMENT_REPLAY_ENDPOINT_RPS" "${MANAGEMENT_REPLAY_ENDPOINT_RPS:-}" 0 100000
int_in_range "MANAGEMENT_REPLAY_API_GLOBAL_PER_MINUTE" "${MANAGEMENT_REPLAY_API_GLOBAL_PER_MINUTE:-}" 0 1000000
int_in_range "MANAGEMENT_REPLAY_API_ACTOR_PER_MINUTE" "${MANAGEMENT_REPLAY_API_ACTOR_PER_MINUTE:-}" 0 1000000
int_in_range "MANAGEMENT_REPLAY_BULK_MAX_ITEMS" "${MANAGEMENT_REPLAY_BULK_MAX_ITEMS:-}" 1 200
int_in_range "MANAGEMENT_REPLAY_BULK_MAX_CONCURRENCY" "${MANAGEMENT_REPLAY_BULK_MAX_CONCURRENCY:-}" 1 20

int_in_range "HOOKGUARD_RETENTION_DAYS" "${HOOKGUARD_RETENTION_DAYS:-}" 1 3650
int_in_range "HOOKGUARD_AUDIT_RETENTION_DAYS" "${HOOKGUARD_AUDIT_RETENTION_DAYS:-}" 7 3650

if [[ -z "${HOOKGUARD_ENCRYPTION_KEY:-}" ]]; then
  echo "[doctor] ERROR HOOKGUARD_ENCRYPTION_KEY is required" >&2
  errors=$((errors + 1))
fi

if [[ -z "${HOOKGUARD_API_KEY:-}" && -z "${HOOKGUARD_AUTH_KEYS_JSON:-}" ]]; then
  echo "[doctor] ERROR configure HOOKGUARD_API_KEY or HOOKGUARD_AUTH_KEYS_JSON" >&2
  errors=$((errors + 1))
fi

if [[ "${INGRESS_MAX_STREAM_BACKLOG:-0}" != "0" ]]; then
  warn_if_true "${INGRESS_BACKLOG_FAIL_OPEN:-true}" "INGRESS_BACKLOG_FAIL_OPEN=true with backlog guard enabled may prefer availability over strict protection"
fi

if [[ "${FORWARDER_MAX_RETRIES:-5}" == "0" ]]; then
  echo "[doctor] WARN FORWARDER_MAX_RETRIES=0 disables automatic retries" >&2
  warnings=$((warnings + 1))
fi

if [[ "${MANAGEMENT_REPLAY_GLOBAL_RPS:-100}" == "0" && "${MANAGEMENT_REPLAY_ENDPOINT_RPS:-20}" == "0" ]]; then
  echo "[doctor] WARN replay admission limits are fully disabled" >&2
  warnings=$((warnings + 1))
fi

if (( errors > 0 )); then
  echo "[doctor] FAILED with ${errors} error(s), ${warnings} warning(s)" >&2
  exit 1
fi

echo "[doctor] OK (${warnings} warning(s))"
