#!/usr/bin/env bash
set -euo pipefail

ENV_FILE=".env"
SKIP_STRICT_POSTCHECK=false

while [[ $# -gt 0 ]]; do
  case "$1" in
    --env-file)
      shift
      ENV_FILE="${1:-}"
      ;;
    --skip-strict-postcheck)
      SKIP_STRICT_POSTCHECK=true
      ;;
    *)
      echo "Unknown argument: $1" >&2
      echo "Usage: $0 [--env-file <path>] [--skip-strict-postcheck]" >&2
      exit 1
      ;;
  esac
  shift
done

if ! command -v docker >/dev/null 2>&1; then
  echo "docker is required" >&2
  exit 1
fi
if ! docker info >/dev/null 2>&1; then
  echo "docker daemon is not available" >&2
  exit 1
fi
if ! command -v curl >/dev/null 2>&1; then
  echo "curl is required" >&2
  exit 1
fi
if ! command -v jq >/dev/null 2>&1; then
  echo "jq is required" >&2
  exit 1
fi
if ! command -v openssl >/dev/null 2>&1; then
  echo "openssl is required" >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
cd "${REPO_ROOT}"

COMPOSE_FILES=(-f docker-compose.yml)
if [[ -f docker-compose.smoke.yml ]]; then
  COMPOSE_FILES+=(-f docker-compose.smoke.yml)
fi

compose() {
  docker compose --env-file "${ENV_FILE}" "${COMPOSE_FILES[@]}" "$@"
}

wait_http() {
  local name="$1"
  local url="$2"
  local timeout_sec="$3"
  local started_at now
  started_at="$(date +%s)"
  while true; do
    if curl -fsS "${url}" >/dev/null 2>&1; then
      echo "[quickstart] ${name} ready (${url})"
      return 0
    fi
    now="$(date +%s)"
    if (( now - started_at >= timeout_sec )); then
      echo "[quickstart] timeout waiting for ${name} (${url})" >&2
      compose ps >&2 || true
      return 1
    fi
    sleep 1
  done
}

echo "[quickstart] step 1/5: generating local secrets and env"
"${SCRIPT_DIR}/gen-secrets.sh" --env-file "${ENV_FILE}"

echo "[quickstart] step 2/5: running static config doctor"
./scripts/config/doctor.sh --env-file "${ENV_FILE}"

echo "[quickstart] step 3/5: running preflight checks (pre-start)"
./scripts/config/preflight.sh --env-file "${ENV_FILE}"

echo "[quickstart] step 4/5: starting compose stack"
compose up -d --build --remove-orphans

wait_http "ingress" "http://localhost:8080/readyz" 240
wait_http "management" "http://localhost:3000/api/readyz" 240
if compose ps --services | grep -q '^mock-target$'; then
  wait_http "mock-target" "http://localhost:18080/healthz" 240
fi

if [[ "${SKIP_STRICT_POSTCHECK}" == false ]]; then
  echo "[quickstart] step 5/5: running strict preflight checks (post-start)"
  ./scripts/config/preflight.sh --env-file "${ENV_FILE}" --strict --expect-services-up
else
  echo "[quickstart] step 5/5: strict post-start preflight skipped by flag"
fi

admin_key="$(awk -F= '/^[[:space:]]*HOOKGUARD_API_KEY=/{sub(/^[[:space:]]*HOOKGUARD_API_KEY=/,""); print; exit}' "${ENV_FILE}")"

echo
echo "[quickstart] stack is ready"
echo "[quickstart] management: http://localhost:3000"
echo "[quickstart] ingress:    http://localhost:8080"
if [[ -n "${admin_key}" ]]; then
  echo "[quickstart] admin key loaded from ${ENV_FILE}"
  echo "[quickstart] run walkthrough:"
  echo "  HOOKGUARD_API_KEY='${admin_key}' ./scripts/dev/e2e_walkthrough.sh"
else
  echo "[quickstart] run walkthrough:"
  echo "  HOOKGUARD_API_KEY='<admin-key>' ./scripts/dev/e2e_walkthrough.sh"
fi
