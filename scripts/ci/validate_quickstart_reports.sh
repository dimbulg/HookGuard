#!/usr/bin/env bash
set -euo pipefail

PREFLIGHT_REPORT="${1:-artifacts/preflight-post-start.json}"
WALKTHROUGH_REPORT="${2:-artifacts/walkthrough-report.json}"

if ! command -v jq >/dev/null 2>&1; then
  echo "jq is required" >&2
  exit 1
fi

if [[ ! -f "${PREFLIGHT_REPORT}" ]]; then
  echo "missing preflight report: ${PREFLIGHT_REPORT}" >&2
  exit 1
fi

if [[ ! -f "${WALKTHROUGH_REPORT}" ]]; then
  echo "missing walkthrough report: ${WALKTHROUGH_REPORT}" >&2
  exit 1
fi

preflight_status="$(jq -r '.status // ""' "${PREFLIGHT_REPORT}")"
preflight_strict="$(jq -r '.strict_mode // false' "${PREFLIGHT_REPORT}")"
preflight_expect_up="$(jq -r '.expect_services_up // false' "${PREFLIGHT_REPORT}")"
preflight_error_count="$(jq -r '(.errors // []) | length' "${PREFLIGHT_REPORT}")"

if [[ "${preflight_status}" != "ok" ]]; then
  echo "preflight status must be ok, got: ${preflight_status}" >&2
  exit 1
fi
if [[ "${preflight_strict}" != "true" ]]; then
  echo "preflight strict_mode must be true" >&2
  exit 1
fi
if [[ "${preflight_expect_up}" != "true" ]]; then
  echo "preflight expect_services_up must be true" >&2
  exit 1
fi
if [[ "${preflight_error_count}" != "0" ]]; then
  echo "preflight errors must be empty, got count=${preflight_error_count}" >&2
  exit 1
fi

walkthrough_status="$(jq -r '.status // ""' "${WALKTHROUGH_REPORT}")"
walkthrough_stage="$(jq -r '.stage // ""' "${WALKTHROUGH_REPORT}")"
walkthrough_exit_code="$(jq -r '.exit_code // -1' "${WALKTHROUGH_REPORT}")"
walkthrough_success_code="$(jq -r '.checks.success_response_status_code // ""' "${WALKTHROUGH_REPORT}")"
walkthrough_retry_count="$(jq -r '.checks.retry_count_max // -1' "${WALKTHROUGH_REPORT}")"

if [[ "${walkthrough_status}" != "pass" ]]; then
  echo "walkthrough status must be pass, got: ${walkthrough_status}" >&2
  exit 1
fi
if [[ "${walkthrough_stage}" != "completed" ]]; then
  echo "walkthrough stage must be completed, got: ${walkthrough_stage}" >&2
  exit 1
fi
if [[ "${walkthrough_exit_code}" != "0" ]]; then
  echo "walkthrough exit_code must be 0, got: ${walkthrough_exit_code}" >&2
  exit 1
fi
if [[ "${walkthrough_success_code}" != "200" ]]; then
  echo "walkthrough success_response_status_code must be 200, got: ${walkthrough_success_code}" >&2
  exit 1
fi
if ! [[ "${walkthrough_retry_count}" =~ ^[0-9]+$ ]]; then
  echo "walkthrough retry_count_max must be numeric, got: ${walkthrough_retry_count}" >&2
  exit 1
fi
if (( walkthrough_retry_count < 1 )); then
  echo "walkthrough retry_count_max must be >= 1, got: ${walkthrough_retry_count}" >&2
  exit 1
fi

required_id_keys=(
  "success_endpoint_id"
  "dlq_endpoint_id"
  "success_delivery"
  "flaky_delivery"
  "dlq_delivery"
  "replay_delivery"
  "endpoint_test_delivery"
)

for key in "${required_id_keys[@]}"; do
  value="$(jq -r --arg key "${key}" '.ids[$key] // ""' "${WALKTHROUGH_REPORT}")"
  if [[ -z "${value}" || "${value}" == "null" ]]; then
    echo "walkthrough ids.${key} must be non-empty" >&2
    exit 1
  fi
done

echo "[quickstart-reports] PASS"
echo "[quickstart-reports] preflight=${PREFLIGHT_REPORT} walkthrough=${WALKTHROUGH_REPORT}"
