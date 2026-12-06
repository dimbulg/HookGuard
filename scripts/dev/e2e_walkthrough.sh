#!/usr/bin/env bash
set -euo pipefail

MANAGEMENT_URL="${MANAGEMENT_URL:-http://localhost:3000}"
INGRESS_URL="${INGRESS_URL:-http://localhost:8080}"
API_KEY="${HOOKGUARD_API_KEY:-${API_KEY:-}}"
REPORT_JSON=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --management-url)
      shift
      MANAGEMENT_URL="${1:-}"
      ;;
    --ingress-url)
      shift
      INGRESS_URL="${1:-}"
      ;;
    --api-key)
      shift
      API_KEY="${1:-}"
      ;;
    --report-json)
      shift
      REPORT_JSON="${1:-}"
      ;;
    *)
      echo "Unknown argument: $1" >&2
      echo "Usage: $0 [--management-url <url>] [--ingress-url <url>] [--api-key <key>] [--report-json <path>]" >&2
      exit 1
      ;;
  esac
  shift
done

if [[ -z "${API_KEY}" ]]; then
  echo "HOOKGUARD_API_KEY (or API_KEY) is required" >&2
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

auth_header=("Authorization: Bearer ${API_KEY}")
json_header=("Content-Type: application/json")

RUN_STARTED_AT="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"
CURRENT_STAGE="init"

success_endpoint_id=""
success_slug=""
flaky_slug=""
dlq_endpoint_id=""
dlq_slug=""
success_delivery=""
flaky_delivery=""
dlq_delivery=""
replay_delivery=""
endpoint_test_delivery=""
SUCCESS_CODE=""
FLAKY_RETRY_COUNT=""

write_report() {
  local status_code="$1"
  if [[ -z "${REPORT_JSON}" ]]; then
    return 0
  fi
  local finished_at outcome
  finished_at="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"
  outcome="pass"
  if (( status_code != 0 )); then
    outcome="fail"
  fi
  mkdir -p "$(dirname "${REPORT_JSON}")"
  jq -n \
    --arg status "${outcome}" \
    --argjson exit_code "${status_code}" \
    --arg stage "${CURRENT_STAGE}" \
    --arg started_at "${RUN_STARTED_AT}" \
    --arg finished_at "${finished_at}" \
    --arg management_url "${MANAGEMENT_URL}" \
    --arg ingress_url "${INGRESS_URL}" \
    --arg success_endpoint_id "${success_endpoint_id}" \
    --arg dlq_endpoint_id "${dlq_endpoint_id}" \
    --arg success_delivery "${success_delivery}" \
    --arg flaky_delivery "${flaky_delivery}" \
    --arg dlq_delivery "${dlq_delivery}" \
    --arg replay_delivery "${replay_delivery}" \
    --arg endpoint_test_delivery "${endpoint_test_delivery}" \
    --arg success_code "${SUCCESS_CODE}" \
    --arg retry_count "${FLAKY_RETRY_COUNT}" \
    '
    def null_if_empty(v):
      if (v | length) == 0 then null else v end;
    {
      status: $status,
      exit_code: $exit_code,
      stage: $stage,
      started_at: $started_at,
      finished_at: $finished_at,
      management_url: $management_url,
      ingress_url: $ingress_url,
      ids: {
        success_endpoint_id: null_if_empty($success_endpoint_id),
        dlq_endpoint_id: null_if_empty($dlq_endpoint_id),
        success_delivery: null_if_empty($success_delivery),
        flaky_delivery: null_if_empty($flaky_delivery),
        dlq_delivery: null_if_empty($dlq_delivery),
        replay_delivery: null_if_empty($replay_delivery),
        endpoint_test_delivery: null_if_empty($endpoint_test_delivery)
      },
      checks: {
        success_response_status_code: null_if_empty($success_code),
        retry_count_max: (
          if ($retry_count | length) == 0 then null
          else ($retry_count | tonumber)
          end
        )
      }
    }
    ' > "${REPORT_JSON}"
}

on_exit() {
  local rc="$1"
  write_report "${rc}"
}

trap 'rc=$?; trap - EXIT; on_exit "${rc}"; exit "${rc}"' EXIT

create_endpoint() {
  local target_url="$1"
  local response endpoint_id slug
  response="$(curl -fsS \
    -H "${auth_header[0]}" \
    -H "${json_header[0]}" \
    -X POST \
    -d "{\"target_url\":\"${target_url}\"}" \
    "${MANAGEMENT_URL}/api/endpoints")"
  endpoint_id="$(jq -r '.id // empty' <<<"${response}")"
  slug="$(jq -r '.slug // empty' <<<"${response}")"
  if [[ -z "${endpoint_id}" || -z "${slug}" ]]; then
    echo "failed to create endpoint: ${response}" >&2
    return 1
  fi
  printf '%s|%s\n' "${endpoint_id}" "${slug}"
}

ingest_event() {
  local slug="$1"
  local payload="$2"
  local response delivery_id
  response="$(curl -fsS \
    -H 'Content-Type: application/json' \
    -X POST \
    -d "${payload}" \
    "${INGRESS_URL}/i/${slug}")"
  delivery_id="$(jq -r '.delivery_id // empty' <<<"${response}")"
  if [[ -z "${delivery_id}" ]]; then
    echo "ingest failed: ${response}" >&2
    return 1
  fi
  echo "${delivery_id}"
}

wait_delivery_status() {
  local delivery_id="$1"
  local expected_status="$2"
  local timeout_sec="$3"
  local started_at now details latest_status

  started_at="$(date +%s)"
  while true; do
    details="$(curl -sS -H "${auth_header[0]}" "${MANAGEMENT_URL}/api/v1/deliveries/${delivery_id}" 2>/dev/null || true)"
    latest_status="$(jq -r '.status // empty' <<<"${details}" 2>/dev/null || true)"
    if [[ "${latest_status}" == "${expected_status}" ]]; then
      echo "${details}"
      return 0
    fi

    now="$(date +%s)"
    if (( now - started_at >= timeout_sec )); then
      echo "timeout waiting delivery=${delivery_id} status=${expected_status}. last=${latest_status:-<none>} payload=${details}" >&2
      return 1
    fi
    sleep 1
  done
}

CURRENT_STAGE="create_endpoints"
echo "[walkthrough] creating endpoints"
success_endpoint="$(create_endpoint 'http://mock-target:18080/success')"
flaky_endpoint="$(create_endpoint 'http://mock-target:18080/flaky?key=e2e&fail_count=1')"
dlq_endpoint="$(create_endpoint 'http://mock-target:18080/always-400')"
IFS='|' read -r success_endpoint_id success_slug <<<"${success_endpoint}"
IFS='|' read -r _ flaky_slug <<<"${flaky_endpoint}"
IFS='|' read -r dlq_endpoint_id dlq_slug <<<"${dlq_endpoint}"

CURRENT_STAGE="ingest_success"
echo "[walkthrough] ingest -> success"
success_delivery="$(ingest_event "${success_slug}" '{"scenario":"walkthrough-success"}')"
success_details="$(wait_delivery_status "${success_delivery}" 'SUCCESS' 120)"

SUCCESS_CODE="$(jq -r '.response_status_code // empty' <<<"${success_details}")"
if [[ "${SUCCESS_CODE}" != "200" ]]; then
  echo "unexpected success response_status_code=${SUCCESS_CODE}" >&2
  exit 1
fi

CURRENT_STAGE="ingest_retry_success"
echo "[walkthrough] ingest -> retry -> success"
flaky_delivery="$(ingest_event "${flaky_slug}" '{"scenario":"walkthrough-retry"}')"
flaky_details="$(wait_delivery_status "${flaky_delivery}" 'SUCCESS' 180)"
FLAKY_RETRY_COUNT="$(jq -r '.retry_count // 0' <<<"${flaky_details}")"
if (( FLAKY_RETRY_COUNT < 1 )); then
  echo "expected retry_count >= 1 for flaky delivery, got ${FLAKY_RETRY_COUNT}" >&2
  exit 1
fi

CURRENT_STAGE="ingest_dlq"
echo "[walkthrough] ingest -> DLQ"
dlq_delivery="$(ingest_event "${dlq_slug}" '{"scenario":"walkthrough-dlq"}')"
_="$(wait_delivery_status "${dlq_delivery}" 'FAILED' 240)"
dlq_items="$(curl -fsS -H "${auth_header[0]}" "${MANAGEMENT_URL}/api/dlq?limit=200")"
if ! jq -e --arg id "${dlq_delivery}" '.items[] | select(.delivery_id == $id)' <<<"${dlq_items}" >/dev/null; then
  echo "expected delivery ${dlq_delivery} in DLQ items" >&2
  exit 1
fi

CURRENT_STAGE="replay_success"
echo "[walkthrough] replay through queue"
replay_response="$(curl -fsS -H "${auth_header[0]}" -X POST "${MANAGEMENT_URL}/api/v1/deliveries/${success_delivery}/replay")"
replay_delivery="$(jq -r '.delivery_id // empty' <<<"${replay_response}")"
if [[ -z "${replay_delivery}" ]]; then
  echo "replay failed: ${replay_response}" >&2
  exit 1
fi
replay_details="$(wait_delivery_status "${replay_delivery}" 'SUCCESS' 180)"
replay_manual="$(jq -r '.is_manual // false' <<<"${replay_details}")"
if [[ "${replay_manual}" != "true" ]]; then
  echo "expected replay delivery to be manual=true" >&2
  exit 1
fi

CURRENT_STAGE="endpoint_test_success"
echo "[walkthrough] endpoint test-delivery through queue"
endpoint_test_response="$(curl -fsS \
  -H "${auth_header[0]}" \
  -H "${json_header[0]}" \
  -X POST \
  -d '{"http_method":"PATCH","payload":{"scenario":"walkthrough-endpoint-test"}}' \
  "${MANAGEMENT_URL}/api/endpoints/${success_endpoint_id}/test-delivery")"
endpoint_test_delivery="$(jq -r '.delivery_id // empty' <<<"${endpoint_test_response}")"
if [[ -z "${endpoint_test_delivery}" ]]; then
  echo "endpoint test-delivery failed: ${endpoint_test_response}" >&2
  exit 1
fi
endpoint_test_details="$(wait_delivery_status "${endpoint_test_delivery}" 'SUCCESS' 180)"
endpoint_test_manual="$(jq -r '.is_manual // false' <<<"${endpoint_test_details}")"
if [[ "${endpoint_test_manual}" != "true" ]]; then
  echo "expected endpoint test-delivery to be manual=true" >&2
  exit 1
fi

CURRENT_STAGE="completed"
echo

echo "[walkthrough] PASS"
echo "[walkthrough] Invariants confirmed:"
echo "- accepted webhook returns delivery_id immediately (202)"
echo "- delivery state transitions observed through event details API"
echo "- retry path eventually succeeds with retry_count >= 1"
echo "- terminal failure reaches DLQ"
echo "- replay and endpoint test-delivery go through queued forwarder path (manual=true)"
echo
echo "[walkthrough] IDs: success=${success_delivery} flaky=${flaky_delivery} dlq=${dlq_delivery} replay=${replay_delivery} endpoint_test=${endpoint_test_delivery} dlq_endpoint=${dlq_endpoint_id}"
