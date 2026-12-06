#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
cd "${REPO_ROOT}"

if ! command -v docker >/dev/null 2>&1; then
  echo "docker is required for compose smoke test" >&2
  exit 1
fi
if ! docker info >/dev/null 2>&1; then
  echo "docker daemon is not available (failed to run 'docker info')" >&2
  exit 1
fi
if ! command -v jq >/dev/null 2>&1; then
  echo "jq is required for compose smoke test" >&2
  exit 1
fi

API_KEY="smoke-admin-key"
ENC_KEY="MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTIzNDU2Nzg5MDE="
SMOKE_MODE="${SMOKE_MODE:-quick}"
REPORT_PATH="${REPORT_PATH:-}"

if [[ "${SMOKE_MODE}" != "quick" && "${SMOKE_MODE}" != "extended" ]]; then
  echo "SMOKE_MODE must be either 'quick' or 'extended' (got: ${SMOKE_MODE})" >&2
  exit 1
fi

ENV_FILE="$(mktemp -t hookguard-smoke-env.XXXXXX)"
cleanup() {
  if [[ "${KEEP_SMOKE_STACK:-0}" != "1" ]]; then
    docker compose --env-file "${ENV_FILE}" -f docker-compose.yml -f docker-compose.smoke.yml down -v --remove-orphans >/dev/null 2>&1 || true
  fi
  rm -f "${ENV_FILE}" >/dev/null 2>&1 || true
}
trap cleanup EXIT

cat > "${ENV_FILE}" <<ENV
HOOKGUARD_ENCRYPTION_KEY=${ENC_KEY}
HOOKGUARD_API_KEY=${API_KEY}
HOOKGUARD_READONLY_API_KEY=
HOOKGUARD_AUTH_KEYS_JSON=
HOOKGUARD_SESSION_SECRET=smoke-session-secret
FORWARDER_MAX_RETRIES=2
FORWARDER_RETRY_BASE_DELAY_SEC=2
FORWARDER_RETRY_JITTER_PERCENT=0
FORWARDER_SSRF_ALLOWLIST_HOSTS=mock-target
MANAGEMENT_SSRF_ALLOWLIST_HOSTS=mock-target
INGRESS_RATE_LIMIT_PER_SLUG_RPS=0
INGRESS_RATE_LIMIT_PER_IP_RPS=0
MANAGEMENT_REPLAY_GLOBAL_RPS=1000
MANAGEMENT_REPLAY_ENDPOINT_RPS=500
MANAGEMENT_ENDPOINT_CREATE_GLOBAL_PER_MINUTE=1000
MANAGEMENT_ENDPOINT_CREATE_ACTOR_PER_MINUTE=1000
MANAGEMENT_ENDPOINT_TEST_GLOBAL_PER_MINUTE=1000
MANAGEMENT_ENDPOINT_TEST_ACTOR_PER_MINUTE=1000
MANAGEMENT_ENDPOINT_TEST_MAX_PAYLOAD_BYTES=65536
MANAGEMENT_REPLAY_API_GLOBAL_PER_MINUTE=1000
MANAGEMENT_REPLAY_API_ACTOR_PER_MINUTE=1000
ENV

compose() {
  docker compose --env-file "${ENV_FILE}" -f docker-compose.yml -f docker-compose.smoke.yml "$@"
}

write_smoke_report() {
  if [[ -z "${REPORT_PATH}" ]]; then
    return 0
  fi
  mkdir -p "$(dirname "${REPORT_PATH}")"
  jq -n \
    --arg generated_at "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" \
    --arg mode "${SMOKE_MODE}" \
    --arg events "${total_events:-}" \
    --arg deliveries "${total_deliveries:-}" \
    --arg dlq_depth_value "${dlq_depth:-}" \
    --arg success_delivery_id "${success_delivery:-}" \
    --arg flaky_delivery_id "${flaky_delivery:-}" \
    --arg dlq_delivery_id "${dlq_delivery:-}" \
    --arg replay_delivery_id "${replay_delivery:-}" \
    --arg endpoint_test_delivery_id "${endpoint_test_delivery:-}" \
    --arg replay_bulk_queued_value "${replay_bulk_queued_count:-}" \
    --arg fanout_delivery_id "${fanout_delivery:-}" \
    --arg replay_fanout_delivery_id "${replay_fanout_delivery:-}" \
    --arg mixed_fanout_delivery_id "${mixed_fanout_delivery:-}" \
    '
      def to_num_or_null:
        if . == "" or . == "n/a" then null else (try tonumber catch null) end;
      {
        generated_at: $generated_at,
        mode: $mode,
        totals: {
          events: ($events | to_num_or_null),
          deliveries: ($deliveries | to_num_or_null),
          dlq_depth: ($dlq_depth_value | to_num_or_null)
        },
        ids: {
          success_delivery: ($success_delivery_id | select(. != "")),
          flaky_delivery: ($flaky_delivery_id | select(. != "")),
          dlq_delivery: ($dlq_delivery_id | select(. != "")),
          replay_delivery: ($replay_delivery_id | select(. != "")),
          endpoint_test_delivery: ($endpoint_test_delivery_id | select(. != "" and . != "n/a")),
          fanout_delivery: ($fanout_delivery_id | select(. != "" and . != "n/a")),
          replay_fanout_delivery: ($replay_fanout_delivery_id | select(. != "" and . != "n/a")),
          mixed_fanout_delivery: ($mixed_fanout_delivery_id | select(. != "" and . != "n/a"))
        },
        metrics: {
          replay_bulk_queued: ($replay_bulk_queued_value | to_num_or_null)
        }
      }
    ' > "${REPORT_PATH}"
  echo "[smoke] report written to ${REPORT_PATH}"
}

write_smoke_summary() {
  if [[ -z "${GITHUB_STEP_SUMMARY:-}" ]]; then
    return 0
  fi
  {
    echo "### HookGuard Compose Smoke (${SMOKE_MODE})"
    echo
    echo "- events: ${total_events}"
    echo "- deliveries: ${total_deliveries}"
    echo "- dlq_depth: ${dlq_depth}"
    echo "- success_delivery: ${success_delivery}"
    echo "- flaky_delivery: ${flaky_delivery}"
    echo "- dlq_delivery: ${dlq_delivery}"
    echo "- replay_delivery: ${replay_delivery}"
    if [[ -n "${endpoint_test_delivery:-}" ]]; then
      echo "- endpoint_test_delivery: ${endpoint_test_delivery}"
    fi
    if [[ -n "${fanout_delivery:-}" ]]; then
      echo "- fanout_delivery: ${fanout_delivery}"
    fi
    if [[ -n "${replay_fanout_delivery:-}" ]]; then
      echo "- replay_fanout_delivery: ${replay_fanout_delivery}"
    fi
    if [[ -n "${mixed_fanout_delivery:-}" ]]; then
      echo "- mixed_fanout_delivery: ${mixed_fanout_delivery}"
    fi
    if [[ -n "${REPORT_PATH}" ]]; then
      echo "- report_path: \`${REPORT_PATH}\`"
    fi
  } >> "${GITHUB_STEP_SUMMARY}"
}

wait_http() {
  local name="$1"
  local url="$2"
  local timeout_sec="$3"
  local started_at now
  started_at="$(date +%s)"
  while true; do
    if curl -fsS "${url}" >/dev/null 2>&1; then
      echo "[smoke] ${name} is ready"
      return 0
    fi
    now="$(date +%s)"
    if (( now - started_at >= timeout_sec )); then
      echo "[smoke] timeout waiting for ${name} at ${url}" >&2
      compose ps >&2 || true
      return 1
    fi
    sleep 1
  done
}

psql_query() {
  local sql="$1"
  compose exec -T postgres psql -U hookguard -d hookguard -Atqc "${sql}"
}

wait_delivery() {
  local delivery_id="$1"
  local expected_status="$2"
  local timeout_sec="$3"
  local started_at now row
  started_at="$(date +%s)"
  while true; do
    row="$(psql_query "SELECT status || '|' || COALESCE(response_status_code::text,'') || '|' || retry_count || '|' || COALESCE(is_manual::text,'false') FROM deliveries WHERE id='${delivery_id}' LIMIT 1;")"
    if [[ -n "${row}" ]]; then
      IFS='|' read -r status code retry_count is_manual <<<"${row}"
      if [[ "${status}" == "${expected_status}" ]]; then
        echo "${status}|${code}|${retry_count}|${is_manual}"
        return 0
      fi
    fi
    now="$(date +%s)"
    if (( now - started_at >= timeout_sec )); then
      echo "[smoke] timeout waiting delivery ${delivery_id} status=${expected_status} (last=${row:-<none>})" >&2
      return 1
    fi
    sleep 1
  done
}

create_endpoint() {
  local target_url="$1"
  shift || true
  local payload response
  if (( $# > 0 )); then
    payload="$(jq -cn --arg target_url "${target_url}" --args "$@" '{target_url:$target_url, fanout_target_urls:$ARGS.positional}')"
  else
    payload="$(jq -cn --arg target_url "${target_url}" '{target_url:$target_url}')"
  fi

  response="$(curl -fsS \
    -H "Authorization: Bearer ${API_KEY}" \
    -H 'Content-Type: application/json' \
    -X POST \
    -d "${payload}" \
    http://localhost:3000/api/endpoints)"
  local id slug
  id="$(jq -r '.id // empty' <<<"${response}")"
  slug="$(jq -r '.slug // empty' <<<"${response}")"
  if [[ -z "${id}" || -z "${slug}" ]]; then
    echo "[smoke] failed to create endpoint for ${target_url}: ${response}" >&2
    return 1
  fi
  echo "${id}|${slug}"
}

wait_event_fanout_success() {
  local source_delivery_id="$1"
  local expected_count="$2"
  local timeout_sec="$3"

  local started_at now event_id row total success with_target_url with_target_id distinct_target_urls
  started_at="$(date +%s)"
  while true; do
    event_id="$(psql_query "SELECT event_id::text FROM deliveries WHERE id='${source_delivery_id}' LIMIT 1;")"
    if [[ -n "${event_id}" ]]; then
      row="$(psql_query "SELECT COUNT(*)::text || '|' || COUNT(*) FILTER (WHERE status='SUCCESS' AND response_status_code=200)::text || '|' || COUNT(*) FILTER (WHERE COALESCE(target_url,'') <> '')::text || '|' || COUNT(*) FILTER (WHERE target_id IS NOT NULL)::text || '|' || COUNT(DISTINCT COALESCE(target_url,''))::text FROM deliveries WHERE event_id='${event_id}'::uuid;")"
      if [[ -n "${row}" ]]; then
        IFS='|' read -r total success with_target_url with_target_id distinct_target_urls <<<"${row}"
        if (( total >= expected_count )) && (( success >= expected_count )) && (( with_target_url >= expected_count )) && (( distinct_target_urls >= expected_count )) && (( with_target_id >= expected_count - 1 )); then
          echo "${row}"
          return 0
        fi
      fi
    fi

    now="$(date +%s)"
    if (( now - started_at >= timeout_sec )); then
      echo "[smoke] timeout waiting fanout event delivery completion for ${source_delivery_id} (last=${row:-<none>})" >&2
      return 1
    fi
    sleep 1
  done
}

wait_event_fanout_outcome() {
  local source_delivery_id="$1"
  local expected_count="$2"
  local expected_success="$3"
  local expected_failed="$4"
  local timeout_sec="$5"

  local started_at now event_id row total success failed active
  started_at="$(date +%s)"
  while true; do
    event_id="$(psql_query "SELECT event_id::text FROM deliveries WHERE id='${source_delivery_id}' LIMIT 1;")"
    if [[ -n "${event_id}" ]]; then
      row="$(psql_query "SELECT COUNT(*)::text || '|' || COUNT(*) FILTER (WHERE status='SUCCESS')::text || '|' || COUNT(*) FILTER (WHERE status='FAILED')::text || '|' || COUNT(*) FILTER (WHERE status IN ('PENDING','PENDING_RETRY','RETRY_IN_PROGRESS'))::text FROM deliveries WHERE event_id='${event_id}'::uuid;")"
      if [[ -n "${row}" ]]; then
        IFS='|' read -r total success failed active <<<"${row}"
        if (( total >= expected_count )) && (( success >= expected_success )) && (( failed >= expected_failed )) && (( active == 0 )); then
          echo "${row}"
          return 0
        fi
      fi
    fi

    now="$(date +%s)"
    if (( now - started_at >= timeout_sec )); then
      echo "[smoke] timeout waiting mixed fanout outcome for ${source_delivery_id} (last=${row:-<none>})" >&2
      return 1
    fi
    sleep 1
  done
}

wait_fanout_manual_replay() {
  local replay_delivery_id="$1"
  local expected_count="$2"
  local timeout_sec="$3"

  local started_at now row total success with_target_id distinct_target_urls
  started_at="$(date +%s)"
  while true; do
    row="$(psql_query "WITH root AS (SELECT event_id, created_at FROM deliveries WHERE id='${replay_delivery_id}' LIMIT 1)
      SELECT
        (SELECT COUNT(*) FROM deliveries d, root r WHERE d.event_id = r.event_id AND d.is_manual = TRUE AND d.created_at >= r.created_at)::text || '|' ||
        (SELECT COUNT(*) FROM deliveries d, root r WHERE d.event_id = r.event_id AND d.is_manual = TRUE AND d.created_at >= r.created_at AND d.status = 'SUCCESS' AND d.response_status_code = 200)::text || '|' ||
        (SELECT COUNT(*) FROM deliveries d, root r WHERE d.event_id = r.event_id AND d.is_manual = TRUE AND d.created_at >= r.created_at AND d.target_id IS NOT NULL)::text || '|' ||
        (SELECT COUNT(DISTINCT COALESCE(d.target_url, '')) FROM deliveries d, root r WHERE d.event_id = r.event_id AND d.is_manual = TRUE AND d.created_at >= r.created_at)::text;
    ")"
    if [[ -n "${row}" ]]; then
      IFS='|' read -r total success with_target_id distinct_target_urls <<<"${row}"
      if (( total >= expected_count )) && (( success >= expected_count )) && (( with_target_id >= expected_count - 1 )) && (( distinct_target_urls >= expected_count )); then
        echo "${row}"
        return 0
      fi
    fi

    now="$(date +%s)"
    if (( now - started_at >= timeout_sec )); then
      echo "[smoke] timeout waiting fanout manual replay completion for ${replay_delivery_id} (last=${row:-<none>})" >&2
      return 1
    fi
    sleep 1
  done
}

ingest_event() {
  local slug="$1"
  local payload="$2"
  local response
  response="$(curl -fsS \
    -H 'Content-Type: application/json' \
    -X POST \
    -d "${payload}" \
    "http://localhost:8080/i/${slug}")"
  local delivery_id
  delivery_id="$(jq -r '.delivery_id // empty' <<<"${response}")"
  if [[ -z "${delivery_id}" ]]; then
    echo "[smoke] ingest failed for slug=${slug}: ${response}" >&2
    return 1
  fi
  echo "${delivery_id}"
}

echo "[smoke] starting compose stack"
compose up -d --build --remove-orphans

wait_http "mock-target" "http://localhost:18080/healthz" 120
wait_http "ingress" "http://localhost:8080/readyz" 180
wait_http "management" "http://localhost:3000/api/readyz" 180

# Scenario 1: ingest -> successful delivery.
success_endpoint="$(create_endpoint 'http://mock-target:18080/success')"
IFS='|' read -r success_endpoint_id success_slug <<<"${success_endpoint}"
success_delivery="$(ingest_event "${success_slug}" '{"scenario":"success"}')"
success_row="$(wait_delivery "${success_delivery}" "SUCCESS" 120)"
IFS='|' read -r _ success_code success_retry _ <<<"${success_row}"
if [[ "${success_code}" != "200" || "${success_retry}" != "0" ]]; then
  echo "[smoke] unexpected success delivery row: ${success_row}" >&2
  exit 1
fi

# Scenario 2: retry path (503 -> 200).
flaky_endpoint="$(create_endpoint 'http://mock-target:18080/flaky?key=retry-smoke&fail_count=1')"
IFS='|' read -r _ flaky_slug <<<"${flaky_endpoint}"
flaky_delivery="$(ingest_event "${flaky_slug}" '{"scenario":"retry"}')"
flaky_row="$(wait_delivery "${flaky_delivery}" "SUCCESS" 180)"
IFS='|' read -r _ flaky_code flaky_retry _ <<<"${flaky_row}"
if [[ "${flaky_code}" != "200" ]]; then
  echo "[smoke] expected retry flow to end with 200, got ${flaky_row}" >&2
  exit 1
fi
if (( flaky_retry < 1 )); then
  echo "[smoke] expected retry_count >= 1 for flaky scenario, got ${flaky_row}" >&2
  exit 1
fi

# Scenario 3: DLQ path (persistent 4xx + max retries exceeded).
dlq_endpoint="$(create_endpoint 'http://mock-target:18080/always-400')"
IFS='|' read -r dlq_endpoint_id dlq_slug <<<"${dlq_endpoint}"
dlq_delivery="$(ingest_event "${dlq_slug}" '{"scenario":"dlq"}')"
dlq_row="$(wait_delivery "${dlq_delivery}" "FAILED" 240)"
if ! compose exec -T redis redis-cli XRANGE events_dlq - + COUNT 5000 | tr -d '\r' | grep -q "${dlq_delivery}"; then
  echo "[smoke] expected delivery ${dlq_delivery} in DLQ stream" >&2
  exit 1
fi

# Scenario 4: replay via queue -> successful manual delivery.
replay_body_file="$(mktemp -t hookguard-replay-body.XXXXXX)"
replay_status="$(curl -sS -o "${replay_body_file}" -w '%{http_code}' \
  -H "Authorization: Bearer ${API_KEY}" \
  -X POST \
  "http://localhost:3000/api/v1/deliveries/${success_delivery}/replay")"
if [[ "${replay_status}" != "202" ]]; then
  echo "[smoke] replay request failed with status ${replay_status}: $(cat "${replay_body_file}")" >&2
  rm -f "${replay_body_file}"
  exit 1
fi
replay_delivery="$(jq -r '.delivery_id // empty' < "${replay_body_file}")"
rm -f "${replay_body_file}"
if [[ -z "${replay_delivery}" ]]; then
  echo "[smoke] replay response missing delivery_id" >&2
  exit 1
fi
replay_row="$(wait_delivery "${replay_delivery}" "SUCCESS" 180)"
IFS='|' read -r _ replay_code _ replay_manual <<<"${replay_row}"
if [[ "${replay_code}" != "200" || "${replay_manual}" != "true" ]]; then
  echo "[smoke] expected replay delivery to be SUCCESS/200/manual=true, got ${replay_row}" >&2
  exit 1
fi

endpoint_test_delivery=""
replay_bulk_queued_count=0
if [[ "${SMOKE_MODE}" == "extended" ]]; then
  # Scenario 5: endpoint test-delivery API queues synthetic event through normal pipeline.
  endpoint_test_body_file="$(mktemp -t hookguard-endpoint-test-body.XXXXXX)"
  endpoint_test_status="$(curl -sS -o "${endpoint_test_body_file}" -w '%{http_code}' \
    -H "Authorization: Bearer ${API_KEY}" \
    -H 'Content-Type: application/json' \
    -X POST \
    -d '{"http_method":"PUT","payload":{"scenario":"endpoint-test","source":"compose-smoke"}}' \
    "http://localhost:3000/api/endpoints/${success_endpoint_id}/test-delivery")"
  if [[ "${endpoint_test_status}" != "202" ]]; then
    echo "[smoke] endpoint test-delivery request failed with status ${endpoint_test_status}: $(cat "${endpoint_test_body_file}")" >&2
    rm -f "${endpoint_test_body_file}"
    exit 1
  fi
  endpoint_test_delivery="$(jq -r '.delivery_id // empty' < "${endpoint_test_body_file}")"
  rm -f "${endpoint_test_body_file}"
  if [[ -z "${endpoint_test_delivery}" ]]; then
    echo "[smoke] endpoint test-delivery response missing delivery_id" >&2
    exit 1
  fi
  endpoint_test_row="$(wait_delivery "${endpoint_test_delivery}" "SUCCESS" 180)"
  IFS='|' read -r _ endpoint_test_code endpoint_test_retry endpoint_test_manual <<<"${endpoint_test_row}"
  if [[ "${endpoint_test_code}" != "200" || "${endpoint_test_retry}" != "0" || "${endpoint_test_manual}" != "true" ]]; then
    echo "[smoke] expected endpoint test-delivery to be SUCCESS/200/retry=0/manual=true, got ${endpoint_test_row}" >&2
    exit 1
  fi
  endpoint_test_method="$(psql_query "SELECT e.http_method FROM deliveries d JOIN events e ON e.id = d.event_id WHERE d.id='${endpoint_test_delivery}' LIMIT 1;")"
  if [[ "${endpoint_test_method}" != "PUT" ]]; then
    echo "[smoke] expected endpoint test event method=PUT, got ${endpoint_test_method:-<none>}" >&2
    exit 1
  fi

  # Scenario 6: bulk replay API queues and delivers multiple replays in one request.
  replay_bulk_body_file="$(mktemp -t hookguard-replay-bulk-body.XXXXXX)"
  replay_bulk_status="$(curl -sS -o "${replay_bulk_body_file}" -w '%{http_code}' \
    -H "Authorization: Bearer ${API_KEY}" \
    -H 'Content-Type: application/json' \
    -X POST \
    -d "{\"delivery_ids\":[\"${success_delivery}\",\"${endpoint_test_delivery}\"]}" \
    "http://localhost:3000/api/v1/deliveries/replay-bulk")"
  if [[ "${replay_bulk_status}" != "202" && "${replay_bulk_status}" != "207" ]]; then
    echo "[smoke] replay-bulk request failed with status ${replay_bulk_status}: $(cat "${replay_bulk_body_file}")" >&2
    rm -f "${replay_bulk_body_file}"
    exit 1
  fi
  replay_bulk_queued_count="$(jq -r '.queued_count // -1' < "${replay_bulk_body_file}")"
  replay_bulk_failed_count="$(jq -r '.failed_count // -1' < "${replay_bulk_body_file}")"
  if (( replay_bulk_queued_count < 2 )); then
    echo "[smoke] replay-bulk expected queued_count >= 2, got queued=${replay_bulk_queued_count} failed=${replay_bulk_failed_count}: $(cat "${replay_bulk_body_file}")" >&2
    rm -f "${replay_bulk_body_file}"
    exit 1
  fi
  mapfile -t replay_bulk_delivery_ids < <(jq -r '.results[] | select(.status == 202 and (.replay_delivery_id // "") != "") | .replay_delivery_id' < "${replay_bulk_body_file}")
  rm -f "${replay_bulk_body_file}"
  if (( ${#replay_bulk_delivery_ids[@]} < 2 )); then
    echo "[smoke] replay-bulk response missing replay delivery IDs" >&2
    exit 1
  fi
  for replay_bulk_delivery_id in "${replay_bulk_delivery_ids[@]}"; do
    replay_bulk_row="$(wait_delivery "${replay_bulk_delivery_id}" "SUCCESS" 180)"
    IFS='|' read -r _ replay_bulk_code _ replay_bulk_manual <<<"${replay_bulk_row}"
    if [[ "${replay_bulk_code}" != "200" || "${replay_bulk_manual}" != "true" ]]; then
      echo "[smoke] expected replay-bulk delivery to be SUCCESS/200/manual=true, got ${replay_bulk_row}" >&2
      exit 1
    fi
  done

  # Scenario 7: endpoint events API server-side status filters (delivery_summary-based).
  failed_events_body_file="$(mktemp -t hookguard-events-failed.XXXXXX)"
  failed_events_status="$(curl -sS -o "${failed_events_body_file}" -w '%{http_code}' \
    -H "Authorization: Bearer ${API_KEY}" \
    "http://localhost:3000/api/endpoints/${dlq_endpoint_id}/events?limit=20&status=failed")"
  if [[ "${failed_events_status}" != "200" ]]; then
    echo "[smoke] endpoint events failed-filter request returned ${failed_events_status}: $(cat "${failed_events_body_file}")" >&2
    rm -f "${failed_events_body_file}"
    exit 1
  fi
  failed_events_count="$(jq -r '.items | length' < "${failed_events_body_file}")"
  if (( failed_events_count < 1 )); then
    echo "[smoke] endpoint events failed-filter returned no items for DLQ endpoint" >&2
    rm -f "${failed_events_body_file}"
    exit 1
  fi
  if ! jq -e '.items[] | (.delivery_summary.failed // 0) > 0' < "${failed_events_body_file}" >/dev/null; then
    echo "[smoke] endpoint events failed-filter response does not contain failed delivery summary entries" >&2
    rm -f "${failed_events_body_file}"
    exit 1
  fi
  rm -f "${failed_events_body_file}"

  manual_events_body_file="$(mktemp -t hookguard-events-manual.XXXXXX)"
  manual_events_status="$(curl -sS -o "${manual_events_body_file}" -w '%{http_code}' \
    -H "Authorization: Bearer ${API_KEY}" \
    "http://localhost:3000/api/endpoints/${success_endpoint_id}/events?limit=20&status=manual")"
  if [[ "${manual_events_status}" != "200" ]]; then
    echo "[smoke] endpoint events manual-filter request returned ${manual_events_status}: $(cat "${manual_events_body_file}")" >&2
    rm -f "${manual_events_body_file}"
    exit 1
  fi
  manual_events_count="$(jq -r '.items | length' < "${manual_events_body_file}")"
  if (( manual_events_count < 1 )); then
    echo "[smoke] endpoint events manual-filter returned no items for replayed endpoint" >&2
    rm -f "${manual_events_body_file}"
    exit 1
  fi
  if ! jq -e '.items[] | (.delivery_summary.manual // 0) > 0' < "${manual_events_body_file}" >/dev/null; then
    echo "[smoke] endpoint events manual-filter response does not contain manual delivery summary entries" >&2
    rm -f "${manual_events_body_file}"
    exit 1
  fi
  rm -f "${manual_events_body_file}"

  invalid_status_events_body_file="$(mktemp -t hookguard-events-invalid-status.XXXXXX)"
  invalid_status_events_status="$(curl -sS -o "${invalid_status_events_body_file}" -w '%{http_code}' \
    -H "Authorization: Bearer ${API_KEY}" \
    "http://localhost:3000/api/endpoints/${success_endpoint_id}/events?limit=20&status=bogus")"
  if [[ "${invalid_status_events_status}" != "400" ]]; then
    echo "[smoke] endpoint events invalid status expected 400, got ${invalid_status_events_status}: $(cat "${invalid_status_events_body_file}")" >&2
    rm -f "${invalid_status_events_body_file}"
    exit 1
  fi
  rm -f "${invalid_status_events_body_file}"

  # Scenario 8: fanout endpoint emits independent successful deliveries per target.
  fanout_endpoint="$(create_endpoint \
    'http://mock-target:18080/success?target=primary' \
    'http://mock-target:18080/success?target=secondary-1' \
    'http://mock-target:18080/success?target=secondary-2')"
  IFS='|' read -r fanout_endpoint_id fanout_slug <<<"${fanout_endpoint}"
  fanout_delivery="$(ingest_event "${fanout_slug}" '{"scenario":"fanout-extended"}')"
  fanout_primary_row="$(wait_delivery "${fanout_delivery}" "SUCCESS" 180)"
  IFS='|' read -r _ fanout_primary_code _ _ <<<"${fanout_primary_row}"
  if [[ "${fanout_primary_code}" != "200" ]]; then
    echo "[smoke] expected primary fanout delivery to be SUCCESS/200, got ${fanout_primary_row}" >&2
    exit 1
  fi

  fanout_summary_row="$(wait_event_fanout_success "${fanout_delivery}" 3 180)"
  IFS='|' read -r fanout_total fanout_success fanout_with_target_url fanout_with_target_id fanout_distinct_target_urls <<<"${fanout_summary_row}"
  if (( fanout_total < 3 )) || (( fanout_success < 3 )) || (( fanout_with_target_url < 3 )) || (( fanout_with_target_id < 2 )) || (( fanout_distinct_target_urls < 3 )); then
    echo "[smoke] fanout summary expectations failed: total=${fanout_total} success=${fanout_success} with_target_url=${fanout_with_target_url} with_target_id=${fanout_with_target_id} distinct_target_urls=${fanout_distinct_target_urls}" >&2
    exit 1
  fi

  # Scenario 9: replay fanout event keeps manual multi-target behavior.
  replay_fanout_body_file="$(mktemp -t hookguard-replay-fanout-body.XXXXXX)"
  replay_fanout_status="$(curl -sS -o "${replay_fanout_body_file}" -w '%{http_code}' \
    -H "Authorization: Bearer ${API_KEY}" \
    -X POST \
    "http://localhost:3000/api/v1/deliveries/${fanout_delivery}/replay")"
  if [[ "${replay_fanout_status}" != "202" ]]; then
    echo "[smoke] fanout replay request failed with status ${replay_fanout_status}: $(cat "${replay_fanout_body_file}")" >&2
    rm -f "${replay_fanout_body_file}"
    exit 1
  fi
  replay_fanout_delivery="$(jq -r '.delivery_id // empty' < "${replay_fanout_body_file}")"
  rm -f "${replay_fanout_body_file}"
  if [[ -z "${replay_fanout_delivery}" ]]; then
    echo "[smoke] fanout replay response missing delivery_id" >&2
    exit 1
  fi
  replay_fanout_primary_row="$(wait_delivery "${replay_fanout_delivery}" "SUCCESS" 180)"
  IFS='|' read -r _ replay_fanout_code _ replay_fanout_manual <<<"${replay_fanout_primary_row}"
  if [[ "${replay_fanout_code}" != "200" || "${replay_fanout_manual}" != "true" ]]; then
    echo "[smoke] expected fanout replay root delivery to be SUCCESS/200/manual=true, got ${replay_fanout_primary_row}" >&2
    exit 1
  fi
  replay_fanout_summary_row="$(wait_fanout_manual_replay "${replay_fanout_delivery}" 3 180)"
  IFS='|' read -r replay_fanout_total replay_fanout_success replay_fanout_with_target_id replay_fanout_distinct_target_urls <<<"${replay_fanout_summary_row}"
  if (( replay_fanout_total < 3 )) || (( replay_fanout_success < 3 )) || (( replay_fanout_with_target_id < 2 )) || (( replay_fanout_distinct_target_urls < 3 )); then
    echo "[smoke] fanout replay summary expectations failed: total=${replay_fanout_total} success=${replay_fanout_success} with_target_id=${replay_fanout_with_target_id} distinct_target_urls=${replay_fanout_distinct_target_urls}" >&2
    exit 1
  fi

  # Scenario 10: mixed fanout outcomes (success + retry-success + terminal-fail).
  mixed_fanout_endpoint="$(create_endpoint \
    'http://mock-target:18080/success?target=mixed-primary' \
    'http://mock-target:18080/flaky?key=fanout-mixed&fail_count=1' \
    'http://mock-target:18080/always-400?target=mixed-fail')"
  IFS='|' read -r _ mixed_fanout_slug <<<"${mixed_fanout_endpoint}"
  mixed_fanout_delivery="$(ingest_event "${mixed_fanout_slug}" '{"scenario":"fanout-mixed"}')"
  mixed_summary_row="$(wait_event_fanout_outcome "${mixed_fanout_delivery}" 3 2 1 240)"
  IFS='|' read -r mixed_total mixed_success mixed_failed mixed_active <<<"${mixed_summary_row}"
  if (( mixed_total < 3 )) || (( mixed_success < 2 )) || (( mixed_failed < 1 )) || (( mixed_active != 0 )); then
    echo "[smoke] mixed fanout outcome expectations failed: total=${mixed_total} success=${mixed_success} failed=${mixed_failed} active=${mixed_active}" >&2
    exit 1
  fi

  mixed_flaky_retry="$(psql_query "SELECT COALESCE(MAX(retry_count),0) FROM deliveries WHERE event_id=(SELECT event_id FROM deliveries WHERE id='${mixed_fanout_delivery}' LIMIT 1) AND target_url LIKE '%/flaky%';")"
  if [[ -z "${mixed_flaky_retry}" ]] || (( mixed_flaky_retry < 1 )); then
    echo "[smoke] expected mixed fanout flaky target to retry at least once, got ${mixed_flaky_retry:-<none>}" >&2
    exit 1
  fi

  mixed_failed_delivery_id="$(psql_query "SELECT id::text FROM deliveries WHERE event_id=(SELECT event_id FROM deliveries WHERE id='${mixed_fanout_delivery}' LIMIT 1) AND status='FAILED' ORDER BY created_at DESC LIMIT 1;")"
  if [[ -z "${mixed_failed_delivery_id}" ]]; then
    echo "[smoke] expected mixed fanout failed delivery id" >&2
    exit 1
  fi
  if ! compose exec -T redis redis-cli XRANGE events_dlq - + COUNT 5000 | tr -d '\r' | grep -q "${mixed_failed_delivery_id}"; then
    echo "[smoke] expected mixed fanout failed delivery ${mixed_failed_delivery_id} in DLQ stream" >&2
    exit 1
  fi
fi

total_events="$(psql_query "SELECT COUNT(*) FROM events;")"
total_deliveries="$(psql_query "SELECT COUNT(*) FROM deliveries;")"
dlq_depth="$(compose exec -T redis redis-cli XLEN events_dlq | tr -d '\r')"

echo "[smoke] PASS"
echo "[smoke] mode=${SMOKE_MODE} events=${total_events} deliveries=${total_deliveries} dlq_depth=${dlq_depth}"
echo "[smoke] success_delivery=${success_delivery} flaky_delivery=${flaky_delivery} dlq_delivery=${dlq_delivery} replay_delivery=${replay_delivery} endpoint_test_delivery=${endpoint_test_delivery:-n/a} replay_bulk_queued=${replay_bulk_queued_count} fanout_delivery=${fanout_delivery:-n/a} replay_fanout_delivery=${replay_fanout_delivery:-n/a} mixed_fanout_delivery=${mixed_fanout_delivery:-n/a}"
write_smoke_report
write_smoke_summary
