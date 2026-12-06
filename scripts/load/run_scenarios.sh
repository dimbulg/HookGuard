#!/usr/bin/env bash
set -euo pipefail

MANAGEMENT_URL="${MANAGEMENT_URL:-http://localhost:3000}"
INGRESS_URL="${INGRESS_URL:-http://localhost:8080}"
FORWARDER_METRICS_URL="${FORWARDER_METRICS_URL:-http://localhost:9090/metrics}"
API_KEY="${HOOKGUARD_API_KEY:-${API_KEY:-}}"
REPORT_PATH="${REPORT_PATH:-docs/LOAD_BASELINE_REPORT.md}"
RESULTS_PATH="${RESULTS_PATH:-docs/load-results.json}"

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

WORKDIR="$(mktemp -d -t hookguard-load.XXXXXX)"
cleanup() {
  rm -rf "${WORKDIR}" >/dev/null 2>&1 || true
}
trap cleanup EXIT

SCENARIO_JSON_FILE="${WORKDIR}/scenario-results.jsonl"
: >"${SCENARIO_JSON_FILE}"

small_payload="${WORKDIR}/payload-small.json"
medium_payload="${WORKDIR}/payload-medium.json"
large_payload="${WORKDIR}/payload-large.json"

make_payload() {
  local body_bytes="$1"
  local out="$2"
  {
    printf '{"event":"load","payload":"'
    head -c "${body_bytes}" </dev/zero | tr '\0' 'a'
    printf '"}'
  } >"${out}"
}

make_payload 256 "${small_payload}"
make_payload 4096 "${medium_payload}"
make_payload 1048576 "${large_payload}"

auth_header=("Authorization: Bearer ${API_KEY}")
json_header=("Content-Type: application/json")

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
    -H "${auth_header[0]}" \
    -H "${json_header[0]}" \
    -X POST \
    -d "${payload}" \
    "${MANAGEMENT_URL}/api/endpoints")"

  local endpoint_id slug
  endpoint_id="$(jq -r '.id // empty' <<<"${response}")"
  slug="$(jq -r '.slug // empty' <<<"${response}")"
  if [[ -z "${endpoint_id}" || -z "${slug}" ]]; then
    echo "failed to create endpoint for ${target_url}: ${response}" >&2
    return 1
  fi
  printf '%s|%s\n' "${endpoint_id}" "${slug}"
}

pick_payload_file() {
  local mode="$1"
  local seq="$2"
  case "${mode}" in
    small)
      echo "${small_payload}"
      ;;
    medium)
      echo "${medium_payload}"
      ;;
    large)
      echo "${large_payload}"
      ;;
    mixed)
      case $((seq % 3)) in
        0) echo "${small_payload}" ;;
        1) echo "${medium_payload}" ;;
        *) echo "${large_payload}" ;;
      esac
      ;;
    *)
      echo "${small_payload}"
      ;;
  esac
}

metric_value() {
  local metric_name="$1"
  local value
  value="$(curl -fsS "${FORWARDER_METRICS_URL}" 2>/dev/null | awk -v m="${metric_name}" '$1 == m {print $2; exit}')"
  if [[ -z "${value}" ]]; then
    value="n/a"
  fi
  echo "${value}"
}

scenario_queue_snapshot() {
  local lag pending retry_depth dlq_depth
  lag="$(metric_value hookguard_forwarder_group_lag)"
  pending="$(metric_value hookguard_forwarder_group_pending)"
  retry_depth="$(metric_value hookguard_forwarder_retry_queue_depth)"
  dlq_depth="$(metric_value hookguard_forwarder_dlq_depth)"
  printf '%s|%s|%s|%s\n' "${lag}" "${pending}" "${retry_depth}" "${dlq_depth}"
}

latency_stats() {
  local source_file="$1"
  local sorted_file="${WORKDIR}/latency-sorted.$(basename "${source_file}")"
  awk '{print $2}' "${source_file}" | grep -E '^[0-9]+(\.[0-9]+)?$' | sort -n >"${sorted_file}" || true

  local count
  count="$(wc -l < "${sorted_file}" | tr -d ' ')"
  if [[ "${count}" == "0" ]]; then
    echo "n/a|n/a|n/a|n/a"
    return 0
  fi

  local avg p50 p95 p99
  avg="$(awk '{sum += $1} END {printf "%.4f", sum/NR}' "${sorted_file}")"

  pct_pick() {
    local pct="$1"
    local idx
    idx="$(awk -v n="${count}" -v p="${pct}" 'BEGIN {i = int((p/100)*(n-1))+1; if (i < 1) i = 1; if (i > n) i = n; print i}')"
    sed -n "${idx}p" "${sorted_file}"
  }

  p50="$(pct_pick 50)"
  p95="$(pct_pick 95)"
  p99="$(pct_pick 99)"
  printf '%s|%s|%s|%s\n' "${avg}" "${p50}" "${p95}" "${p99}"
}

run_ingress_load() {
  local slug="$1"
  local count="$2"
  local concurrency="$3"
  local payload_mode="$4"
  local out_file="$5"

  : >"${out_file}"
  local active=0
  local i
  for ((i = 1; i <= count; i++)); do
    (
      local payload_file code time_total
      payload_file="$(pick_payload_file "${payload_mode}" "${i}")"
      read -r code time_total < <(
        curl -sS -o /dev/null -w '%{http_code} %{time_total}' \
          -H "${json_header[0]}" \
          --data-binary "@${payload_file}" \
          "${INGRESS_URL}/i/${slug}"
      )
      printf '%s %s\n' "${code}" "${time_total}" >>"${out_file}"
    ) &
    active=$((active + 1))
    if ((active >= concurrency)); then
      wait -n
      active=$((active - 1))
    fi
  done
  wait
}

run_replay_load() {
  local delivery_id="$1"
  local count="$2"
  local concurrency="$3"
  local out_file="$4"

  : >"${out_file}"
  local active=0
  local i
  for ((i = 1; i <= count; i++)); do
    (
      local code time_total
      read -r code time_total < <(
        curl -sS -o /dev/null -w '%{http_code} %{time_total}' \
          -H "${auth_header[0]}" \
          -X POST \
          "${MANAGEMENT_URL}/api/v1/deliveries/${delivery_id}/replay"
      )
      printf '%s %s\n' "${code}" "${time_total}" >>"${out_file}"
    ) &
    active=$((active + 1))
    if ((active >= concurrency)); then
      wait -n
      active=$((active - 1))
    fi
  done
  wait
}

run_endpoint_test_load() {
  local endpoint_id="$1"
  local count="$2"
  local concurrency="$3"
  local out_file="$4"

  : >"${out_file}"
  local active=0
  local i
  for ((i = 1; i <= count; i++)); do
    (
      local code time_total
      read -r code time_total < <(
        curl -sS -o /dev/null -w '%{http_code} %{time_total}' \
          -H "${auth_header[0]}" \
          -H "${json_header[0]}" \
          -X POST \
          -d "{\"http_method\":\"POST\",\"payload\":{\"scenario\":\"endpoint-test\",\"seq\":${i}}}" \
          "${MANAGEMENT_URL}/api/endpoints/${endpoint_id}/test-delivery"
      )
      printf '%s %s\n' "${code}" "${time_total}" >>"${out_file}"
    ) &
    active=$((active + 1))
    if ((active >= concurrency)); then
      wait -n
      active=$((active - 1))
    fi
  done
  wait
}

fetch_recent_delivery_ids() {
  local endpoint_id="$1"
  local needed="$2"
  local timeout_sec="$3"

  local started now response event_ids event_id details
  declare -A seen=()
  declare -A emitted=()
  started="$(date +%s)"

  while true; do
    response="$(curl -fsS -H "${auth_header[0]}" "${MANAGEMENT_URL}/api/endpoints/${endpoint_id}/events?limit=100" || true)"
    mapfile -t event_ids < <(jq -r '.items[]?.id // empty' <<<"${response}")

    for event_id in "${event_ids[@]}"; do
      if [[ -z "${event_id}" || -n "${seen[${event_id}]:-}" ]]; then
        continue
      fi
      seen["${event_id}"]=1
      details="$(curl -fsS -H "${auth_header[0]}" "${MANAGEMENT_URL}/api/events/${event_id}/details" || true)"
      mapfile -t delivery_ids < <(jq -r '.deliveries[]?.id // empty' <<<"${details}")
      for delivery_id in "${delivery_ids[@]}"; do
        if [[ -z "${delivery_id}" || -n "${emitted[${delivery_id}]:-}" ]]; then
          continue
        fi
        emitted["${delivery_id}"]=1
        printf '%s\n' "${delivery_id}"
        if (( ${#emitted[@]} >= needed )); then
          return 0
        fi
      done
    done

    now="$(date +%s)"
    if ((now - started >= timeout_sec)); then
      return 1
    fi
    sleep 1
  done
}

run_replay_bulk_load() {
  local delivery_ids_file="$1"
  local request_count="$2"
  local batch_size="$3"
  local concurrency="$4"
  local out_file="$5"

  mapfile -t delivery_ids < "${delivery_ids_file}"
  local id_count="${#delivery_ids[@]}"
  if (( id_count == 0 )); then
    echo "no delivery ids available for replay-bulk load" >&2
    return 1
  fi

  : >"${out_file}"
  local active=0
  local i
  for ((i = 0; i < request_count; i++)); do
    (
      local payload chunk_start j idx id code time_total
      payload='{"delivery_ids":['
      chunk_start=$(( (i * batch_size) % id_count ))
      for ((j = 0; j < batch_size; j++)); do
        idx=$(( (chunk_start + j) % id_count ))
        id="${delivery_ids[$idx]}"
        payload+="\"${id}\","
      done
      payload="${payload%,}]}"

      read -r code time_total < <(
        curl -sS -o /dev/null -w '%{http_code} %{time_total}' \
          -H "${auth_header[0]}" \
          -H "${json_header[0]}" \
          -X POST \
          -d "${payload}" \
          "${MANAGEMENT_URL}/api/v1/deliveries/replay-bulk"
      )
      printf '%s %s\n' "${code}" "${time_total}" >>"${out_file}"
    ) &
    active=$((active + 1))
    if ((active >= concurrency)); then
      wait -n
      active=$((active - 1))
    fi
  done
  wait
}

accepted_ratio() {
  local source_file="$1"
  local ok_count total
  ok_count="$(awk '$1 ~ /^(200|202|207)$/ {count++} END {print count+0}' "${source_file}")"
  total="$(wc -l < "${source_file}" | tr -d ' ')"
  if [[ "${total}" == "0" ]]; then
    echo "0/0"
  else
    echo "${ok_count}/${total}"
  fi
}

parse_ratio() {
  local ratio="$1"
  local ok total
  IFS='/' read -r ok total <<<"${ratio}"
  ok="${ok:-0}"
  total="${total:-0}"
  printf '%s|%s\n' "${ok}" "${total}"
}

ratio_percent() {
  local ratio="$1"
  local ok total
  IFS='|' read -r ok total <<<"$(parse_ratio "${ratio}")"
  awk -v ok="${ok}" -v total="${total}" 'BEGIN { if (total <= 0) { printf "0.0000" } else { printf "%.4f", ok / total } }'
}

scenario_class() {
  local name="$1"
  case "${name}" in
    flaky-downstream|slow-downstream|prolonged-slow-downstream)
      echo "degradation"
      ;;
    *)
      echo "success_like"
      ;;
  esac
}

append_scenario_result() {
  local name="$1"
  local workload="$2"
  local requests="$3"
  local concurrency="$4"
  local ratio="$5"
  local avg="$6"
  local p95="$7"
  local p99="$8"
  local lag="$9"
  local pending="${10}"
  local retry_depth="${11}"
  local dlq_depth="${12}"
  local duration_seconds="${13}"

  local ratio_pct ok total scenario_group
  ratio_pct="$(ratio_percent "${ratio}")"
  IFS='|' read -r ok total <<<"$(parse_ratio "${ratio}")"
  scenario_group="$(scenario_class "${name}")"

  scenario_rows+=("| ${name} | ${workload} | ${requests} | ${concurrency} | ${ratio} | ${avg} | ${p95} | ${p99} | ${lag} | ${pending} | ${retry_depth} | ${dlq_depth} | ${duration_seconds}s |")

  jq -n \
    --arg name "${name}" \
    --arg workload "${workload}" \
    --arg scenario_group "${scenario_group}" \
    --arg requests "${requests}" \
    --arg concurrency "${concurrency}" \
    --arg accepted_ratio "${ratio_pct}" \
    --arg accepted_ok "${ok}" \
    --arg accepted_total "${total}" \
    --arg avg "${avg}" \
    --arg p95 "${p95}" \
    --arg p99 "${p99}" \
    --arg lag "${lag}" \
    --arg pending "${pending}" \
    --arg retry_depth "${retry_depth}" \
    --arg dlq_depth "${dlq_depth}" \
    --arg duration_seconds "${duration_seconds}" \
    '
      def to_num_or_null: if . == "n/a" or . == "" then null else (try tonumber catch null) end;
      {
        scenario: $name,
        workload: $workload,
        group: $scenario_group,
        requests: (try ($requests | tonumber) catch null),
        concurrency: $concurrency,
        accepted: {
          ok: (try ($accepted_ok | tonumber) catch 0),
          total: (try ($accepted_total | tonumber) catch 0),
          ratio: (try ($accepted_ratio | tonumber) catch 0)
        },
        latency_seconds: {
          avg: ($avg | to_num_or_null),
          p95: ($p95 | to_num_or_null),
          p99: ($p99 | to_num_or_null)
        },
        queue_snapshot: {
          lag: ($lag | to_num_or_null),
          pending: ($pending | to_num_or_null),
          retry_depth: ($retry_depth | to_num_or_null),
          dlq_depth: ($dlq_depth | to_num_or_null)
        },
        duration_seconds: (try ($duration_seconds | tonumber) catch null)
      }
    ' >>"${SCENARIO_JSON_FILE}"
}

wait_for_endpoint_delivery() {
  local endpoint_id="$1"
  local timeout_sec="$2"
  local started now response event_id details delivery_id

  started="$(date +%s)"
  while true; do
    response="$(curl -fsS -H "${auth_header[0]}" "${MANAGEMENT_URL}/api/endpoints/${endpoint_id}/events?limit=20" || true)"
    event_id="$(jq -r '.items[0].id // empty' <<<"${response}")"
    if [[ -n "${event_id}" ]]; then
      details="$(curl -fsS -H "${auth_header[0]}" "${MANAGEMENT_URL}/api/events/${event_id}/details" || true)"
      delivery_id="$(jq -r '.deliveries[0].id // empty' <<<"${details}")"
      if [[ -n "${delivery_id}" ]]; then
        echo "${delivery_id}"
        return 0
      fi
    fi

    now="$(date +%s)"
    if ((now - started >= timeout_sec)); then
      echo ""
      return 1
    fi
    sleep 1
  done
}

scenario_rows=()

run_scenario_ingress() {
  local name="$1"
  local slug="$2"
  local count="$3"
  local concurrency="$4"
  local payload_mode="$5"
  local out_file="${WORKDIR}/scenario-${name}.log"

  echo "[load] ${name}: ingress requests=${count}, concurrency=${concurrency}, payload=${payload_mode}"
  local start end duration
  start="$(date +%s)"
  run_ingress_load "${slug}" "${count}" "${concurrency}" "${payload_mode}" "${out_file}"
  end="$(date +%s)"
  duration=$((end - start))

  local ratio stats queue lag pending retry_depth dlq_depth avg p50 p95 p99
  ratio="$(accepted_ratio "${out_file}")"
  stats="$(latency_stats "${out_file}")"
  IFS='|' read -r avg p50 p95 p99 <<<"${stats}"
  queue="$(scenario_queue_snapshot)"
  IFS='|' read -r lag pending retry_depth dlq_depth <<<"${queue}"

  append_scenario_result \
    "${name}" "ingress" "${count}" "${concurrency}" "${ratio}" \
    "${avg}" "${p95}" "${p99}" \
    "${lag}" "${pending}" "${retry_depth}" "${dlq_depth}" "${duration}"
}

run_scenario_replay_plus_ingress() {
  local name="$1"
  local seed_endpoint_slug="$2"
  local seed_endpoint_id="$3"

  local seed_file="${WORKDIR}/scenario-${name}-seed.log"
  run_ingress_load "${seed_endpoint_slug}" 120 30 small "${seed_file}"

  local source_delivery_id
  source_delivery_id="$(wait_for_endpoint_delivery "${seed_endpoint_id}" 90)"
  if [[ -z "${source_delivery_id}" ]]; then
    echo "[load] ${name}: failed to discover delivery id for replay source" >&2
    return 1
  fi

  local replay_file="${WORKDIR}/scenario-${name}-replay.log"
  local ingress_file="${WORKDIR}/scenario-${name}-ingress.log"

  echo "[load] ${name}: running replay storm + parallel ingress"
  local start end duration
  start="$(date +%s)"
  run_replay_load "${source_delivery_id}" 80 20 "${replay_file}" &
  replay_pid=$!
  run_ingress_load "${seed_endpoint_slug}" 120 30 mixed "${ingress_file}" &
  ingress_pid=$!
  wait "${replay_pid}"
  wait "${ingress_pid}"
  end="$(date +%s)"
  duration=$((end - start))

  local combined="${WORKDIR}/scenario-${name}-combined.log"
  cat "${replay_file}" "${ingress_file}" >"${combined}"

  local ratio stats queue lag pending retry_depth dlq_depth avg p95 p99
  ratio="$(accepted_ratio "${combined}")"
  stats="$(latency_stats "${combined}")"
  IFS='|' read -r avg _ p95 p99 <<<"${stats}"
  queue="$(scenario_queue_snapshot)"
  IFS='|' read -r lag pending retry_depth dlq_depth <<<"${queue}"

  append_scenario_result \
    "${name}" "replay+ingress" "200" "replay=20 ingress=30" "${ratio}" \
    "${avg}" "${p95}" "${p99}" \
    "${lag}" "${pending}" "${retry_depth}" "${dlq_depth}" "${duration}"
}

run_scenario_endpoint_test_api() {
  local name="$1"
  local endpoint_id="$2"
  local count="$3"
  local concurrency="$4"
  local out_file="${WORKDIR}/scenario-${name}.log"

  echo "[load] ${name}: endpoint test-delivery requests=${count}, concurrency=${concurrency}"
  local start end duration
  start="$(date +%s)"
  run_endpoint_test_load "${endpoint_id}" "${count}" "${concurrency}" "${out_file}"
  end="$(date +%s)"
  duration=$((end - start))

  local ratio stats queue lag pending retry_depth dlq_depth avg p50 p95 p99
  ratio="$(accepted_ratio "${out_file}")"
  stats="$(latency_stats "${out_file}")"
  IFS='|' read -r avg p50 p95 p99 <<<"${stats}"
  queue="$(scenario_queue_snapshot)"
  IFS='|' read -r lag pending retry_depth dlq_depth <<<"${queue}"

  append_scenario_result \
    "${name}" "endpoint-test-api" "${count}" "${concurrency}" "${ratio}" \
    "${avg}" "${p95}" "${p99}" \
    "${lag}" "${pending}" "${retry_depth}" "${dlq_depth}" "${duration}"
}

run_scenario_replay_bulk_api() {
  local name="$1"
  local endpoint_slug="$2"
  local endpoint_id="$3"
  local out_file="${WORKDIR}/scenario-${name}.log"
  local ids_file="${WORKDIR}/scenario-${name}-delivery-ids.txt"

  run_ingress_load "${endpoint_slug}" 140 28 small "${WORKDIR}/scenario-${name}-seed.log"
  if ! fetch_recent_delivery_ids "${endpoint_id}" 20 120 >"${ids_file}"; then
    echo "[load] ${name}: failed to collect enough delivery IDs for replay-bulk seed" >&2
    return 1
  fi

  echo "[load] ${name}: replay-bulk requests=20, batch_size=5, concurrency=5"
  local start end duration
  start="$(date +%s)"
  run_replay_bulk_load "${ids_file}" 20 5 5 "${out_file}"
  end="$(date +%s)"
  duration=$((end - start))

  local ratio stats queue lag pending retry_depth dlq_depth avg p50 p95 p99
  ratio="$(accepted_ratio "${out_file}")"
  stats="$(latency_stats "${out_file}")"
  IFS='|' read -r avg p50 p95 p99 <<<"${stats}"
  queue="$(scenario_queue_snapshot)"
  IFS='|' read -r lag pending retry_depth dlq_depth <<<"${queue}"

  append_scenario_result \
    "${name}" "replay-bulk-api" "20" "5" "${ratio}" \
    "${avg}" "${p95}" "${p99}" \
    "${lag}" "${pending}" "${retry_depth}" "${dlq_depth}" "${duration}"
}

main() {
  local success_endpoint flaky_endpoint slow_endpoint fanout_endpoint
  success_endpoint="$(create_endpoint 'http://mock-target:18080/success')"
  flaky_endpoint="$(create_endpoint 'http://mock-target:18080/flaky?fail_count=1')"
  slow_endpoint="$(create_endpoint 'http://mock-target:18080/slow?delay_ms=4000')"
  fanout_endpoint="$(create_endpoint \
    'http://mock-target:18080/success?target=primary' \
    'http://mock-target:18080/success?target=secondary-1' \
    'http://mock-target:18080/success?target=secondary-2')"

  local success_id success_slug flaky_slug slow_slug fanout_slug
  IFS='|' read -r success_id success_slug <<<"${success_endpoint}"
  IFS='|' read -r _ flaky_slug <<<"${flaky_endpoint}"
  IFS='|' read -r _ slow_slug <<<"${slow_endpoint}"
  IFS='|' read -r _ fanout_slug <<<"${fanout_endpoint}"

  run_scenario_ingress "burst-mixed" "${success_slug}" 300 60 mixed
  run_scenario_ingress "steady-small" "${success_slug}" 600 20 small
  run_scenario_ingress "flaky-downstream" "${flaky_slug}" 180 30 medium
  run_scenario_ingress "slow-downstream" "${slow_slug}" 80 20 small
  run_scenario_ingress "prolonged-slow-downstream" "${slow_slug}" 240 25 small
  run_scenario_ingress "fanout-burst" "${fanout_slug}" 180 30 medium
  run_scenario_endpoint_test_api "endpoint-test-storm" "${success_id}" 120 20
  run_scenario_replay_bulk_api "bulk-replay-api" "${success_slug}" "${success_id}"
  run_scenario_replay_plus_ingress "mass-replay" "${success_slug}" "${success_id}"
  run_scenario_ingress "large-payload" "${success_slug}" 40 8 large

  mkdir -p "$(dirname "${REPORT_PATH}")"
  {
    echo "# HookGuard Load Baseline Report"
    echo
    echo "Generated: $(date -u '+%Y-%m-%d %H:%M:%S UTC')"
    echo
    echo "## Environment"
    echo
    echo "- Management URL: ${MANAGEMENT_URL}"
    echo "- Ingress URL: ${INGRESS_URL}"
    echo "- Forwarder metrics URL: ${FORWARDER_METRICS_URL}"
    echo "- Scenarios executed against mock target routes ('/success', '/flaky', '/slow', fanout '/success?target=*')"
    echo
    echo "## Scenario Results"
    echo
    echo "| Scenario | Workload | Requests | Concurrency | Accepted (2xx) | Avg latency (s) | p95 (s) | p99 (s) | Lag | Pending | Retry depth | DLQ depth | Duration |"
    echo "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |"
    for row in "${scenario_rows[@]}"; do
      echo "${row}"
    done
    echo
    echo "## Notes"
    echo
    echo "- 'Accepted' for ingress includes '202'; for replay/test-delivery API includes '202'; for replay-bulk API includes '202/207'."
    echo "- 'Lag/Pending/Retry depth/DLQ depth' is captured from forwarder '/metrics' immediately after each scenario."
    echo "- Machine-readable results are saved to '${RESULTS_PATH}'."
  } >"${REPORT_PATH}"

  mkdir -p "$(dirname "${RESULTS_PATH}")"
  jq -s \
    --arg generated_at "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" \
    --arg management_url "${MANAGEMENT_URL}" \
    --arg ingress_url "${INGRESS_URL}" \
    --arg forwarder_metrics_url "${FORWARDER_METRICS_URL}" \
    '{
      generated_at: $generated_at,
      environment: {
        management_url: $management_url,
        ingress_url: $ingress_url,
        forwarder_metrics_url: $forwarder_metrics_url
      },
      scenarios: .
    }' "${SCENARIO_JSON_FILE}" >"${RESULTS_PATH}"

  echo "[load] report written to ${REPORT_PATH}"
  echo "[load] machine-readable results written to ${RESULTS_PATH}"
}

main "$@"
