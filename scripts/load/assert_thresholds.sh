#!/usr/bin/env bash
set -euo pipefail

RESULTS_PATH="${1:-${RESULTS_PATH:-docs/load-results.json}}"
THRESHOLDS_PATH="${2:-${THRESHOLDS_PATH:-config/load/thresholds.json}}"

if ! command -v jq >/dev/null 2>&1; then
  echo "jq is required" >&2
  exit 1
fi
if [[ ! -f "${RESULTS_PATH}" ]]; then
  echo "results file not found: ${RESULTS_PATH}" >&2
  exit 1
fi
if [[ ! -f "${THRESHOLDS_PATH}" ]]; then
  echo "thresholds file not found: ${THRESHOLDS_PATH}" >&2
  exit 1
fi

lookup_threshold() {
  local scenario="$1"
  local group="$2"
  local key="$3"
  jq -r \
    --arg scenario "${scenario}" \
    --arg group "${group}" \
    --arg key "${key}" \
    '
      if .scenarios[$scenario] != null and .scenarios[$scenario][$key] != null then
        .scenarios[$scenario][$key]
      elif .groups[$group] != null and .groups[$group][$key] != null then
        .groups[$group][$key]
      elif .defaults[$key] != null then
        .defaults[$key]
      else
        "null"
      end
    ' "${THRESHOLDS_PATH}"
}

is_ge() {
  local value="$1"
  local threshold="$2"
  awk -v v="${value}" -v t="${threshold}" 'BEGIN { exit !(v + 0 >= t + 0) }'
}

is_le() {
  local value="$1"
  local threshold="$2"
  awk -v v="${value}" -v t="${threshold}" 'BEGIN { exit !(v + 0 <= t + 0) }'
}

failures=0
scenario_count=0

echo "[thresholds] validating ${RESULTS_PATH} against ${THRESHOLDS_PATH}"

while IFS= read -r scenario_json; do
  scenario_count=$((scenario_count + 1))

  name="$(jq -r '.scenario' <<<"${scenario_json}")"
  group="$(jq -r '.group // "success_like"' <<<"${scenario_json}")"

  accepted_ratio="$(jq -r '.accepted.ratio // "null"' <<<"${scenario_json}")"
  p95="$(jq -r '.latency_seconds.p95 // "null"' <<<"${scenario_json}")"
  p99="$(jq -r '.latency_seconds.p99 // "null"' <<<"${scenario_json}")"
  lag="$(jq -r '.queue_snapshot.lag // "null"' <<<"${scenario_json}")"
  pending="$(jq -r '.queue_snapshot.pending // "null"' <<<"${scenario_json}")"
  retry_depth="$(jq -r '.queue_snapshot.retry_depth // "null"' <<<"${scenario_json}")"
  dlq_depth="$(jq -r '.queue_snapshot.dlq_depth // "null"' <<<"${scenario_json}")"

  min_accept_ratio="$(lookup_threshold "${name}" "${group}" "min_accept_ratio")"
  max_p95="$(lookup_threshold "${name}" "${group}" "max_p95_seconds")"
  max_p99="$(lookup_threshold "${name}" "${group}" "max_p99_seconds")"
  max_lag="$(lookup_threshold "${name}" "${group}" "max_lag")"
  max_pending="$(lookup_threshold "${name}" "${group}" "max_pending")"
  max_retry_depth="$(lookup_threshold "${name}" "${group}" "max_retry_depth")"
  max_dlq_depth="$(lookup_threshold "${name}" "${group}" "max_dlq_depth")"

  echo "[thresholds] scenario=${name} group=${group} accepted_ratio=${accepted_ratio} p95=${p95} p99=${p99} lag=${lag} pending=${pending} retry_depth=${retry_depth} dlq_depth=${dlq_depth}"

  if [[ "${min_accept_ratio}" != "null" ]]; then
    if [[ "${accepted_ratio}" == "null" ]] || ! is_ge "${accepted_ratio}" "${min_accept_ratio}"; then
      echo "[thresholds] FAIL ${name}: accepted ratio ${accepted_ratio} < ${min_accept_ratio}" >&2
      failures=$((failures + 1))
    fi
  fi

  if [[ "${max_p95}" != "null" ]]; then
    if [[ "${p95}" == "null" ]] || ! is_le "${p95}" "${max_p95}"; then
      echo "[thresholds] FAIL ${name}: p95 ${p95} > ${max_p95}" >&2
      failures=$((failures + 1))
    fi
  fi

  if [[ "${max_p99}" != "null" ]]; then
    if [[ "${p99}" == "null" ]] || ! is_le "${p99}" "${max_p99}"; then
      echo "[thresholds] FAIL ${name}: p99 ${p99} > ${max_p99}" >&2
      failures=$((failures + 1))
    fi
  fi

  if [[ "${max_lag}" != "null" ]]; then
    if [[ "${lag}" == "null" ]] || ! is_le "${lag}" "${max_lag}"; then
      echo "[thresholds] FAIL ${name}: lag ${lag} > ${max_lag}" >&2
      failures=$((failures + 1))
    fi
  fi

  if [[ "${max_pending}" != "null" ]]; then
    if [[ "${pending}" == "null" ]] || ! is_le "${pending}" "${max_pending}"; then
      echo "[thresholds] FAIL ${name}: pending ${pending} > ${max_pending}" >&2
      failures=$((failures + 1))
    fi
  fi

  if [[ "${max_retry_depth}" != "null" ]]; then
    if [[ "${retry_depth}" == "null" ]] || ! is_le "${retry_depth}" "${max_retry_depth}"; then
      echo "[thresholds] FAIL ${name}: retry_depth ${retry_depth} > ${max_retry_depth}" >&2
      failures=$((failures + 1))
    fi
  fi

  if [[ "${max_dlq_depth}" != "null" ]]; then
    if [[ "${dlq_depth}" == "null" ]] || ! is_le "${dlq_depth}" "${max_dlq_depth}"; then
      echo "[thresholds] FAIL ${name}: dlq_depth ${dlq_depth} > ${max_dlq_depth}" >&2
      failures=$((failures + 1))
    fi
  fi

done < <(jq -c '.scenarios[]' "${RESULTS_PATH}")

if (( scenario_count == 0 )); then
  echo "[thresholds] no scenarios found in ${RESULTS_PATH}" >&2
  exit 1
fi

if (( failures > 0 )); then
  echo "[thresholds] validation failed: ${failures} checks violated" >&2
  exit 1
fi

echo "[thresholds] all checks passed (${scenario_count} scenarios)"
