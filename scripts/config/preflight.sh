#!/usr/bin/env bash
set -euo pipefail

ENV_FILE=".env"
OUTPUT_FORMAT="text"
STRICT_MODE=false
EXPECT_SERVICES_UP=false
EXPECT_DEPS_UP=false

while [[ $# -gt 0 ]]; do
  case "$1" in
    --env-file)
      shift
      ENV_FILE="${1:-}"
      ;;
    --format)
      shift
      OUTPUT_FORMAT="${1:-text}"
      ;;
    --strict)
      STRICT_MODE=true
      ;;
    --expect-services-up)
      EXPECT_SERVICES_UP=true
      ;;
    --expect-deps-up)
      EXPECT_DEPS_UP=true
      ;;
    *)
      echo "Unknown argument: $1" >&2
      echo "Usage: $0 [--env-file <path>] [--format text|json] [--strict] [--expect-services-up] [--expect-deps-up]" >&2
      exit 1
      ;;
  esac
  shift
done

if [[ "${OUTPUT_FORMAT}" != "text" && "${OUTPUT_FORMAT}" != "json" ]]; then
  echo "Invalid format: ${OUTPUT_FORMAT}. Supported: text, json" >&2
  exit 1
fi

if [[ -f "${ENV_FILE}" ]]; then
  set -a
  # shellcheck disable=SC1090
  source "${ENV_FILE}"
  set +a
fi

declare -a ERRORS=()
declare -a WARNINGS=()
declare -a CHECKS=()

add_check() {
  CHECKS+=("$1")
}

add_error() {
  ERRORS+=("$1")
}

add_warning() {
  WARNINGS+=("$1")
}

require_cmd() {
  local cmd="$1"
  if ! command -v "${cmd}" >/dev/null 2>&1; then
    add_error "Missing required command: ${cmd}"
    return 1
  fi
  return 0
}

json_escape() {
  local value="${1:-}"
  value="${value//\\/\\\\}"
  value="${value//\"/\\\"}"
  value="${value//$'\n'/\\n}"
  value="${value//$'\r'/\\r}"
  value="${value//$'\t'/\\t}"
  printf '%s' "${value}"
}

print_json_array() {
  local arr_name="$1"
  local nounset_was_on=false
  if [[ "$-" == *u* ]]; then
    nounset_was_on=true
    set +u
  fi
  local -a items=()
  # shellcheck disable=SC2034
  eval "items=(\"\${${arr_name}[@]}\")"
  local item
  local first=true
  printf '['
  for item in "${items[@]}"; do
    if [[ "${first}" == true ]]; then
      first=false
    else
      printf ','
    fi
    printf '"%s"' "$(json_escape "${item}")"
  done
  printf ']'
  if [[ "${nounset_was_on}" == true ]]; then
    set -u
  fi
}

print_report() {
  local status="ok"
  if (( ${#ERRORS[@]} > 0 )); then
    status="failed"
  fi

  if [[ "${OUTPUT_FORMAT}" == "json" ]]; then
    printf '{'
    printf '"status":"%s",' "${status}"
    printf '"strict_mode":%s,' "${STRICT_MODE}"
    printf '"expect_services_up":%s,' "${EXPECT_SERVICES_UP}"
    printf '"checks":'
    print_json_array CHECKS
    printf ','
    printf '"warnings":'
    print_json_array WARNINGS
    printf ','
    printf '"errors":'
    print_json_array ERRORS
    printf '}'
    printf '\n'
    return
  fi

  echo "[preflight] status: ${status}"
  echo "[preflight] strict_mode: ${STRICT_MODE}"
  echo "[preflight] expect_services_up: ${EXPECT_SERVICES_UP}"
  echo "[preflight] checks:"
  if (( ${#CHECKS[@]} == 0 )); then
    echo "  - none"
  else
    for line in "${CHECKS[@]}"; do
      echo "  - ${line}"
    done
  fi
  if (( ${#WARNINGS[@]} > 0 )); then
    echo "[preflight] warnings:"
    for line in "${WARNINGS[@]}"; do
      echo "  - ${line}"
    done
  fi
  if (( ${#ERRORS[@]} > 0 )); then
    echo "[preflight] errors:"
    for line in "${ERRORS[@]}"; do
      echo "  - ${line}"
    done
  fi
}

is_int_in_range() {
  local value="$1"
  local min="$2"
  local max="$3"
  [[ "${value}" =~ ^[0-9]+$ ]] || return 1
  (( value >= min && value <= max ))
}

port_is_listening() {
  local port="$1"

  if command -v lsof >/dev/null 2>&1; then
    if lsof -nP -iTCP:"${port}" -sTCP:LISTEN >/dev/null 2>&1; then
      return 0
    fi
  fi

  if command -v ss >/dev/null 2>&1; then
    if ss -ltn "( sport = :${port} )" 2>/dev/null | tail -n +2 | grep -q .; then
      return 0
    fi
  fi

  if command -v netstat >/dev/null 2>&1; then
    if netstat -an 2>/dev/null | grep -E "[\.:]${port}[[:space:]].*LISTEN" >/dev/null 2>&1; then
      return 0
    fi
  fi

  return 1
}

tcp_check() {
  local host="$1"
  local port="$2"

  if command -v nc >/dev/null 2>&1; then
    nc -z -w 2 "${host}" "${port}" >/dev/null 2>&1
    return $?
  fi

  if command -v perl >/dev/null 2>&1; then
    perl -e '
      use IO::Socket::INET;
      my ($host, $port) = @ARGV;
      my $sock = IO::Socket::INET->new(
        PeerAddr => $host,
        PeerPort => $port,
        Proto    => "tcp",
        Timeout  => 2
      );
      exit($sock ? 0 : 1);
    ' "${host}" "${port}" >/dev/null 2>&1
    return $?
  fi

  return 1
}

normalize_redis_uri() {
  local raw="${1:-}"
  if [[ -z "${raw}" ]]; then
    echo "redis://localhost:6379"
    return 0
  fi
  if [[ "${raw}" =~ ^redis:// || "${raw}" =~ ^rediss:// ]]; then
    echo "${raw}"
    return 0
  fi
  if [[ "${raw}" == *"://"* ]]; then
    return 1
  fi
  echo "redis://${raw}"
  return 0
}

redis_host_port() {
  local uri="$1"
  local rest host port
  rest="${uri#*://}"
  rest="${rest#*@}"
  host="${rest%%/*}"
  if [[ "${host}" == *":"* ]]; then
    port="${host##*:}"
    host="${host%:*}"
  else
    port="6379"
  fi
  host="${host#[}"
  host="${host%]}"
  printf '%s|%s\n' "${host}" "${port}"
}

check_encryption_key() {
  local key="${HOOKGUARD_ENCRYPTION_KEY:-}"
  if [[ -z "${key}" ]]; then
    add_error "HOOKGUARD_ENCRYPTION_KEY is required"
    return
  fi

  if ! command -v openssl >/dev/null 2>&1; then
    add_error "openssl is required to validate HOOKGUARD_ENCRYPTION_KEY"
    return
  fi

  local decoded_len
  decoded_len="$(printf '%s' "${key}" | openssl base64 -d -A 2>/dev/null | wc -c | tr -d ' ')"
  if [[ -z "${decoded_len}" || "${decoded_len}" != "32" ]]; then
    add_error "HOOKGUARD_ENCRYPTION_KEY must be a valid base64-encoded 32-byte value"
    return
  fi
  add_check "Encryption key format: OK (32-byte AES key)"
}

check_auth_configuration() {
  local api_key="${HOOKGUARD_API_KEY:-}"
  local auth_keys_json="${HOOKGUARD_AUTH_KEYS_JSON:-}"

  if [[ -z "${api_key}" && -z "${auth_keys_json}" ]]; then
    add_error "Configure HOOKGUARD_API_KEY or HOOKGUARD_AUTH_KEYS_JSON"
    return
  fi

  if [[ -n "${auth_keys_json}" ]]; then
    if command -v jq >/dev/null 2>&1; then
      if ! printf '%s' "${auth_keys_json}" | jq -e . >/dev/null 2>&1; then
        add_error "HOOKGUARD_AUTH_KEYS_JSON is not valid JSON"
      else
        add_check "Auth key registry JSON syntax: OK"
      fi
    else
      add_warning "jq is not installed; HOOKGUARD_AUTH_KEYS_JSON syntax was not validated"
    fi
  fi
}

check_ports() {
  local ingress_port="${INGRESS_PORT:-8080}"
  local management_port="${MANAGEMENT_PORT:-3000}"
  local postgres_port="${POSTGRES_PORT:-5432}"
  local redis_port="${REDIS_PORT:-6379}"

  local -a names=("INGRESS_PORT" "MANAGEMENT_PORT" "POSTGRES_PORT" "REDIS_PORT")
  local -a values=("${ingress_port}" "${management_port}" "${postgres_port}" "${redis_port}")

  local i name value
  for i in "${!names[@]}"; do
    name="${names[$i]}"
    value="${values[$i]}"
    if ! is_int_in_range "${value}" 1 65535; then
      add_error "${name} must be an integer in range [1, 65535], got '${value}'"
      continue
    fi
    add_check "${name}=${value}"

    if [[ "${EXPECT_SERVICES_UP}" == true ]] || { [[ "${EXPECT_DEPS_UP}" == true ]] && [[ "${name}" == "POSTGRES_PORT" || "${name}" == "REDIS_PORT" ]]; }; then
      if port_is_listening "${value}"; then
        add_check "Port ${value} (${name}) is listening"
      else
        if [[ "${STRICT_MODE}" == true ]]; then
          add_error "Port ${value} (${name}) is not listening"
        else
          add_warning "Port ${value} (${name}) is not listening"
        fi
      fi
      continue
    fi

    if port_is_listening "${value}"; then
      if [[ "${STRICT_MODE}" == true ]]; then
        add_error "Port ${value} (${name}) is already in use"
      else
        add_warning "Port ${value} (${name}) is already in use"
      fi
    fi
  done
}

check_redis() {
  local redis_raw="${REDIS_URL:-localhost:6379}"
  local redis_uri
  if ! redis_uri="$(normalize_redis_uri "${redis_raw}")"; then
    add_error "REDIS_URL has unsupported format: ${redis_raw}"
    return
  fi

  local host_port host port
  host_port="$(redis_host_port "${redis_uri}")"
  host="${host_port%%|*}"
  port="${host_port##*|}"

  if command -v redis-cli >/dev/null 2>&1; then
    if redis-cli -u "${redis_uri}" --raw PING >/dev/null 2>&1; then
      add_check "Redis connectivity: OK (${host}:${port})"
    else
      if [[ "${STRICT_MODE}" == true ]]; then
        add_error "Redis is unreachable at ${redis_uri}"
      else
        add_warning "Redis is unreachable at ${redis_uri}"
      fi
      return
    fi

    local policy maxmemory
    policy="$(redis-cli -u "${redis_uri}" --raw CONFIG GET maxmemory-policy 2>/dev/null | tail -n 1 || true)"
    maxmemory="$(redis-cli -u "${redis_uri}" --raw CONFIG GET maxmemory 2>/dev/null | tail -n 1 || true)"
    if [[ -n "${policy}" ]]; then
      if [[ "${policy}" != "noeviction" ]]; then
        if [[ "${STRICT_MODE}" == true ]]; then
          add_error "Redis maxmemory-policy is '${policy}' (strict mode expects 'noeviction')"
        else
          add_warning "Redis maxmemory-policy is '${policy}' (recommended: noeviction)"
        fi
      else
        add_check "Redis durability policy: noeviction"
      fi
    else
      add_warning "Unable to read Redis maxmemory-policy"
    fi

    if [[ -n "${maxmemory}" && "${maxmemory}" == "0" ]]; then
      add_warning "Redis maxmemory=0 (unbounded); consider explicit memory limits"
    fi
    return
  fi

  if tcp_check "${host}" "${port}"; then
    add_check "Redis TCP reachability: OK (${host}:${port})"
  else
    if [[ "${STRICT_MODE}" == true ]]; then
      add_error "Redis is unreachable at ${host}:${port}"
    else
      add_warning "Redis is unreachable at ${host}:${port}"
    fi
  fi
  add_warning "redis-cli not found; Redis policy checks were skipped"
}

check_postgres() {
  local db_url="${DATABASE_URL:-}"
  local use_compose_psql=false
  local psql_mode="host"

  if [[ -z "${db_url}" ]]; then
    add_error "DATABASE_URL is required for full-stack preflight"
    return
  fi

  if ! command -v psql >/dev/null 2>&1; then
    if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
      if docker compose ps --services 2>/dev/null | grep -q '^postgres$'; then
        use_compose_psql=true
        psql_mode="docker-compose"
      fi
    fi
  fi

  run_psql_query() {
    local sql="$1"
    if command -v psql >/dev/null 2>&1; then
      psql "${db_url}" -Atqc "${sql}"
      return $?
    fi
    if [[ "${use_compose_psql}" == true ]]; then
      docker compose exec -T postgres psql \
        -U "${POSTGRES_USER:-hookguard}" \
        -d "${POSTGRES_DB:-hookguard}" \
        -Atqc "${sql}"
      return $?
    fi
    return 127
  }

  if ! command -v psql >/dev/null 2>&1 && [[ "${use_compose_psql}" != true ]]; then
    if [[ "${STRICT_MODE}" == true ]]; then
      add_error "psql is required in strict mode for Postgres/schema checks"
    else
      add_warning "psql not found; Postgres connectivity/schema checks were skipped"
    fi
    return
  fi

  if ! run_psql_query "SELECT 1" >/dev/null 2>&1; then
    if [[ "${STRICT_MODE}" == true ]]; then
      add_error "Postgres is unreachable via ${psql_mode} checks"
    else
      add_warning "Postgres is unreachable via ${psql_mode} checks"
    fi
    return
  fi
  add_check "Postgres connectivity: OK (${psql_mode})"

  local missing_tables
  missing_tables="$(run_psql_query "
WITH required(name) AS (
  VALUES
    ('endpoints'),
    ('endpoint_targets'),
    ('events'),
    ('deliveries'),
    ('event_payloads'),
    ('management_audit_log')
)
SELECT COALESCE(string_agg(required.name, ', '), '')
FROM required
LEFT JOIN pg_class c
  ON c.relname = required.name
 AND c.relnamespace = 'public'::regnamespace
 AND c.relkind IN ('r', 'p')
WHERE c.oid IS NULL;
" 2>/dev/null || true)"
  if [[ -n "${missing_tables}" ]]; then
    add_error "Missing required Postgres tables: ${missing_tables}"
  else
    add_check "Required tables: OK"
  fi

  local missing_indexes
  missing_indexes="$(run_psql_query "
WITH required(name) AS (
  VALUES
    ('idx_events_endpoint_id'),
    ('idx_endpoint_targets_endpoint_id_created_at'),
    ('idx_deliveries_pending_retry'),
    ('idx_deliveries_retry_due'),
    ('idx_management_audit_org_created_at')
)
SELECT COALESCE(string_agg(required.name, ', '), '')
FROM required
LEFT JOIN pg_indexes i
  ON i.schemaname = 'public'
 AND i.indexname = required.name
WHERE i.indexname IS NULL;
" 2>/dev/null || true)"
  if [[ -n "${missing_indexes}" ]]; then
    add_error "Missing required Postgres indexes: ${missing_indexes}"
  else
    add_check "Required indexes: OK"
  fi

  local missing_columns
  missing_columns="$(run_psql_query "
WITH required(table_name, column_name) AS (
  VALUES
    ('endpoints', 'organization_id'),
    ('endpoints', 'ingress_hmac_secret_encrypted'),
    ('endpoints', 'ingress_hmac_secret_previous_encrypted'),
    ('endpoints', 'ingress_hmac_secret_previous_expires_at'),
    ('endpoints', 'ingress_method_allowlist'),
    ('endpoints', 'ingress_max_payload_bytes'),
    ('endpoints', 'ingress_rate_limit_rps'),
    ('endpoints', 'delivery_circuit_breaker_threshold'),
    ('endpoints', 'delivery_circuit_breaker_open_seconds'),
    ('events', 'payload_nonce'),
    ('deliveries', 'retry_count'),
    ('deliveries', 'next_retry_at'),
    ('deliveries', 'target_id'),
    ('deliveries', 'target_url'),
    ('management_audit_log', 'organization_id')
)
SELECT COALESCE(string_agg(required.table_name || '.' || required.column_name, ', '), '')
FROM required
LEFT JOIN information_schema.columns c
  ON c.table_schema = 'public'
 AND c.table_name = required.table_name
 AND c.column_name = required.column_name
WHERE c.column_name IS NULL;
" 2>/dev/null || true)"
  if [[ -n "${missing_columns}" ]]; then
    add_error "Missing required Postgres columns: ${missing_columns}"
  else
    add_check "Required columns: OK"
  fi
}

check_ssrf_policy() {
  local forwarder_allowlist="${FORWARDER_SSRF_ALLOWLIST_HOSTS:-}"
  local management_allowlist="${MANAGEMENT_SSRF_ALLOWLIST_HOSTS:-}"
  local endpoint_policy_fail_open="${INGRESS_ENDPOINT_POLICY_FAIL_OPEN:-false}"
  local backlog_fail_open="${INGRESS_BACKLOG_FAIL_OPEN:-true}"

  local check_allowlist
  check_allowlist() {
    local name="$1"
    local value="$2"
    if [[ -z "${value}" ]]; then
      add_check "${name}: empty (secure default)"
      return
    fi

    if [[ "${value}" == *"*"* ]]; then
      if [[ "${STRICT_MODE}" == true ]]; then
        add_error "${name} contains wildcard '*' which is not allowed in strict mode"
      else
        add_warning "${name} contains wildcard '*'"
      fi
    fi

    if [[ "${value}" == *"http://"* || "${value}" == *"https://"* ]]; then
      add_warning "${name} should contain hostnames/IPs only (without URL scheme)"
    fi
  }

  check_allowlist "FORWARDER_SSRF_ALLOWLIST_HOSTS" "${forwarder_allowlist}"
  check_allowlist "MANAGEMENT_SSRF_ALLOWLIST_HOSTS" "${management_allowlist}"

  if [[ "${endpoint_policy_fail_open}" == "true" ]]; then
    if [[ "${STRICT_MODE}" == true ]]; then
      add_error "INGRESS_ENDPOINT_POLICY_FAIL_OPEN=true in strict mode"
    else
      add_warning "INGRESS_ENDPOINT_POLICY_FAIL_OPEN=true (availability-first posture)"
    fi
  else
    add_check "INGRESS_ENDPOINT_POLICY_FAIL_OPEN=false"
  fi

  if [[ "${backlog_fail_open}" == "true" ]]; then
    add_warning "INGRESS_BACKLOG_FAIL_OPEN=true (backlog signal outages will prefer availability)"
  fi
}

require_cmd bash >/dev/null 2>&1 || true
check_encryption_key
check_auth_configuration
check_ports
check_redis
check_postgres
check_ssrf_policy

print_report

if (( ${#ERRORS[@]} > 0 )); then
  exit 1
fi

exit 0
