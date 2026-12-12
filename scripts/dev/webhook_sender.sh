#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'USAGE'
Usage:
  ./scripts/dev/webhook_sender.sh --slug <endpoint-slug> [options]

Options:
  --slug <value>                Endpoint slug for POST /i/{slug} (required)
  --provider <value>            generic|stripe|github|shopify|slack|standard_webhooks|linear|discord|paddle|twitch|gitlab|sentry|agent (default: generic)
  --ingress-url <value>         Ingress base URL (default: http://localhost:8080)
  --secret <value>              HMAC secret used to generate signature headers
  --signature-header <value>    Override signature header name
  --event-type <value>          Override event type/topic label
  --payload-file <path>         Send exact payload file (skip templates)
  --dry-run                     Print request and exit without sending
  --timeout-sec <value>         curl max time in seconds (default: 15)
  -h, --help                    Show this help

Notes:
  - For HMAC-protected endpoints, pass the same secret configured on endpoint.
  - Provider presets set extra headers and signature formats:
      stripe           : Stripe-Signature: t=<ts>,v1=<hex>
      github           : X-Hub-Signature-256: sha256=<hex>
      shopify          : X-Shopify-Hmac-Sha256: <base64>
      slack            : X-Slack-Signature: v0=<hex> + X-Slack-Request-Timestamp
      standard_webhooks: webhook-id + webhook-timestamp + webhook-signature: v1,<base64>
      linear           : Linear-Signature: <hex>
      paddle           : Paddle-Signature: ts=<ts>;h1=<hex>
      twitch           : Twitch-Eventsub-Message-Signature: sha256=<hex> + ID & RFC3339 timestamp
      gitlab           : X-Gitlab-Token: <token>
      sentry           : Sentry-Hook-Signature: <hex>
      discord          : Use 'hookguard trigger --provider discord' for Ed25519 signing
      agent            : X-HookGuard-Signature-256: sha256=<hex> + X-Agent-Event / X-Agent-Run-Id
      generic          : X-HookGuard-Signature-256: sha256=<hex>
USAGE
}

require_bin() {
  local bin="$1"
  if ! command -v "$bin" >/dev/null 2>&1; then
    echo "Missing required tool: $bin" >&2
    exit 1
  fi
}

hmac_hex() {
  local secret="$1"
  local data="$2"
  printf '%s' "$data" \
    | openssl dgst -sha256 -hmac "$secret" -binary \
    | od -An -vtx1 \
    | tr -d ' \n'
}

hmac_b64() {
  local secret="$1"
  local data="$2"
  printf '%s' "$data" \
    | openssl dgst -sha256 -hmac "$secret" -binary \
    | openssl base64 -A
}

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd "${script_dir}/../.." && pwd)"

ingress_url="http://localhost:8080"
provider="generic"
slug=""
secret=""
signature_header=""
event_type=""
payload_file=""
dry_run=0
timeout_sec=15

while [[ $# -gt 0 ]]; do
  case "$1" in
    --slug)
      slug="${2:-}"
      shift 2
      ;;
    --provider)
      provider="${2:-}"
      shift 2
      ;;
    --ingress-url)
      ingress_url="${2:-}"
      shift 2
      ;;
    --secret)
      secret="${2:-}"
      shift 2
      ;;
    --signature-header)
      signature_header="${2:-}"
      shift 2
      ;;
    --event-type)
      event_type="${2:-}"
      shift 2
      ;;
    --payload-file)
      payload_file="${2:-}"
      shift 2
      ;;
    --timeout-sec)
      timeout_sec="${2:-}"
      shift 2
      ;;
    --dry-run)
      dry_run=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown argument: $1" >&2
      usage
      exit 1
      ;;
  esac
done

if [[ -z "$slug" ]]; then
  echo "--slug is required" >&2
  exit 1
fi

case "$provider" in
  generic|stripe|github|shopify|slack|standard_webhooks|linear|discord|paddle|twitch|gitlab|sentry|agent)
    ;;
  *)
    echo "Invalid provider: $provider" >&2
    exit 1
    ;;
esac

require_bin curl
require_bin openssl

if [[ -n "$payload_file" && ! -f "$payload_file" ]]; then
  echo "Payload file not found: $payload_file" >&2
  exit 1
fi

unix_ts="$(date +%s)"
iso_ts="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"
rand_hex="$(openssl rand -hex 8)"
event_id="${rand_hex}"
order_base="$(( (unix_ts % 1000000) + 10000 ))"
order_id="$(( order_base + 500000000 ))"
line_item_id="$(( order_base + 900000000 ))"

if [[ -z "$event_type" ]]; then
  case "$provider" in
    stripe)
      event_type="payment_intent.succeeded"
      ;;
    github)
      event_type="push"
      ;;
    shopify)
      event_type="orders/create"
      ;;
    slack)
      event_type="event_callback"
      ;;
    standard_webhooks)
      event_type="invoice.paid"
      ;;
    linear)
      event_type="Issue.create"
      ;;
    discord)
      event_type="APPLICATION_COMMAND"
      ;;
    paddle)
      event_type="transaction.completed"
      ;;
    twitch)
      event_type="channel.follow"
      ;;
    gitlab)
      event_type="Pipeline Hook"
      ;;
    sentry)
      event_type="issue"
      ;;
    agent)
      event_type="agent.workflow.completed"
      ;;
    generic)
      event_type="hookguard.sample"
      ;;
  esac
fi

payload=""
if [[ -n "$payload_file" ]]; then
  payload="$(cat "$payload_file")"
else
  template_path=""
  case "$provider" in
    stripe)
      template_path="${repo_root}/config/playground/templates/stripe.payment_intent.succeeded.json"
      ;;
    github)
      template_path="${repo_root}/config/playground/templates/github.push.json"
      ;;
    shopify)
      template_path="${repo_root}/config/playground/templates/shopify.orders_create.json"
      ;;
    slack)
      template_path="${repo_root}/config/playground/templates/slack.event_callback.json"
      ;;
    standard_webhooks)
      template_path="${repo_root}/config/playground/templates/standard_webhooks.invoice_paid.json"
      ;;
    linear)
      template_path="${repo_root}/config/playground/templates/linear.issue_create.json"
      ;;
    discord)
      template_path="${repo_root}/config/playground/templates/discord.interaction.json"
      ;;
    paddle)
      template_path="${repo_root}/config/playground/templates/paddle.transaction_completed.json"
      ;;
    twitch)
      template_path="${repo_root}/config/playground/templates/twitch.channel_follow.json"
      ;;
    gitlab)
      template_path="${repo_root}/config/playground/templates/gitlab.pipeline.json"
      ;;
    sentry)
      template_path="${repo_root}/config/playground/templates/sentry.issue.json"
      ;;
    agent)
      template_path="${repo_root}/config/playground/templates/agent.workflow.completed.json"
      ;;
    generic)
      template_path="${repo_root}/config/playground/templates/generic.event.json"
      ;;
  esac

  payload="$(cat "$template_path")"
  payload="${payload//__EVENT_ID__/${event_id}}"
  payload="${payload//__TIMESTAMP_UNIX__/${unix_ts}}"
  payload="${payload//__TIMESTAMP_ISO__/${iso_ts}}"
  payload="${payload//__EVENT_TYPE__/${event_type}}"
  payload="${payload//__ORDER_ID__/${order_id}}"
  payload="${payload//__ORDER_NUM__/${order_base}}"
  payload="${payload//__LINE_ITEM_ID__/${line_item_id}}"
fi

url="${ingress_url%/}/i/${slug}"

signature_value=""
extra_headers=()

if [[ -n "$secret" ]]; then
  case "$provider" in
    stripe)
      signed_payload="${unix_ts}.${payload}"
      signature_value="t=${unix_ts},v1=$(hmac_hex "$secret" "$signed_payload")"
      [[ -z "$signature_header" ]] && signature_header="Stripe-Signature"
      extra_headers+=("Stripe-Event-Id: evt_${event_id}" "Stripe-Event-Type: ${event_type}")
      ;;
    github)
      signature_value="sha256=$(hmac_hex "$secret" "$payload")"
      [[ -z "$signature_header" ]] && signature_header="X-Hub-Signature-256"
      extra_headers+=("X-GitHub-Event: ${event_type}" "X-GitHub-Delivery: ${event_id}")
      ;;
    shopify)
      signature_value="$(hmac_b64 "$secret" "$payload")"
      [[ -z "$signature_header" ]] && signature_header="X-Shopify-Hmac-Sha256"
      extra_headers+=(
        "X-Shopify-Topic: ${event_type}"
        "X-Shopify-Shop-Domain: playground.myshopify.com"
      )
      ;;
    slack)
      slack_base="v0:${unix_ts}:${payload}"
      signature_value="v0=$(hmac_hex "$secret" "$slack_base")"
      [[ -z "$signature_header" ]] && signature_header="X-Slack-Signature"
      extra_headers+=(
        "X-Slack-Request-Timestamp: ${unix_ts}"
      )
      ;;
    standard_webhooks)
      sw_msg_id="msg_${event_id}"
      sw_base="${sw_msg_id}.${unix_ts}.${payload}"
      if [[ "$secret" == whsec_* ]]; then
        sw_raw_secret="${secret#whsec_}"
        sw_sig="$(printf '%s' "$sw_base" | openssl dgst -sha256 -mac HMAC -macopt "hexkey:$(printf '%s' "$sw_raw_secret" | openssl base64 -d -A | od -An -vtx1 | tr -d ' \n')" -binary | openssl base64 -A)"
      else
        sw_sig="$(hmac_b64 "$secret" "$sw_base")"
      fi
      signature_value="v1,${sw_sig}"
      [[ -z "$signature_header" ]] && signature_header="webhook-signature"
      extra_headers+=(
        "webhook-id: ${sw_msg_id}"
        "webhook-timestamp: ${unix_ts}"
      )
      ;;
    linear)
      signature_value="$(hmac_hex "$secret" "$payload")"
      [[ -z "$signature_header" ]] && signature_header="Linear-Signature"
      extra_headers+=(
        "Linear-Event: Issue"
        "Linear-Delivery: ${event_id}"
      )
      ;;
    paddle)
      paddle_base="${unix_ts}:${payload}"
      signature_value="ts=${unix_ts};h1=$(hmac_hex "$secret" "$paddle_base")"
      [[ -z "$signature_header" ]] && signature_header="Paddle-Signature"
      ;;
    twitch)
      tw_msg_id="tw_${event_id}"
      tw_base="${tw_msg_id}${iso_ts}${payload}"
      signature_value="sha256=$(hmac_hex "$secret" "$tw_base")"
      [[ -z "$signature_header" ]] && signature_header="Twitch-Eventsub-Message-Signature"
      extra_headers+=(
        "Twitch-Eventsub-Message-Id: ${tw_msg_id}"
        "Twitch-Eventsub-Message-Timestamp: ${iso_ts}"
        "Twitch-Eventsub-Subscription-Type: ${event_type}"
      )
      ;;
    gitlab)
      signature_value="${secret}"
      [[ -z "$signature_header" ]] && signature_header="X-Gitlab-Token"
      extra_headers+=(
        "X-Gitlab-Event: ${event_type}"
        "X-Gitlab-Event-UUID: gl-${event_id}"
      )
      ;;
    sentry)
      signature_value="$(hmac_hex "$secret" "$payload")"
      [[ -z "$signature_header" ]] && signature_header="Sentry-Hook-Signature"
      extra_headers+=(
        "Sentry-Hook-Resource: ${event_type}"
        "Request-ID: req_${event_id}"
      )
      ;;
    discord)
      extra_headers+=(
        "X-Signature-Timestamp: ${unix_ts}"
        "X-HookGuard-Event: ${event_type}"
      )
      ;;
    agent)
      signature_value="sha256=$(hmac_hex "$secret" "$payload")"
      [[ -z "$signature_header" ]] && signature_header="X-HookGuard-Signature-256"
      extra_headers+=(
        "X-Agent-Event: ${event_type}"
        "X-Agent-Run-Id: run_${event_id}"
      )
      ;;
    generic)
      signature_value="sha256=$(hmac_hex "$secret" "$payload")"
      [[ -z "$signature_header" ]] && signature_header="X-HookGuard-Signature-256"
      ;;
  esac
fi

if [[ "$dry_run" -eq 1 ]]; then
  echo "[webhook_sender] dry-run"
  echo "provider=${provider}"
  echo "url=${url}"
  echo "event_type=${event_type}"
  if [[ -n "$signature_value" ]]; then
    echo "signature_header=${signature_header}"
    echo "signature_value=${signature_value}"
  fi
  echo "payload:"
  echo "$payload"
  exit 0
fi

curl_args=(
  --silent
  --show-error
  --fail-with-body
  --max-time "$timeout_sec"
  --header "Content-Type: application/json"
)

if [[ -n "$signature_value" ]]; then
  curl_args+=(--header "${signature_header}: ${signature_value}")
fi

for h in "${extra_headers[@]:-}"; do
  if [[ -n "$h" ]]; then
    curl_args+=(--header "$h")
  fi
done

response="$(curl "${curl_args[@]}" --data "$payload" "$url")"

echo "[webhook_sender] accepted"
echo "$response"
