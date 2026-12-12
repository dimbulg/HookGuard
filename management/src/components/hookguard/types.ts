export type AuthRole = "admin" | "readonly";
export type AuthPermission =
  | "management:write"
  | "endpoints:read"
  | "endpoints:write"
  | "events:read"
  | "events:payload:read"
  | "deliveries:replay"
  | "audit:read"
  | "session:logout";

export interface Delivery {
  id: string;
  target_id?: string | null;
  target_url?: string | null;
  status: "PENDING" | "SUCCESS" | "FAILED" | "FILTERED" | "PENDING_RETRY" | "RETRY_IN_PROGRESS";
  response_status_code: number | null;
  response_time_ms: number | null;
  response_body: string | null;
  is_manual: boolean;
  retry_count?: number;
  next_retry_at?: string | null;
  created_at: string;
}

export interface DeliverySummary {
  total: number;
  success: number;
  failed: number;
  filtered?: number;
  pending: number;
  manual: number;
  last_status: string | null;
  last_response_status_code: number | null;
  last_attempt_at: string | null;
}

export interface PayloadPreviewState {
  payload_text: string | null;
  payload_encoding: "utf8" | "base64" | "unavailable";
  payload_truncated: boolean;
  payload_preview_bytes: number;
  payload_size_bytes: number;
  content_type: string | null;
  download_url: string | null;
}

export interface WebhookEventListItem {
  id: string;
  http_method: string;
  idempotency_key?: string | null;
  payload_size_bytes: number;
  created_at: string;
  has_payload: boolean;
  delivery_summary: DeliverySummary;
  payload_text: string | null;
  payload_encoding?: "utf8" | "base64" | "unavailable";
  payload_truncated?: boolean;
  payload_preview_bytes?: number;
}

export interface WebhookEventDetails {
  id: string;
  endpoint_id: string;
  endpoint_slug: string;
  endpoint_target_url: string;
  http_method: string;
  idempotency_key?: string | null;
  headers: Record<string, string[]>;
  query_params: Record<string, string[]>;
  payload_size_bytes: number;
  payload_retained: boolean;
  payload_encrypted: boolean;
  payload_preview: {
    payloadText: string | null;
    payloadEncoding: "utf8" | "base64" | "unavailable";
    payloadTruncated: boolean;
    payloadPreviewBytes: number;
  } | null;
  payload_preview_permission_required: boolean;
  payload_download_url: string;
  created_at: string;
  deliveries: Delivery[];
}

export interface DeliveryAttemptDiff {
  from_delivery_id: string;
  to_delivery_id: string;
  changed_status: boolean;
  changed_response_code: boolean;
  changed_response_time: boolean;
  changed_manual_flag: boolean;
}

export interface WebhookEvent {
  id: string;
  http_method: string;
  headers: Record<string, string[]>;
  query_params: Record<string, string[]>;
  payload_size_bytes: number;
  payload_text: string | null;
  payload_encoding?: "utf8" | "base64" | "unavailable";
  payload_truncated?: boolean;
  payload_preview_bytes?: number;
  created_at: string;
  deliveries: Delivery[];
}

export interface EndpointFilterCondition {
  path: string;
  op: "eq" | "neq" | "exists" | "not_exists" | "prefix" | "contains" | "in" | "gt" | "gte" | "lt" | "lte";
  value?: unknown;
}

export interface EndpointFilterRules {
  match_mode?: "all" | "any";
  event_types?: string[];
  conditions?: EndpointFilterCondition[];
}

export interface Endpoint {
  id: string;
  slug: string;
  target_url: string;
  fanout_target_urls?: string[];
  fanout_target_count?: number;
  is_active: boolean;
  hmac_enabled: boolean;
  ingress_provider?:
    | "generic"
    | "stripe"
    | "github"
    | "shopify"
    | "slack"
    | "standard_webhooks"
    | "linear"
    | "discord"
    | "paddle"
    | "twitch"
    | "gitlab"
    | "sentry";
  ingress_timestamp_tolerance_sec?: number | null;
  ingress_dedupe_window_sec?: number | null;
  delivery_filter_rules?: EndpointFilterRules | null;
  delivery_timeout_ms?: number | null;
  outbound_signing_enabled?: boolean;
  outbound_custom_header_keys?: string[];
  ingress_signature_header: string | null;
  ingress_hmac_previous_active?: boolean;
  ingress_hmac_secret_previous_expires_at?: string | null;
  ingress_ip_allowlist: string[];
  ingress_content_type_allowlist: string[];
  ingress_method_allowlist?: string[];
  ingress_max_payload_bytes?: number | null;
  ingress_rate_limit_rps?: number | null;
  delivery_circuit_breaker_threshold?: number | null;
  delivery_circuit_breaker_open_seconds?: number | null;
  created_at: string;
}

export interface DashboardSummaryTopEndpoint {
  slug: string;
  failed_deliveries: number;
  last_failed_at: string | null;
}

export interface DashboardSummary {
  window_minutes: number;
  deliveries_total: number;
  deliveries_success: number;
  deliveries_failed: number;
  deliveries_filtered?: number;
  deliveries_retrying: number;
  success_rate_percent: number;
  latency_p95_ms: number | null;
  latency_p99_ms: number | null;
  queue_lag: number | null;
  queue_pending: number | null;
  retry_queue_depth: number | null;
  dlq_depth: number | null;
  top_failed_endpoints: DashboardSummaryTopEndpoint[];
}

export interface DLQItem {
  stream_id: string;
  failed_at: string | null;
  reason: string;
  error: string | null;
  source_stream: string | null;
  source_consumer: string | null;
  message_id: string | null;
  target_url: string | null;
  slug: string | null;
  delivery_id: string | null;
  event_id: string | null;
  replayable: boolean;
}

export interface DLQDiagnosisPayload {
  provider: "xai" | "openai" | "openrouter" | "openai-compatible" | "heuristic";
  model: string;
  delivery_id: string | null;
  event_id: string;
  endpoint_slug: string;
  diagnosis: {
    category: string;
    severity: "low" | "medium" | "high" | "critical";
    summary: string;
    root_cause: string;
    safe_to_replay: boolean;
    replay_guidance: string;
    remediation_steps: string[];
  };
  redaction: {
    headers_redacted: number;
    query_params_redacted: number;
    sensitive_fields_scrubbed: number;
    payload_truncated: boolean;
    payload_bytes_sent: number;
    response_body_truncated: boolean;
  };
}

export type AuditOutcome = "success" | "denied" | "error";

export interface AuditLogItem {
  id: number;
  created_at: string;
  actor_key_id: string | null;
  actor_role: AuthRole | null;
  action: string;
  resource_type: string;
  resource_id: string | null;
  outcome: AuditOutcome;
  metadata: Record<string, unknown> | null;
}
