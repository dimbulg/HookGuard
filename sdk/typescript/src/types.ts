export type AuthRole = 'admin' | 'readonly';

export type AuthPermission =
  | 'management:write'
  | 'endpoints:read'
  | 'endpoints:write'
  | 'events:read'
  | 'events:payload:read'
  | 'deliveries:replay'
  | 'audit:read'
  | 'session:logout';

export type DeliveryStatus = 'PENDING' | 'SUCCESS' | 'FAILED' | 'FILTERED' | 'PENDING_RETRY' | 'RETRY_IN_PROGRESS';
export type PayloadEncoding = 'utf8' | 'base64' | 'unavailable';
export type IngressProvider =
  | 'generic'
  | 'stripe'
  | 'github'
  | 'shopify'
  | 'slack'
  | 'standard_webhooks'
  | 'linear'
  | 'discord'
  | 'paddle'
  | 'twitch'
  | 'gitlab'
  | 'sentry';

export type EndpointFilterCondition = {
  path: string;
  op: 'eq' | 'neq' | 'exists' | 'not_exists' | 'prefix' | 'contains' | 'in' | 'gt' | 'gte' | 'lt' | 'lte';
  value?: unknown;
};

export type EndpointFilterRules = {
  match_mode?: 'all' | 'any';
  event_types?: string[];
  conditions?: EndpointFilterCondition[];
};

export type ErrorResponse = {
  error: string;
  code?: string;
};

export type IngestAccepted = {
  delivery_id: string;
  deduplicated?: boolean;
};

export type AuthIdentity = {
  authenticated: true;
  role: AuthRole;
  permissions: AuthPermission[];
  endpoint_slugs: string[];
  organization_id: string;
};

export type Endpoint = {
  id: string;
  slug: string;
  target_url: string;
  fanout_target_urls?: string[];
  fanout_target_count?: number;
  is_active: boolean;
  hmac_enabled: boolean;
  ingress_provider?: IngressProvider;
  ingress_timestamp_tolerance_sec?: number | null;
  ingress_dedupe_window_sec?: number | null;
  delivery_filter_rules?: EndpointFilterRules | null;
  delivery_timeout_ms?: number | null;
  outbound_signing_enabled?: boolean;
  outbound_custom_header_keys?: string[];
  ingress_signature_header: string | null;
  ingress_hmac_previous_active: boolean;
  ingress_hmac_secret_previous_expires_at: string | null;
  ingress_ip_allowlist: string[];
  ingress_content_type_allowlist: string[];
  ingress_method_allowlist: string[];
  ingress_max_payload_bytes: number | null;
  ingress_rate_limit_rps: number | null;
  delivery_circuit_breaker_threshold: number | null;
  delivery_circuit_breaker_open_seconds: number | null;
  created_at: string;
};

export type CreateEndpointRequest = {
  slug?: string;
  target_url: string;
  fanout_target_urls?: string[] | string;
  ingress_provider?: IngressProvider;
  ingress_timestamp_tolerance_sec?: number;
  ingress_dedupe_window_sec?: number;
  delivery_filter_rules?: EndpointFilterRules | null;
  delivery_timeout_ms?: number;
  ingress_hmac_secret?: string;
  ingress_signature_header?: string;
  outbound_signing_secret?: string;
  outbound_custom_headers?: Record<string, string>;
  ingress_ip_allowlist?: string[] | string;
  ingress_content_type_allowlist?: string[] | string;
  ingress_method_allowlist?: string[] | string;
  ingress_max_payload_bytes?: number;
  ingress_rate_limit_rps?: number;
  delivery_circuit_breaker_threshold?: number;
  delivery_circuit_breaker_open_seconds?: number;
};

export type UpdateEndpointRequest = {
  target_url?: string;
  is_active?: boolean;
  fanout_target_urls?: string[] | string;
  ingress_provider?: IngressProvider;
  ingress_timestamp_tolerance_sec?: number;
  ingress_dedupe_window_sec?: number;
  delivery_filter_rules?: EndpointFilterRules | null;
  delivery_timeout_ms?: number | null;
  ingress_hmac_secret?: string | null;
  ingress_signature_header?: string | null;
  outbound_signing_secret?: string | null;
  outbound_custom_headers?: Record<string, string> | null;
  ingress_ip_allowlist?: string[] | string;
  ingress_content_type_allowlist?: string[] | string;
  ingress_method_allowlist?: string[] | string;
  ingress_max_payload_bytes?: number | null;
  ingress_rate_limit_rps?: number | null;
  delivery_circuit_breaker_threshold?: number;
  delivery_circuit_breaker_open_seconds?: number;
};

export type ExportEndpointsManifest = {
  version: 'hookguard/v1';
  exported_at: string;
  organization_id: string;
  endpoints: Array<Record<string, unknown>>;
};

export type SyncEndpointsRequest = {
  version?: 'hookguard/v1';
  dry_run?: boolean;
  endpoints: Array<Record<string, unknown>>;
};

export type SyncEndpointsResponse = {
  version: 'hookguard/v1';
  dry_run: boolean;
  summary: {
    created: number;
    updated: number;
    unchanged: number;
  };
  changes: Array<{
    slug: string;
    action: 'create' | 'update' | 'unchanged';
    id?: string;
  }>;
};

export type SimulatePlaygroundRequest = {
  provider?: IngressProvider;
  headers?: Record<string, string | string[]>;
  payload?: string | Record<string, unknown>;
  filter_rules?: EndpointFilterRules | null;
  dedupe_window_sec?: number;
};

export type SimulatePlaygroundResponse = {
  provider: IngressProvider;
  event_type: string | null;
  idempotency_key: string;
  dedupe_enabled: boolean;
  dedupe_window_sec: number;
  filter_matched: boolean;
  filter_reason: string | null;
  delivery_outcome: 'DELIVER' | 'FILTERED';
};

export type DeleteEndpointResponse = {
  deleted: true;
  id: string;
  slug: string;
};

export type RotateEndpointHMACSecretRequest = {
  new_ingress_hmac_secret: string;
  grace_period_seconds?: number;
  ingress_signature_header?: string;
};

export type DeliverySummary = {
  total: number;
  success: number;
  failed: number;
  filtered?: number;
  pending: number;
  manual: number;
  last_status: string | null;
  last_response_status_code: number | null;
  last_attempt_at: string | null;
};

export type EventListItem = {
  id: string;
  http_method: string;
  idempotency_key?: string | null;
  payload_size_bytes: number;
  created_at: string;
  has_payload: boolean;
  payload_text?: string | null;
  payload_encoding?: PayloadEncoding;
  payload_truncated?: boolean;
  payload_preview_bytes?: number;
  delivery_summary: DeliverySummary;
};

export type EventCursor = {
  cursor_created_at: string;
  cursor_event_id: string;
};

export type EventListResponse = {
  items: EventListItem[];
  next_cursor?: EventCursor | null;
};

export type ListEndpointEventsQuery = {
  limit?: number;
  cursor_created_at?: string;
  cursor_event_id?: string;
  from?: string;
  to?: string;
  status?: 'all' | 'failed' | 'pending' | 'successful' | 'manual' | 'filtered';
  search?: string;
  include_payload_preview?: boolean;
};

export type DeliveryAttempt = {
  id: string;
  target_id?: string | null;
  target_url?: string | null;
  status: DeliveryStatus;
  response_status_code: number | null;
  response_time_ms: number | null;
  response_body: string | null;
  is_manual: boolean;
  retry_count?: number;
  next_retry_at?: string | null;
  created_at: string;
};

export type EventPayloadPreviewState = {
  payloadText: string | null;
  payloadEncoding: PayloadEncoding;
  payloadTruncated: boolean;
  payloadPreviewBytes: number;
};

export type EventDetails = {
  id: string;
  endpoint_id: string;
  endpoint_slug: string;
  endpoint_target_url: string;
  http_method: string;
  headers: Record<string, string[]>;
  query_params: Record<string, string[]>;
  payload_size_bytes: number;
  payload_retained: boolean;
  payload_encrypted: boolean;
  payload_preview: EventPayloadPreviewState | null;
  payload_preview_permission_required: boolean;
  payload_download_url: string;
  created_at: string;
  deliveries: DeliveryAttempt[];
};

export type EventPayloadPreview = {
  event_id: string;
  payload_size_bytes: number;
  max_bytes: number;
  payload_text: string | null;
  payload_encoding: PayloadEncoding;
  payload_truncated: boolean;
  payload_preview_bytes: number;
  content_type: string | null;
  download_url: string;
};

export type QueuedDeliveryResponse = {
  message: string;
  delivery_id: string;
  status: 'QUEUED' | 'PERSISTED_PENDING_RECOVERY';
  event_id?: string;
};

export type ReplayBulkResultItem = {
  delivery_id: string;
  status: number;
  replay_delivery_id: string | null;
  code: string | null;
  error: string | null;
};

export type ReplayBulkResponse = {
  message: string;
  requested_count: number;
  queued_count: number;
  failed_count: number;
  results: ReplayBulkResultItem[];
};

export type DLQItem = {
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
};

export type DLQListResponse = {
  items: DLQItem[];
  next_cursor: string | null;
};

export type ListDlqQuery = {
  limit?: number;
  cursor?: string;
  reason?: string;
  endpoint?: string;
  from?: string;
  to?: string;
  replayable_only?: boolean;
};

export type DashboardTopFailedEndpoint = {
  slug: string;
  failed_deliveries: number;
  last_failed_at: string | null;
};

export type DashboardSummary = {
  window_minutes: number;
  deliveries_total: number;
  deliveries_success: number;
  deliveries_failed: number;
  deliveries_retrying: number;
  success_rate_percent: number;
  latency_p95_ms: number | null;
  latency_p99_ms: number | null;
  queue_lag: number | null;
  queue_pending: number | null;
  retry_queue_depth: number | null;
  dlq_depth: number | null;
  top_failed_endpoints: DashboardTopFailedEndpoint[];
};

export type AuditOutcome = 'success' | 'denied' | 'error';

export type AuditLogItem = {
  id: number;
  created_at: string;
  actor_key_id: string | null;
  actor_role: AuthRole | null;
  action: string;
  resource_type: string;
  resource_id: string | null;
  outcome: AuditOutcome;
  metadata: Record<string, unknown> | null;
};

export type AuditCursor = {
  cursor_created_at: string;
  cursor_id: string;
};

export type AuditListResponse = {
  items: AuditLogItem[];
  next_cursor?: AuditCursor | null;
};

export type ListAuditQuery = {
  limit?: number;
  action?: string;
  resource_type?: string;
  outcome?: AuditOutcome;
  cursor_created_at?: string;
  cursor_id?: string;
};

export type TestDeliveryRequest = {
  http_method?: 'POST' | 'PUT' | 'PATCH';
  payload?: Record<string, unknown>;
};

export type ReplayBulkRequest = {
  delivery_ids: string[];
};

export type DeliveryDetails = {
  id: string;
  event_id: string;
  endpoint_id: string;
  endpoint_slug: string;
  endpoint_active: boolean;
  target_id: string | null;
  target_url: string;
  status: DeliveryStatus;
  response_status_code: number | null;
  response_time_ms: number | null;
  response_body: string | null;
  is_manual: boolean;
  retry_count: number;
  next_retry_at: string | null;
  created_at: string;
  event: {
    id: string;
    http_method: string;
    headers: Record<string, string[]>;
    query_params: Record<string, string[]>;
    payload_size_bytes: number;
    payload_retained: boolean;
    payload_encrypted: boolean;
    payload_preview: EventPayloadPreviewState | null;
    created_at: string;
  };
};

export type HealthProbeResponse = {
  ok: boolean;
  status: string;
};

export type DlqDiagnosticsProvider =
  | 'xai'
  | 'openai'
  | 'openrouter'
  | 'openai-compatible'
  | 'heuristic';

export type DlqDiagnosticsStatus = {
  enabled: boolean;
  provider: DlqDiagnosticsProvider;
  model: string | null;
};

export type DiagnoseDlqRequest = {
  delivery_id?: string;
  event_id?: string;
  dlq_reason?: string;
  dlq_error?: string;
  mode?: 'ai' | 'heuristic' | 'auto';
};

export type DlqDiagnosisResponse = {
  provider: DlqDiagnosticsProvider;
  model: string;
  delivery_id: string | null;
  event_id: string;
  endpoint_slug: string;
  diagnosis: {
    category: string;
    severity: 'low' | 'medium' | 'high' | 'critical';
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
};

export type HookGuardRequestOptions = {
  signal?: AbortSignal;
};

export type HookGuardClientOptions = {
  managementBaseUrl?: string;
  ingressBaseUrl?: string;
  apiKey?: string;
  fetchImpl?: typeof fetch;
  defaultHeaders?: Record<string, string>;
};
