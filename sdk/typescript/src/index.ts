import type {
  AuditListResponse,
  AuthIdentity,
  CreateEndpointRequest,
  DashboardSummary,
  DeleteEndpointResponse,
  DeliveryDetails,
  DiagnoseDlqRequest,
  DlqDiagnosisResponse,
  DlqDiagnosticsStatus,
  DLQListResponse,
  Endpoint,
  EndpointFilterCondition,
  EndpointFilterRules,
  ErrorResponse,
  EventDetails,
  EventListResponse,
  EventPayloadPreview,
  ExportEndpointsManifest,
  HealthProbeResponse,
  HookGuardClientOptions,
  HookGuardRequestOptions,
  IngestAccepted,
  ListAuditQuery,
  ListDlqQuery,
  ListEndpointEventsQuery,
  QueuedDeliveryResponse,
  ReplayBulkRequest,
  ReplayBulkResponse,
  RotateEndpointHMACSecretRequest,
  SimulatePlaygroundRequest,
  SimulatePlaygroundResponse,
  SyncEndpointsRequest,
  SyncEndpointsResponse,
  TestDeliveryRequest,
  UpdateEndpointRequest,
} from './types.js';

export {
  signStandardWebhook,
  verifyHookGuardSignature,
  verifyStandardWebhook,
  WebhookVerificationError,
} from './verify.js';
export type {
  HeaderLookupInput,
  VerifiedStandardWebhook,
  VerifyStandardWebhookOptions,
} from './verify.js';

export type {
  AuditCursor,
  AuditListResponse,
  AuditLogItem,
  AuditOutcome,
  AuthIdentity,
  AuthPermission,
  AuthRole,
  CreateEndpointRequest,
  DashboardSummary,
  DashboardTopFailedEndpoint,
  DeleteEndpointResponse,
  DeliveryAttempt,
  DeliveryDetails,
  DeliveryStatus,
  DeliverySummary,
  DiagnoseDlqRequest,
  DlqDiagnosisResponse,
  DlqDiagnosticsProvider,
  DlqDiagnosticsStatus,
  DLQItem,
  DLQListResponse,
  Endpoint,
  EndpointFilterCondition,
  EndpointFilterRules,
  ErrorResponse,
  EventCursor,
  EventDetails,
  EventListItem,
  EventListResponse,
  EventPayloadPreview,
  EventPayloadPreviewState,
  ExportEndpointsManifest,
  HealthProbeResponse,
  HookGuardClientOptions,
  HookGuardRequestOptions,
  IngestAccepted,
  IngressProvider,
  ListAuditQuery,
  ListDlqQuery,
  ListEndpointEventsQuery,
  PayloadEncoding,
  QueuedDeliveryResponse,
  ReplayBulkRequest,
  ReplayBulkResponse,
  ReplayBulkResultItem,
  RotateEndpointHMACSecretRequest,
  SimulatePlaygroundRequest,
  SimulatePlaygroundResponse,
  SyncEndpointsRequest,
  SyncEndpointsResponse,
  TestDeliveryRequest,
  UpdateEndpointRequest,
} from './types.js';

function ensureTrailingSlash(value: string): string {
  return value.endsWith('/') ? value : `${value}/`;
}

function stripLeadingSlash(value: string): string {
  return value.startsWith('/') ? value.slice(1) : value;
}

function makeURL(baseURL: string, path: string, query?: Record<string, unknown>): string {
  const url = new URL(stripLeadingSlash(path), ensureTrailingSlash(baseURL));
  if (query) {
    for (const [key, rawValue] of Object.entries(query)) {
      if (rawValue === null || rawValue === undefined || rawValue === '') {
        continue;
      }
      if (Array.isArray(rawValue)) {
        for (const item of rawValue) {
          if (item === null || item === undefined || item === '') {
            continue;
          }
          url.searchParams.append(key, String(item));
        }
        continue;
      }
      url.searchParams.set(key, String(rawValue));
    }
  }
  return url.toString();
}

async function readBodyOrNull(response: Response): Promise<unknown> {
  const text = await response.text();
  if (!text) {
    return null;
  }
  try {
    return JSON.parse(text) as unknown;
  } catch {
    return text;
  }
}

export class HookGuardApiError extends Error {
  readonly status: number;
  readonly statusText: string;
  readonly body: unknown;
  readonly responseHeaders: Headers;

  constructor(response: Response, body: unknown) {
    const errorMessage =
      typeof body === 'object' && body && 'error' in body && typeof (body as { error: unknown }).error === 'string'
        ? (body as { error: string }).error
        : `HookGuard request failed: ${response.status} ${response.statusText}`;
    super(errorMessage);
    this.name = 'HookGuardApiError';
    this.status = response.status;
    this.statusText = response.statusText;
    this.body = body;
    this.responseHeaders = response.headers;
  }
}

export class HookGuardClient {
  private readonly managementBaseUrl: string;
  private readonly ingressBaseUrl: string;
  private readonly apiKey: string | undefined;
  private readonly fetchImpl: typeof fetch;
  private readonly defaultHeaders: Record<string, string>;

  constructor(options: HookGuardClientOptions = {}) {
    this.managementBaseUrl = options.managementBaseUrl ?? 'http://localhost:3000';
    this.ingressBaseUrl = options.ingressBaseUrl ?? 'http://localhost:8080';
    this.apiKey = options.apiKey;
    this.fetchImpl = options.fetchImpl ?? fetch;
    this.defaultHeaders = options.defaultHeaders ?? {};
  }

  private buildHeaders(contentType?: string): Headers {
    const headers = new Headers(this.defaultHeaders);
    if (contentType) {
      headers.set('Content-Type', contentType);
    }
    if (this.apiKey && !headers.has('Authorization')) {
      headers.set('Authorization', `Bearer ${this.apiKey}`);
    }
    return headers;
  }

  private async jsonRequest<T>(
    baseUrl: string,
    path: string,
    init: RequestInit,
    options?: HookGuardRequestOptions,
    query?: Record<string, unknown>,
  ): Promise<T> {
    const url = makeURL(baseUrl, path, query);
    const requestInit: RequestInit = { ...init };
    if (options?.signal) {
      requestInit.signal = options.signal;
    }
    const response = await this.fetchImpl(url, requestInit);
    const body = await readBodyOrNull(response);
    if (!response.ok) {
      throw new HookGuardApiError(response, body);
    }
    return (body ?? {}) as T;
  }

  ingestWebhook(slug: string, payload: Record<string, unknown>, options?: HookGuardRequestOptions): Promise<IngestAccepted> {
    return this.jsonRequest<IngestAccepted>(
      this.ingressBaseUrl,
      `/i/${encodeURIComponent(slug)}`,
      {
        method: 'POST',
        headers: this.buildHeaders('application/json'),
        body: JSON.stringify(payload),
      },
      options,
    );
  }

  authCheck(options?: HookGuardRequestOptions): Promise<AuthIdentity> {
    return this.jsonRequest<AuthIdentity>(
      this.managementBaseUrl,
      '/api/auth/check',
      {
        method: 'GET',
        headers: this.buildHeaders(),
      },
      options,
    );
  }

  login(key: string, options?: HookGuardRequestOptions): Promise<AuthIdentity> {
    return this.jsonRequest<AuthIdentity>(
      this.managementBaseUrl,
      '/api/auth/login',
      {
        method: 'POST',
        headers: this.buildHeaders('application/json'),
        body: JSON.stringify({ key }),
      },
      options,
    );
  }

  logout(options?: HookGuardRequestOptions): Promise<{ ok: boolean }> {
    return this.jsonRequest<{ ok: boolean }>(
      this.managementBaseUrl,
      '/api/auth/logout',
      {
        method: 'POST',
        headers: this.buildHeaders(),
      },
      options,
    );
  }

  listEndpoints(options?: HookGuardRequestOptions): Promise<Endpoint[]> {
    return this.jsonRequest<Endpoint[]>(
      this.managementBaseUrl,
      '/api/endpoints',
      {
        method: 'GET',
        headers: this.buildHeaders(),
      },
      options,
    );
  }

  createEndpoint(body: CreateEndpointRequest, options?: HookGuardRequestOptions): Promise<Endpoint> {
    return this.jsonRequest<Endpoint>(
      this.managementBaseUrl,
      '/api/endpoints',
      {
        method: 'POST',
        headers: this.buildHeaders('application/json'),
        body: JSON.stringify(body),
      },
      options,
    );
  }

  getEndpoint(endpointId: string, options?: HookGuardRequestOptions): Promise<Endpoint> {
    return this.jsonRequest<Endpoint>(
      this.managementBaseUrl,
      `/api/endpoints/${encodeURIComponent(endpointId)}`,
      {
        method: 'GET',
        headers: this.buildHeaders(),
      },
      options,
    );
  }

  updateEndpoint(
    endpointId: string,
    body: UpdateEndpointRequest,
    options?: HookGuardRequestOptions,
  ): Promise<Endpoint> {
    return this.jsonRequest<Endpoint>(
      this.managementBaseUrl,
      `/api/endpoints/${encodeURIComponent(endpointId)}`,
      {
        method: 'PATCH',
        headers: this.buildHeaders('application/json'),
        body: JSON.stringify(body),
      },
      options,
    );
  }

  deleteEndpoint(
    endpointId: string,
    options?: HookGuardRequestOptions,
  ): Promise<DeleteEndpointResponse> {
    return this.jsonRequest<DeleteEndpointResponse>(
      this.managementBaseUrl,
      `/api/endpoints/${encodeURIComponent(endpointId)}`,
      {
        method: 'DELETE',
        headers: this.buildHeaders(),
      },
      options,
    );
  }

  rotateEndpointHMACSecret(
    endpointId: string,
    body: RotateEndpointHMACSecretRequest,
    options?: HookGuardRequestOptions,
  ): Promise<Endpoint> {
    return this.jsonRequest<Endpoint>(
      this.managementBaseUrl,
      `/api/endpoints/${encodeURIComponent(endpointId)}/hmac/rotate`,
      {
        method: 'POST',
        headers: this.buildHeaders('application/json'),
        body: JSON.stringify(body),
      },
      options,
    );
  }

  listEndpointEvents(endpointId: string, query?: ListEndpointEventsQuery, options?: HookGuardRequestOptions): Promise<EventListResponse> {
    return this.jsonRequest<EventListResponse>(
      this.managementBaseUrl,
      `/api/endpoints/${encodeURIComponent(endpointId)}/events`,
      {
        method: 'GET',
        headers: this.buildHeaders(),
      },
      options,
      query,
    );
  }

  createTestDelivery(endpointId: string, body?: TestDeliveryRequest, options?: HookGuardRequestOptions): Promise<QueuedDeliveryResponse> {
    return this.jsonRequest<QueuedDeliveryResponse>(
      this.managementBaseUrl,
      `/api/endpoints/${encodeURIComponent(endpointId)}/test-delivery`,
      {
        method: 'POST',
        headers: this.buildHeaders('application/json'),
        body: JSON.stringify(body ?? {}),
      },
      options,
    );
  }

  getEventDetails(eventId: string, previewBytes?: number, options?: HookGuardRequestOptions): Promise<EventDetails> {
    return this.jsonRequest<EventDetails>(
      this.managementBaseUrl,
      `/api/events/${encodeURIComponent(eventId)}/details`,
      {
        method: 'GET',
        headers: this.buildHeaders(),
      },
      options,
      previewBytes ? { preview_bytes: previewBytes } : undefined,
    );
  }

  previewEventPayload(eventId: string, maxBytes?: number, options?: HookGuardRequestOptions): Promise<EventPayloadPreview> {
    return this.jsonRequest<EventPayloadPreview>(
      this.managementBaseUrl,
      `/api/events/${encodeURIComponent(eventId)}/preview`,
      {
        method: 'GET',
        headers: this.buildHeaders(),
      },
      options,
      maxBytes ? { max_bytes: maxBytes } : undefined,
    );
  }

  async downloadEventPayload(eventId: string, options?: HookGuardRequestOptions): Promise<Blob> {
    const requestInit: RequestInit = {
      method: 'GET',
      headers: this.buildHeaders(),
    };
    if (options?.signal) {
      requestInit.signal = options.signal;
    }
    const response = await this.fetchImpl(
      makeURL(this.managementBaseUrl, `/api/events/${encodeURIComponent(eventId)}/payload`),
      requestInit,
    );
    if (!response.ok) {
      const body = await readBodyOrNull(response);
      throw new HookGuardApiError(response, body);
    }
    return response.blob();
  }

  getDeliveryDetails(deliveryId: string, previewBytes?: number, options?: HookGuardRequestOptions): Promise<DeliveryDetails> {
    return this.jsonRequest<DeliveryDetails>(
      this.managementBaseUrl,
      `/api/v1/deliveries/${encodeURIComponent(deliveryId)}`,
      {
        method: 'GET',
        headers: this.buildHeaders(),
      },
      options,
      previewBytes ? { preview_bytes: previewBytes } : undefined,
    );
  }

  replayDelivery(deliveryId: string, options?: HookGuardRequestOptions): Promise<QueuedDeliveryResponse> {
    return this.jsonRequest<QueuedDeliveryResponse>(
      this.managementBaseUrl,
      `/api/v1/deliveries/${encodeURIComponent(deliveryId)}/replay`,
      {
        method: 'POST',
        headers: this.buildHeaders(),
      },
      options,
    );
  }

  replayDeliveriesBulk(request: ReplayBulkRequest, options?: HookGuardRequestOptions): Promise<ReplayBulkResponse> {
    return this.jsonRequest<ReplayBulkResponse>(
      this.managementBaseUrl,
      '/api/v1/deliveries/replay-bulk',
      {
        method: 'POST',
        headers: this.buildHeaders('application/json'),
        body: JSON.stringify(request),
      },
      options,
    );
  }

  listDlqItems(query?: ListDlqQuery, options?: HookGuardRequestOptions): Promise<DLQListResponse> {
    return this.jsonRequest<DLQListResponse>(
      this.managementBaseUrl,
      '/api/dlq',
      {
        method: 'GET',
        headers: this.buildHeaders(),
      },
      options,
      query,
    );
  }

  getDlqDiagnosticsStatus(options?: HookGuardRequestOptions): Promise<DlqDiagnosticsStatus> {
    return this.jsonRequest<DlqDiagnosticsStatus>(
      this.managementBaseUrl,
      '/api/dlq/diagnose',
      {
        method: 'GET',
        headers: this.buildHeaders(),
      },
      options,
    );
  }

  diagnoseDlq(request: DiagnoseDlqRequest, options?: HookGuardRequestOptions): Promise<DlqDiagnosisResponse> {
    return this.jsonRequest<DlqDiagnosisResponse>(
      this.managementBaseUrl,
      '/api/dlq/diagnose',
      {
        method: 'POST',
        headers: this.buildHeaders('application/json'),
        body: JSON.stringify(request),
      },
      options,
    );
  }

  getManagementHealth(options?: HookGuardRequestOptions): Promise<HealthProbeResponse> {
    return this.jsonRequest<HealthProbeResponse>(
      this.managementBaseUrl,
      '/api/healthz',
      {
        method: 'GET',
        headers: this.buildHeaders(),
      },
      options,
    );
  }

  getManagementReadiness(options?: HookGuardRequestOptions): Promise<HealthProbeResponse> {
    return this.jsonRequest<HealthProbeResponse>(
      this.managementBaseUrl,
      '/api/readyz',
      {
        method: 'GET',
        headers: this.buildHeaders(),
      },
      options,
    );
  }

  getDashboardSummary(windowMinutes?: number, options?: HookGuardRequestOptions): Promise<DashboardSummary> {
    return this.jsonRequest<DashboardSummary>(
      this.managementBaseUrl,
      '/api/dashboard/summary',
      {
        method: 'GET',
        headers: this.buildHeaders(),
      },
      options,
      windowMinutes ? { window_minutes: windowMinutes } : undefined,
    );
  }

  listAuditEvents(query?: ListAuditQuery, options?: HookGuardRequestOptions): Promise<AuditListResponse> {
    return this.jsonRequest<AuditListResponse>(
      this.managementBaseUrl,
      '/api/audit',
      {
        method: 'GET',
        headers: this.buildHeaders(),
      },
      options,
      query,
    );
  }

  exportEndpoints(options?: HookGuardRequestOptions): Promise<ExportEndpointsManifest> {
    return this.jsonRequest<ExportEndpointsManifest>(
      this.managementBaseUrl,
      '/api/endpoints/export',
      {
        method: 'GET',
        headers: this.buildHeaders(),
      },
      options,
    );
  }

  syncEndpoints(request: SyncEndpointsRequest, options?: HookGuardRequestOptions): Promise<SyncEndpointsResponse> {
    return this.jsonRequest<SyncEndpointsResponse>(
      this.managementBaseUrl,
      '/api/endpoints/sync',
      {
        method: 'POST',
        headers: this.buildHeaders('application/json'),
        body: JSON.stringify(request),
      },
      options,
    );
  }

  simulatePlayground(
    request: SimulatePlaygroundRequest,
    options?: HookGuardRequestOptions,
  ): Promise<SimulatePlaygroundResponse> {
    return this.jsonRequest<SimulatePlaygroundResponse>(
      this.managementBaseUrl,
      '/api/playground/simulate',
      {
        method: 'POST',
        headers: this.buildHeaders('application/json'),
        body: JSON.stringify(request),
      },
      options,
    );
  }
}

export function asErrorResponse(value: unknown): ErrorResponse | null {
  if (!value || typeof value !== 'object' || !("error" in value)) {
    return null;
  }
  const candidate = value as { error?: unknown; code?: unknown };
  if (typeof candidate.error !== 'string') {
    return null;
  }
  if (typeof candidate.code === 'string') {
    return {
      error: candidate.error,
      code: candidate.code,
    };
  }
  return { error: candidate.error };
}
