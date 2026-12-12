export interface HookGuardMcpClientOptions {
  baseUrl?: string;
  apiKey?: string;
  fetchImpl?: typeof fetch;
}

export class HookGuardHttpError extends Error {
  readonly status: number;
  readonly code: string | null;
  readonly body: unknown;

  constructor(status: number, statusText: string, body: unknown) {
    const record = body && typeof body === 'object' ? (body as Record<string, unknown>) : null;
    const message =
      record && typeof record.error === 'string'
        ? record.error
        : `HookGuard API request failed with HTTP ${status} ${statusText}`;
    super(message);
    this.name = 'HookGuardHttpError';
    this.status = status;
    this.code = record && typeof record.code === 'string' ? record.code : null;
    this.body = body;
  }
}

function buildUrl(baseUrl: string, path: string, query?: Record<string, unknown>): string {
  const normalizedBase = baseUrl.endsWith('/') ? baseUrl : `${baseUrl}/`;
  const normalizedPath = path.startsWith('/') ? path.slice(1) : path;
  const url = new URL(normalizedPath, normalizedBase);
  if (query) {
    for (const [key, value] of Object.entries(query)) {
      if (value === undefined || value === null || value === '') {
        continue;
      }
      url.searchParams.set(key, String(value));
    }
  }
  return url.toString();
}

export class HookGuardMcpClient {
  readonly baseUrl: string;
  private readonly apiKey: string | undefined;
  private readonly fetchImpl: typeof fetch;

  constructor(options: HookGuardMcpClientOptions = {}) {
    this.baseUrl = (options.baseUrl ?? process.env.HOOKGUARD_URL ?? 'http://localhost:3000').replace(
      /\/+$/,
      '',
    );
    this.apiKey = options.apiKey ?? process.env.HOOKGUARD_API_KEY?.trim() ?? undefined;
    this.fetchImpl = options.fetchImpl ?? fetch;
  }

  hasApiKey(): boolean {
    return Boolean(this.apiKey);
  }

  private async request<T>(
    path: string,
    init: {
      method?: 'GET' | 'POST' | 'PATCH' | 'DELETE';
      query?: Record<string, unknown>;
      body?: unknown;
      requireAuth?: boolean;
    } = {},
  ): Promise<T> {
    if (init.requireAuth !== false && !this.apiKey) {
      throw new HookGuardHttpError(401, 'Unauthorized', {
        error:
          'HOOKGUARD_API_KEY is not configured. Pass -e HOOKGUARD_API_KEY=<key> when registering the HookGuard MCP server.',
        code: 'MISSING_API_KEY',
      });
    }

    const headers: Record<string, string> = {
      Accept: 'application/json',
    };
    if (this.apiKey) {
      headers.Authorization = `Bearer ${this.apiKey}`;
    }
    let serializedBody: string | undefined;
    if (init.body !== undefined) {
      headers['Content-Type'] = 'application/json';
      serializedBody = JSON.stringify(init.body);
    }

    const url = buildUrl(this.baseUrl, path, init.query);
    const response = await this.fetchImpl(url, {
      method: init.method ?? 'GET',
      headers,
      body: serializedBody,
      signal: AbortSignal.timeout(25_000),
    });

    const text = await response.text();
    let parsed: unknown = null;
    if (text) {
      try {
        parsed = JSON.parse(text);
      } catch {
        parsed = text;
      }
    }

    if (!response.ok) {
      throw new HookGuardHttpError(response.status, response.statusText, parsed);
    }
    return (parsed ?? {}) as T;
  }

  async getHealthSnapshot(windowMinutes = 60): Promise<Record<string, unknown>> {
    const [healthz, readyz] = await Promise.all([
      this.request<Record<string, unknown>>('/api/healthz', { requireAuth: false }).catch((err) => ({
        ok: false,
        error: err instanceof Error ? err.message : String(err),
      })),
      this.request<Record<string, unknown>>('/api/readyz', { requireAuth: false }).catch((err) => ({
        ok: false,
        error: err instanceof Error ? err.message : String(err),
      })),
    ]);

    let auth: Record<string, unknown> | null = null;
    let summary: Record<string, unknown> | null = null;
    let diagnostics: Record<string, unknown> | null = null;

    if (this.hasApiKey()) {
      [auth, summary, diagnostics] = await Promise.all([
        this.request<Record<string, unknown>>('/api/auth/check').catch((err) => ({
          authenticated: false,
          error: err instanceof Error ? err.message : String(err),
        })),
        this.request<Record<string, unknown>>('/api/dashboard/summary', {
          query: { window_minutes: windowMinutes },
        }).catch((err) => ({
          error: err instanceof Error ? err.message : String(err),
        })),
        this.request<Record<string, unknown>>('/api/dlq/diagnose').catch(() => null),
      ]);
    }

    return {
      management_url: this.baseUrl,
      api_key_configured: this.hasApiKey(),
      healthz,
      readyz,
      auth,
      summary,
      ai_diagnostics: diagnostics,
    };
  }

  listEndpoints(): Promise<Array<Record<string, unknown>>> {
    return this.request<Array<Record<string, unknown>>>('/api/endpoints');
  }

  getEndpoint(endpointId: string): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>(`/api/endpoints/${encodeURIComponent(endpointId)}`);
  }

  createEndpoint(body: Record<string, unknown>): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>('/api/endpoints', {
      method: 'POST',
      body,
    });
  }

  updateEndpoint(endpointId: string, body: Record<string, unknown>): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>(`/api/endpoints/${encodeURIComponent(endpointId)}`, {
      method: 'PATCH',
      body,
    });
  }

  listEndpointEvents(
    endpointId: string,
    query?: { limit?: number; status?: string; search?: string },
  ): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>(
      `/api/endpoints/${encodeURIComponent(endpointId)}/events`,
      { query },
    );
  }

  listDlq(query: {
    limit?: number;
    cursor?: string;
    reason?: string;
    endpoint?: string;
    replayable_only?: boolean;
  }): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>('/api/dlq', { query });
  }

  inspectEvent(eventId: string, previewBytes?: number): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>(
      `/api/events/${encodeURIComponent(eventId)}/details`,
      {
        query: previewBytes ? { preview_bytes: previewBytes } : undefined,
      },
    );
  }

  inspectDelivery(deliveryId: string, previewBytes?: number): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>(
      `/api/v1/deliveries/${encodeURIComponent(deliveryId)}`,
      {
        query: previewBytes ? { preview_bytes: previewBytes } : undefined,
      },
    );
  }

  replayDelivery(deliveryId: string): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>(
      `/api/v1/deliveries/${encodeURIComponent(deliveryId)}/replay`,
      {
        method: 'POST',
      },
    );
  }

  sendTestDelivery(
    endpointId: string,
    body: { http_method?: 'POST' | 'PUT' | 'PATCH'; payload?: Record<string, unknown> },
  ): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>(
      `/api/endpoints/${encodeURIComponent(endpointId)}/test-delivery`,
      {
        method: 'POST',
        body,
      },
    );
  }

  diagnoseDlq(body: {
    delivery_id?: string;
    event_id?: string;
    dlq_reason?: string;
    dlq_error?: string;
    mode?: 'ai' | 'heuristic' | 'auto';
  }): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>('/api/dlq/diagnose', {
      method: 'POST',
      body,
    });
  }

  exportConfig(): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>('/api/endpoints/export');
  }

  simulateFilter(body: {
    provider?: string;
    headers?: Record<string, string | string[]>;
    payload?: string | Record<string, unknown>;
    filter_rules?: Record<string, unknown> | null;
    dedupe_window_sec?: number;
  }): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>('/api/playground/simulate', {
      method: 'POST',
      body,
    });
  }
}
