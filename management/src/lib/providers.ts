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

export interface ProviderPreset {
  id: IngressProvider;
  label: string;
  shortLabel: string;
  defaultHeader: string;
  supportsTimestampTolerance: boolean;
  signatureSpec: string;
  secretPlaceholder: string;
  sampleEventType: string;
  sampleHeaders: Record<string, string>;
  samplePayload: Record<string, unknown>;
}

export const INGRESS_PROVIDERS: readonly ProviderPreset[] = [
  {
    id: 'generic',
    label: 'Generic HMAC-SHA256',
    shortLabel: 'Generic',
    defaultHeader: 'X-HookGuard-Signature-256',
    supportsTimestampTolerance: false,
    signatureSpec: 'HMAC-SHA256(secret, raw_body) as sha256=<hex> or <hex>',
    secretPlaceholder: 'whsec_your_shared_secret',
    sampleEventType: 'hookguard.sample',
    sampleHeaders: {
      'X-HookGuard-Event': 'hookguard.sample',
    },
    samplePayload: {
      id: 'evt_demo_001',
      type: 'hookguard.sample',
      source: 'hookguard-playground',
      data: {
        message: 'Hello from HookGuard Playground',
        environment: 'production',
      },
    },
  },
  {
    id: 'stripe',
    label: 'Stripe',
    shortLabel: 'Stripe',
    defaultHeader: 'Stripe-Signature',
    supportsTimestampTolerance: true,
    signatureSpec: 'Stripe-Signature: t=<unix>,v1=<hex(HMAC-SHA256(secret, "<t>.<body>"))>',
    secretPlaceholder: 'whsec_...',
    sampleEventType: 'payment_intent.succeeded',
    sampleHeaders: {
      'Stripe-Event-Type': 'payment_intent.succeeded',
    },
    samplePayload: {
      id: 'evt_3QxDemo9912',
      object: 'event',
      api_version: '2024-06-20',
      type: 'payment_intent.succeeded',
      data: {
        object: {
          id: 'pi_3QxDemo9912',
          amount: 4900,
          currency: 'usd',
          status: 'succeeded',
        },
      },
    },
  },
  {
    id: 'github',
    label: 'GitHub',
    shortLabel: 'GitHub',
    defaultHeader: 'X-Hub-Signature-256',
    supportsTimestampTolerance: false,
    signatureSpec: 'X-Hub-Signature-256: sha256=<hex(HMAC-SHA256(secret, body))>',
    secretPlaceholder: 'github_webhook_secret',
    sampleEventType: 'push',
    sampleHeaders: {
      'X-GitHub-Event': 'push',
      'X-GitHub-Delivery': '72d3162e-cc78-11e3-81ab-4c9367dc0958',
    },
    samplePayload: {
      ref: 'refs/heads/main',
      repository: {
        full_name: 'acme/billing-service',
        private: false,
      },
      pusher: {
        name: 'octocat',
      },
      head_commit: {
        id: '9f4a2b8c1d0e',
        message: 'fix: tighten idempotency check on invoice webhooks',
      },
    },
  },
  {
    id: 'shopify',
    label: 'Shopify',
    shortLabel: 'Shopify',
    defaultHeader: 'X-Shopify-Hmac-Sha256',
    supportsTimestampTolerance: false,
    signatureSpec: 'X-Shopify-Hmac-Sha256: base64(HMAC-SHA256(secret, body))',
    secretPlaceholder: 'shpss_...',
    sampleEventType: 'orders/create',
    sampleHeaders: {
      'X-Shopify-Topic': 'orders/create',
      'X-Shopify-Shop-Domain': 'demo-store.myshopify.com',
    },
    samplePayload: {
      id: 820982911946154500,
      order_number: 1042,
      currency: 'USD',
      total_price: '129.00',
      financial_status: 'paid',
      email: 'buyer@example.com',
    },
  },
  {
    id: 'slack',
    label: 'Slack',
    shortLabel: 'Slack',
    defaultHeader: 'X-Slack-Signature',
    supportsTimestampTolerance: true,
    signatureSpec: 'X-Slack-Signature: v0=<hex(HMAC-SHA256(secret, "v0:<ts>:<body>"))> + X-Slack-Request-Timestamp',
    secretPlaceholder: 'slack_signing_secret',
    sampleEventType: 'event_callback',
    sampleHeaders: {},
    samplePayload: {
      type: 'event_callback',
      team_id: 'T01ACME',
      event_id: 'Ev09HOOKGUARD',
      event: {
        type: 'app_mention',
        user: 'U01DEV',
        channel: 'C01OPS',
        text: '<@U01BOT> check webhook queue depth',
      },
    },
  },
  {
    id: 'standard_webhooks',
    label: 'Standard Webhooks',
    shortLabel: 'Std Webhooks',
    defaultHeader: 'webhook-signature',
    supportsTimestampTolerance: true,
    signatureSpec: 'webhook-signature: v1,<base64(HMAC-SHA256(key, "<id>.<ts>.<body>"))> (Svix, Resend, Clerk, OpenAI)',
    secretPlaceholder: 'whsec_...',
    sampleEventType: 'invoice.paid',
    sampleHeaders: {},
    samplePayload: {
      type: 'invoice.paid',
      timestamp: '2026-12-12T08:00:00Z',
      data: {
        id: 'inv_994021',
        customer_id: 'cus_acme_01',
        amount_cents: 9900,
        currency: 'USD',
      },
    },
  },
  {
    id: 'linear',
    label: 'Linear',
    shortLabel: 'Linear',
    defaultHeader: 'Linear-Signature',
    supportsTimestampTolerance: false,
    signatureSpec: 'Linear-Signature: <hex(HMAC-SHA256(secret, body))>',
    secretPlaceholder: 'lin_wh_...',
    sampleEventType: 'Issue.create',
    sampleHeaders: {
      'Linear-Event': 'Issue',
    },
    samplePayload: {
      action: 'create',
      type: 'Issue',
      data: {
        identifier: 'ENG-412',
        title: 'Monitor payment webhook p99 latency',
        priority: 2,
      },
    },
  },
  {
    id: 'discord',
    label: 'Discord (Ed25519)',
    shortLabel: 'Discord',
    defaultHeader: 'X-Signature-Ed25519',
    supportsTimestampTolerance: true,
    signatureSpec: 'Ed25519Verify(public_key_hex, "<X-Signature-Timestamp><body>", X-Signature-Ed25519)',
    secretPlaceholder: '64-char hex Ed25519 public key',
    sampleEventType: 'APPLICATION_COMMAND',
    sampleHeaders: {
      'X-HookGuard-Event': 'APPLICATION_COMMAND',
    },
    samplePayload: {
      id: '1245789012345678901',
      type: 2,
      application_id: '100000000000000000',
      data: {
        name: 'deploy-status',
        options: [{ name: 'env', value: 'production' }],
      },
    },
  },
  {
    id: 'paddle',
    label: 'Paddle Billing',
    shortLabel: 'Paddle',
    defaultHeader: 'Paddle-Signature',
    supportsTimestampTolerance: true,
    signatureSpec: 'Paddle-Signature: ts=<unix>;h1=<hex(HMAC-SHA256(secret, "<ts>:<body>"))>',
    secretPlaceholder: 'pdl_ntfset_...',
    sampleEventType: 'transaction.completed',
    sampleHeaders: {},
    samplePayload: {
      event_id: 'evt_01h9x7q8w9e0r1t2y3u4',
      event_type: 'transaction.completed',
      occurred_at: '2026-12-12T08:00:00Z',
      data: {
        id: 'txn_01h9x7q8',
        currency_code: 'USD',
        status: 'completed',
      },
    },
  },
  {
    id: 'twitch',
    label: 'Twitch EventSub',
    shortLabel: 'Twitch',
    defaultHeader: 'Twitch-Eventsub-Message-Signature',
    supportsTimestampTolerance: true,
    signatureSpec: 'Twitch-Eventsub-Message-Signature: sha256=<hex(HMAC-SHA256(secret, "<id><rfc3339_ts><body>"))>',
    secretPlaceholder: 'twitch_eventsub_secret',
    sampleEventType: 'channel.follow',
    sampleHeaders: {
      'Twitch-Eventsub-Subscription-Type': 'channel.follow',
    },
    samplePayload: {
      subscription: {
        id: 'f1c2a387-161a-49f9-a165-0f21d7a4e1c4',
        type: 'channel.follow',
        version: '2',
      },
      event: {
        user_login: 'hookguard_dev',
        broadcaster_user_login: 'acme_live',
      },
    },
  },
  {
    id: 'gitlab',
    label: 'GitLab',
    shortLabel: 'GitLab',
    defaultHeader: 'X-Gitlab-Token',
    supportsTimestampTolerance: false,
    signatureSpec: 'X-Gitlab-Token: constant-time shared token check with rotation grace window',
    secretPlaceholder: 'gitlab_webhook_token',
    sampleEventType: 'Pipeline Hook',
    sampleHeaders: {
      'X-Gitlab-Event': 'Pipeline Hook',
      'X-Gitlab-Event-UUID': '9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d',
    },
    samplePayload: {
      object_kind: 'pipeline',
      object_attributes: {
        id: 4208,
        ref: 'main',
        status: 'success',
      },
      project: {
        path_with_namespace: 'acme/hookguard',
      },
    },
  },
  {
    id: 'sentry',
    label: 'Sentry',
    shortLabel: 'Sentry',
    defaultHeader: 'Sentry-Hook-Signature',
    supportsTimestampTolerance: false,
    signatureSpec: 'Sentry-Hook-Signature: <hex(HMAC-SHA256(client_secret, body))>',
    secretPlaceholder: 'sentry_client_secret',
    sampleEventType: 'issue',
    sampleHeaders: {
      'Sentry-Hook-Resource': 'issue',
      'Request-ID': 'req_sentry_9921',
    },
    samplePayload: {
      action: 'created',
      data: {
        issue: {
          id: '5510293',
          title: 'TimeoutError: downstream billing target exceeded 5s',
          level: 'error',
        },
      },
    },
  },
] as const;

const PROVIDER_MAP = new Map<string, ProviderPreset>(
  INGRESS_PROVIDERS.map((preset) => [preset.id, preset]),
);

export function normalizeIngressProvider(raw: unknown): IngressProvider | null {
  if (raw == null || raw === '') {
    return 'generic';
  }
  if (typeof raw !== 'string') {
    return null;
  }
  const normalized = raw.trim().toLowerCase().replace(/-/g, '_');
  if (normalized === 'svix') {
    return 'standard_webhooks';
  }
  if (PROVIDER_MAP.has(normalized)) {
    return normalized as IngressProvider;
  }
  return null;
}

export function getProviderPreset(provider: string | null | undefined): ProviderPreset {
  const key = (provider ?? 'generic').trim().toLowerCase().replace(/-/g, '_');
  return PROVIDER_MAP.get(key) ?? INGRESS_PROVIDERS[0];
}

export function shellQuote(value: string): string {
  return `'${value.replace(/'/g, `'\\''`)}'`;
}

export function buildReplayCurlCommand(options: {
  url: string;
  method: string;
  headers?: Record<string, string[]>;
  payloadText?: string | null;
}): string {
  const method = (options.method || 'POST').toUpperCase();
  const lines: string[] = [`curl -X ${method} ${shellQuote(options.url)}`];

  const skip = new Set(['host', 'content-length', 'connection', 'accept-encoding']);
  for (const [name, values] of Object.entries(options.headers ?? {})) {
    if (skip.has(name.toLowerCase())) {
      continue;
    }
    for (const val of values) {
      lines.push(`  -H ${shellQuote(`${name}: ${val}`)}`);
    }
  }

  if (options.payloadText && method !== 'GET' && method !== 'HEAD') {
    lines.push(`  --data-raw ${shellQuote(options.payloadText)}`);
  }

  return lines.join(' \\\n');
}
