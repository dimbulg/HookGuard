export class WebhookVerificationError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = 'WebhookVerificationError';
    this.code = code;
  }
}

export type HeaderLookupInput =
  | Headers
  | Record<string, string | string[] | undefined>;

export type VerifyStandardWebhookOptions = {
  /** Maximum allowed timestamp skew in seconds (default: 300). */
  toleranceSeconds?: number;
  /** Override current time in Unix seconds (useful in unit tests). */
  nowUnixSeconds?: number;
};

export type VerifiedStandardWebhook = {
  webhookId: string;
  timestamp: number;
};

const encoder = new TextEncoder();

function base64ToBytes(b64: string): Uint8Array {
  const normalized = b64.replace(/-/g, '+').replace(/_/g, '/');
  const padded = normalized + '='.repeat((4 - (normalized.length % 4)) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function bytesToBase64(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]!);
  }
  return btoa(binary);
}

function hexToBytes(hex: string): Uint8Array | null {
  if (hex.length % 2 !== 0 || !/^[0-9a-f]+$/i.test(hex)) {
    return null;
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a[i]! ^ b[i]!;
  }
  return diff === 0;
}

function toBytes(payload: string | Uint8Array): Uint8Array {
  return typeof payload === 'string' ? encoder.encode(payload) : payload;
}

function concatBytes(prefix: Uint8Array, body: Uint8Array): Uint8Array {
  const out = new Uint8Array(prefix.length + body.length);
  out.set(prefix, 0);
  out.set(body, prefix.length);
  return out;
}

function decodeStandardWebhookKey(secret: string): Uint8Array {
  const trimmed = secret.trim();
  if (!trimmed) {
    throw new WebhookVerificationError('INVALID_SECRET', 'Signing secret must not be empty');
  }
  if (trimmed.startsWith('whsec_')) {
    const raw = base64ToBytes(trimmed.slice('whsec_'.length));
    if (raw.length === 0) {
      throw new WebhookVerificationError('INVALID_SECRET', 'Decoded whsec_ secret is empty');
    }
    return raw;
  }
  return encoder.encode(trimmed);
}

async function hmacSha256(keyBytes: Uint8Array, data: Uint8Array): Promise<Uint8Array> {
  const key = await crypto.subtle.importKey(
    'raw',
    keyBytes as BufferSource,
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const sig = await crypto.subtle.sign('HMAC', key, data as BufferSource);
  return new Uint8Array(sig);
}

function getHeader(headers: HeaderLookupInput, name: string): string {
  if (headers instanceof Headers) {
    return (headers.get(name) ?? '').trim();
  }
  const target = name.toLowerCase();
  for (const [key, value] of Object.entries(headers)) {
    if (key.toLowerCase() !== target) continue;
    if (Array.isArray(value)) return (value[0] ?? '').trim();
    if (typeof value === 'string') return value.trim();
  }
  return '';
}

/**
 * Signs a payload according to the Standard Webhooks v1.0 specification.
 * Runtime-agnostic Web Crypto implementation (Node 20+, Cloudflare Workers, Vercel Edge, Deno, Bun).
 */
export async function signStandardWebhook(
  payload: string | Uint8Array,
  secret: string,
  options: { webhookId: string; timestamp?: number },
): Promise<{
  'webhook-id': string;
  'webhook-timestamp': string;
  'webhook-signature': string;
}> {
  const key = decodeStandardWebhookKey(secret);
  const ts = Math.trunc(options.timestamp ?? Math.floor(Date.now() / 1000));
  const signedContent = concatBytes(encoder.encode(`${options.webhookId}.${ts}.`), toBytes(payload));
  const digest = await hmacSha256(key, signedContent);
  return {
    'webhook-id': options.webhookId,
    'webhook-timestamp': String(ts),
    'webhook-signature': `v1,${bytesToBase64(digest)}`,
  };
}

/**
 * Verifies HookGuard outbound Standard Webhooks v1.0 headers (`webhook-id`,
 * `webhook-timestamp`, `webhook-signature`) using constant-time HMAC comparison
 * and replay-attack timestamp protection.
 */
export async function verifyStandardWebhook(
  payload: string | Uint8Array,
  headers: HeaderLookupInput,
  secret: string | string[],
  options: VerifyStandardWebhookOptions = {},
): Promise<VerifiedStandardWebhook> {
  const webhookId = getHeader(headers, 'webhook-id');
  const timestampRaw = getHeader(headers, 'webhook-timestamp');
  const signatureHeader = getHeader(headers, 'webhook-signature');

  if (!webhookId || !timestampRaw || !signatureHeader) {
    throw new WebhookVerificationError(
      'MISSING_HEADERS',
      'Missing required Standard Webhooks headers (webhook-id, webhook-timestamp, webhook-signature)',
    );
  }

  const timestamp = Number.parseInt(timestampRaw, 10);
  if (!Number.isFinite(timestamp) || timestamp <= 0) {
    throw new WebhookVerificationError('INVALID_TIMESTAMP', 'Invalid webhook-timestamp header');
  }

  const tolerance = options.toleranceSeconds ?? 300;
  const now = options.nowUnixSeconds ?? Math.floor(Date.now() / 1000);
  if (Math.abs(now - timestamp) > tolerance) {
    throw new WebhookVerificationError(
      'TIMESTAMP_EXPIRED',
      `Webhook timestamp outside allowed ${tolerance}s replay window`,
    );
  }

  const candidates: Uint8Array[] = [];
  for (const token of signatureHeader.split(/\s+/)) {
    const trimmed = token.trim();
    if (!trimmed.startsWith('v1,')) continue;
    try {
      const decoded = base64ToBytes(trimmed.slice(3));
      if (decoded.length === 32) {
        candidates.push(decoded);
      }
    } catch {
      continue;
    }
  }

  if (candidates.length === 0) {
    throw new WebhookVerificationError(
      'INVALID_SIGNATURE',
      'No v1 signature found in webhook-signature header',
    );
  }

  const keys = (Array.isArray(secret) ? secret : [secret]).map((s) => decodeStandardWebhookKey(s));
  const signedContent = concatBytes(
    encoder.encode(`${webhookId}.${timestampRaw}.`),
    toBytes(payload),
  );

  for (const key of keys) {
    const expected = await hmacSha256(key, signedContent);
    for (const candidate of candidates) {
      if (constantTimeEqual(candidate, expected)) {
        return { webhookId, timestamp };
      }
    }
  }

  throw new WebhookVerificationError('INVALID_SIGNATURE', 'Webhook signature verification failed');
}

/**
 * Verifies a generic `X-HookGuard-Signature-256` (`sha256=<hex>`) HMAC signature.
 */
export async function verifyHookGuardSignature(
  payload: string | Uint8Array,
  signatureHeader: string,
  secret: string,
): Promise<boolean> {
  const expected = await hmacSha256(encoder.encode(secret.trim()), toBytes(payload));

  for (const part of signatureHeader.split(',')) {
    let candidate = part.trim();
    const eqIdx = candidate.indexOf('=');
    if (eqIdx >= 0) {
      candidate = candidate.slice(eqIdx + 1).trim();
    }
    const decoded = hexToBytes(candidate);
    if (decoded && constantTimeEqual(decoded, expected)) {
      return true;
    }
  }
  return false;
}
