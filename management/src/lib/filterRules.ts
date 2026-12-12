import { createHash } from 'crypto';
import type { IngressProvider } from './providers';

export const FILTER_CONDITION_OPS = [
  'eq',
  'neq',
  'exists',
  'not_exists',
  'prefix',
  'contains',
  'in',
  'gt',
  'gte',
  'lt',
  'lte',
] as const;

export type FilterConditionOp = (typeof FILTER_CONDITION_OPS)[number];

export interface EndpointFilterCondition {
  path: string;
  op: FilterConditionOp;
  value?: unknown;
}

export interface EndpointFilterRules {
  match_mode?: 'all' | 'any';
  event_types?: string[];
  conditions?: EndpointFilterCondition[];
}

const VALID_OPS = new Set<string>(FILTER_CONDITION_OPS);
const MAX_EVENT_TYPES = 32;
const MAX_CONDITIONS = 16;
const MAX_PATH_LEN = 128;
const MAX_PATTERN_LEN = 128;
const MAX_CUSTOM_HEADERS = 16;
const HEADER_NAME_REGEX = /^[A-Za-z0-9-]{1,64}$/;
const MAX_CUSTOM_HEADER_VALUE_LEN = 512;
const FORBIDDEN_CUSTOM_HEADERS = new Set([
  'host',
  'content-length',
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'te',
  'trailers',
  'transfer-encoding',
  'upgrade',
  'x-hookguard-delivery',
  'x-hookguard-replay',
  'x-hookguard-event',
  'x-hookguard-signature-256',
  'webhook-id',
  'webhook-timestamp',
  'webhook-signature',
]);

export function validateFilterRules(
  input: unknown,
): { value: EndpointFilterRules | null; error?: string } {
  if (input === null || input === undefined) {
    return { value: null };
  }
  if (typeof input !== 'object' || Array.isArray(input)) {
    return { value: null, error: 'delivery_filter_rules must be a JSON object or null' };
  }
  const raw = input as Record<string, unknown>;

  let matchMode: 'all' | 'any' = 'all';
  if (raw.match_mode !== undefined && raw.match_mode !== null && raw.match_mode !== '') {
    if (raw.match_mode !== 'all' && raw.match_mode !== 'any') {
      return { value: null, error: 'delivery_filter_rules.match_mode must be "all" or "any"' };
    }
    matchMode = raw.match_mode;
  }

  const eventTypes: string[] = [];
  if (raw.event_types !== undefined && raw.event_types !== null) {
    if (!Array.isArray(raw.event_types)) {
      return { value: null, error: 'delivery_filter_rules.event_types must be a string[]' };
    }
    if (raw.event_types.length > MAX_EVENT_TYPES) {
      return {
        value: null,
        error: `delivery_filter_rules.event_types allows at most ${MAX_EVENT_TYPES} patterns`,
      };
    }
    const seen = new Set<string>();
    for (const item of raw.event_types) {
      if (typeof item !== 'string') {
        return { value: null, error: 'delivery_filter_rules.event_types must contain only strings' };
      }
      const trimmed = item.trim();
      if (!trimmed) continue;
      if (trimmed.length > MAX_PATTERN_LEN) {
        return {
          value: null,
          error: `event_types pattern exceeds max length ${MAX_PATTERN_LEN}`,
        };
      }
      if (!seen.has(trimmed)) {
        seen.add(trimmed);
        eventTypes.push(trimmed);
      }
    }
  }

  const conditions: EndpointFilterCondition[] = [];
  if (raw.conditions !== undefined && raw.conditions !== null) {
    if (!Array.isArray(raw.conditions)) {
      return { value: null, error: 'delivery_filter_rules.conditions must be an array' };
    }
    if (raw.conditions.length > MAX_CONDITIONS) {
      return {
        value: null,
        error: `delivery_filter_rules.conditions allows at most ${MAX_CONDITIONS} conditions`,
      };
    }
    for (const entry of raw.conditions) {
      if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
        return { value: null, error: 'Each filter condition must be an object' };
      }
      const c = entry as Record<string, unknown>;
      const path = typeof c.path === 'string' ? c.path.trim() : '';
      if (!path || path.length > MAX_PATH_LEN) {
        return {
          value: null,
          error: `Filter condition path must be a non-empty string (max ${MAX_PATH_LEN} chars)`,
        };
      }
      const op = typeof c.op === 'string' ? c.op.trim().toLowerCase() : '';
      if (!VALID_OPS.has(op)) {
        return {
          value: null,
          error: `Unsupported filter condition op "${op}". Allowed: ${FILTER_CONDITION_OPS.join(', ')}`,
        };
      }
      if (op === 'in' && !Array.isArray(c.value)) {
        return { value: null, error: 'Filter condition op "in" requires an array value' };
      }
      if (op !== 'exists' && op !== 'not_exists' && c.value === undefined) {
        return { value: null, error: `Filter condition op "${op}" requires a value` };
      }
      const cond: EndpointFilterCondition = { path, op: op as FilterConditionOp };
      if (c.value !== undefined) {
        cond.value = c.value;
      }
      conditions.push(cond);
    }
  }

  if (eventTypes.length === 0 && conditions.length === 0) {
    return { value: null };
  }

  const normalized: EndpointFilterRules = { match_mode: matchMode };
  if (eventTypes.length > 0) normalized.event_types = eventTypes;
  if (conditions.length > 0) normalized.conditions = conditions;
  return { value: normalized };
}

export function validateOutboundCustomHeaders(
  input: unknown,
): { headers: Record<string, string> | null; keys: string[]; error?: string } {
  if (input === null || input === undefined) {
    return { headers: null, keys: [] };
  }
  if (typeof input !== 'object' || Array.isArray(input)) {
    return { headers: null, keys: [], error: 'outbound_custom_headers must be an object or null' };
  }
  const entries = Object.entries(input as Record<string, unknown>);
  if (entries.length === 0) {
    return { headers: null, keys: [] };
  }
  if (entries.length > MAX_CUSTOM_HEADERS) {
    return {
      headers: null,
      keys: [],
      error: `outbound_custom_headers allows at most ${MAX_CUSTOM_HEADERS} headers`,
    };
  }
  const headers: Record<string, string> = {};
  const seenLower = new Set<string>();
  for (const [rawKey, rawVal] of entries) {
    const key = rawKey.trim();
    if (!HEADER_NAME_REGEX.test(key)) {
      return {
        headers: null,
        keys: [],
        error: `Invalid outbound custom header name: ${rawKey}`,
      };
    }
    const lower = key.toLowerCase();
    if (FORBIDDEN_CUSTOM_HEADERS.has(lower)) {
      return {
        headers: null,
        keys: [],
        error: `Header "${key}" is reserved and cannot be set in outbound_custom_headers`,
      };
    }
    if (seenLower.has(lower)) {
      return {
        headers: null,
        keys: [],
        error: `Duplicate outbound custom header name: ${key}`,
      };
    }
    if (typeof rawVal !== 'string') {
      return {
        headers: null,
        keys: [],
        error: `Outbound custom header "${key}" value must be a string`,
      };
    }
    const value = rawVal.trim();
    if (!value || value.length > MAX_CUSTOM_HEADER_VALUE_LEN || /[\r\n]/.test(value)) {
      return {
        headers: null,
        keys: [],
        error: `Outbound custom header "${key}" value must be a single-line non-empty string (max ${MAX_CUSTOM_HEADER_VALUE_LEN} chars)`,
      };
    }
    seenLower.add(lower);
    headers[key] = value;
  }
  const keys = Object.keys(headers).sort((a, b) => a.localeCompare(b));
  return { headers, keys };
}

export function matchWildcardFold(pattern: string, value: string): boolean {
  const p = pattern.trim().toLowerCase();
  const v = value.trim().toLowerCase();
  if (p === '*') return true;
  let pi = 0;
  let vi = 0;
  let starIdx = -1;
  let matchIdx = 0;
  while (vi < v.length) {
    if (pi < p.length && p[pi] === v[vi]) {
      pi += 1;
      vi += 1;
    } else if (pi < p.length && p[pi] === '*') {
      starIdx = pi;
      matchIdx = vi;
      pi += 1;
    } else if (starIdx !== -1) {
      pi = starIdx + 1;
      matchIdx += 1;
      vi = matchIdx;
    } else {
      return false;
    }
  }
  while (pi < p.length && p[pi] === '*') {
    pi += 1;
  }
  return pi === p.length;
}

function getHeaderCI(
  headers: Record<string, string | string[]> | undefined,
  name: string,
): string {
  if (!headers) return '';
  const target = name.toLowerCase();
  for (const [k, raw] of Object.entries(headers)) {
    if (k.toLowerCase() !== target) continue;
    if (typeof raw === 'string' && raw.trim()) return raw.trim();
    if (Array.isArray(raw) && raw.length > 0 && typeof raw[0] === 'string' && raw[0].trim()) {
      return raw[0].trim();
    }
  }
  return '';
}

export function extractWebhookEventType(
  headers: Record<string, string | string[]> | undefined,
  payloadText: string,
): string {
  const candidates = [
    'X-HookGuard-Event',
    'X-GitHub-Event',
    'X-Shopify-Topic',
    'Linear-Event',
    'Twitch-Eventsub-Subscription-Type',
    'X-Gitlab-Event',
    'Sentry-Hook-Resource',
    'Stripe-Event-Type',
  ];
  for (const name of candidates) {
    const val = getHeaderCI(headers, name);
    if (val) return val;
  }
  const trimmed = payloadText.trim();
  if (!trimmed.startsWith('{')) return '';
  try {
    const parsed = JSON.parse(trimmed) as Record<string, unknown>;
    if (typeof parsed.type === 'string' && parsed.type.trim()) return parsed.type.trim();
    if (typeof parsed.event_type === 'string' && parsed.event_type.trim()) {
      return parsed.event_type.trim();
    }
    if (parsed.event && typeof parsed.event === 'object' && !Array.isArray(parsed.event)) {
      const nested = (parsed.event as Record<string, unknown>).type;
      if (typeof nested === 'string' && nested.trim()) return nested.trim();
    }
  } catch {
    // non-JSON payload
  }
  return '';
}

function lookupDotPath(root: unknown, dotPath: string): { exists: boolean; value: unknown } {
  const trimmed = dotPath.trim();
  if (!trimmed || root == null) return { exists: false, value: undefined };
  let current: unknown = root;
  for (const segment of trimmed.split('.')) {
    if (!segment) return { exists: false, value: undefined };
    if (Array.isArray(current)) {
      const idx = Number.parseInt(segment, 10);
      if (!Number.isInteger(idx) || idx < 0 || idx >= current.length) {
        return { exists: false, value: undefined };
      }
      current = current[idx];
    } else if (typeof current === 'object' && current !== null) {
      const rec = current as Record<string, unknown>;
      if (!Object.prototype.hasOwnProperty.call(rec, segment)) {
        return { exists: false, value: undefined };
      }
      current = rec[segment];
    } else {
      return { exists: false, value: undefined };
    }
  }
  return { exists: true, value: current };
}

function toFiniteNumber(val: unknown): number | null {
  if (typeof val === 'number' && Number.isFinite(val)) return val;
  if (typeof val === 'string' && val.trim() !== '') {
    const n = Number(val.trim());
    return Number.isFinite(n) ? n : null;
  }
  return null;
}

function valuesEqual(a: unknown, b: unknown): boolean {
  if (a === null && b === null) return true;
  if (a == null || b == null) return false;
  const an = toFiniteNumber(a);
  const bn = toFiniteNumber(b);
  if (an !== null && bn !== null) return an === bn;
  if (typeof a === 'boolean' && typeof b === 'boolean') return a === b;
  return String(a) === String(b);
}

function evaluateCondition(doc: unknown, cond: EndpointFilterCondition): boolean {
  const { exists, value } = lookupDotPath(doc, cond.path);
  switch (cond.op) {
    case 'exists':
      return exists && value !== null && value !== undefined;
    case 'not_exists':
      return !exists || value === null || value === undefined;
    case 'eq':
      return exists && valuesEqual(value, cond.value);
    case 'neq':
      return !exists || !valuesEqual(value, cond.value);
    case 'prefix':
      return exists && value != null && String(value).startsWith(String(cond.value ?? ''));
    case 'contains':
      if (!exists || value == null) return false;
      if (Array.isArray(value)) {
        return value.some((item) => valuesEqual(item, cond.value));
      }
      return String(value).toLowerCase().includes(String(cond.value ?? '').toLowerCase());
    case 'in':
      return exists && Array.isArray(cond.value) && cond.value.some((item) => valuesEqual(value, item));
    case 'gt':
    case 'gte':
    case 'lt':
    case 'lte': {
      if (!exists) return false;
      const af = toFiniteNumber(value);
      const ef = toFiniteNumber(cond.value);
      if (af === null || ef === null) return false;
      if (cond.op === 'gt') return af > ef;
      if (cond.op === 'gte') return af >= ef;
      if (cond.op === 'lt') return af < ef;
      return af <= ef;
    }
  }
}

export function evaluateFilterRules(
  rules: EndpointFilterRules | null | undefined,
  headers: Record<string, string | string[]> | undefined,
  payloadText: string,
): { matched: boolean; reason: string; event_type: string } {
  const eventType = extractWebhookEventType(headers, payloadText);
  if (!rules || (!rules.event_types?.length && !rules.conditions?.length)) {
    return { matched: true, reason: '', event_type: eventType };
  }

  if (rules.event_types && rules.event_types.length > 0) {
    const matchedType = rules.event_types.some(
      (pattern) => pattern.trim() && eventType && matchWildcardFold(pattern, eventType),
    );
    if (!matchedType) {
      return {
        matched: false,
        reason: eventType
          ? `event_type "${eventType}" did not match allowed event_types`
          : 'event_type missing and did not match allowed event_types',
        event_type: eventType,
      };
    }
  }

  if (!rules.conditions || rules.conditions.length === 0) {
    return { matched: true, reason: '', event_type: eventType };
  }

  let doc: unknown = null;
  try {
    doc = JSON.parse(payloadText.trim());
  } catch {
    doc = null;
  }

  if (rules.match_mode === 'any') {
    const anyMatched = rules.conditions.some((cond) => evaluateCondition(doc, cond));
    return anyMatched
      ? { matched: true, reason: '', event_type: eventType }
      : {
          matched: false,
          reason: 'no filter condition matched (match_mode=any)',
          event_type: eventType,
        };
  }

  for (const cond of rules.conditions) {
    if (!evaluateCondition(doc, cond)) {
      return {
        matched: false,
        reason: `condition failed (${cond.path} ${cond.op})`,
        event_type: eventType,
      };
    }
  }

  return { matched: true, reason: '', event_type: eventType };
}

function sanitizeIdempotencyKey(raw: string): string {
  return raw
    .trim()
    .replace(/[^\x21-\x7E]/g, '')
    .slice(0, 128);
}

export function extractIdempotencyKey(
  provider: IngressProvider | string,
  headers: Record<string, string | string[]> | undefined,
  payloadText: string,
): string {
  const explicit =
    getHeaderCI(headers, 'Idempotency-Key') ||
    getHeaderCI(headers, 'X-HookGuard-Idempotency-Key');
  if (explicit) return sanitizeIdempotencyKey(explicit);

  const normProvider = (provider || 'generic').toLowerCase().replace(/-/g, '_');
  const providerHeaders: Record<string, string> = {
    standard_webhooks: 'webhook-id',
    github: 'X-GitHub-Delivery',
    shopify: 'X-Shopify-Webhook-Id',
    linear: 'Linear-Delivery',
    twitch: 'Twitch-Eventsub-Message-Id',
    gitlab: 'X-Gitlab-Event-UUID',
    sentry: 'Request-ID',
  };
  const specificHeader = providerHeaders[normProvider];
  if (specificHeader) {
    const val = getHeaderCI(headers, specificHeader);
    if (val) return sanitizeIdempotencyKey(val);
  }

  const trimmed = payloadText.trim();
  if (trimmed.startsWith('{') && Buffer.byteLength(trimmed, 'utf8') <= 256 * 1024) {
    try {
      const parsed = JSON.parse(trimmed) as Record<string, unknown>;
      for (const candidate of [parsed.event_id, parsed.id]) {
        if (typeof candidate === 'string' && candidate.trim()) {
          const clean = sanitizeIdempotencyKey(candidate);
          if (clean) return clean;
        } else if (typeof candidate === 'number' && Number.isFinite(candidate) && candidate !== 0) {
          const clean = sanitizeIdempotencyKey(String(Math.trunc(candidate)));
          if (clean) return clean;
        }
      }
    } catch {
      // ignore invalid json
    }
  }

  const digest = createHash('sha256').update(payloadText, 'utf8').digest('hex').slice(0, 32);
  return `sha256:${digest}`;
}
