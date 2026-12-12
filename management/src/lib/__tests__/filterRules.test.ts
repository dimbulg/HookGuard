import { describe, expect, it } from 'vitest';
import {
  evaluateFilterRules,
  extractIdempotencyKey,
  extractWebhookEventType,
  validateFilterRules,
  validateOutboundCustomHeaders,
} from '../filterRules';

describe('filterRules', () => {
  it('validates declarative filter rules and rejects invalid operators', () => {
    const valid = validateFilterRules({
      match_mode: 'all',
      event_types: ['payment_intent.*', 'invoice.paid'],
      conditions: [{ path: 'data.object.amount', op: 'gte', value: 1000 }],
    });
    expect(valid.error).toBeUndefined();
    expect(valid.value?.event_types).toEqual(['payment_intent.*', 'invoice.paid']);

    const invalid = validateFilterRules({
      conditions: [{ path: 'data.id', op: 'regex_eval', value: '.*' }],
    });
    expect(invalid.error).toContain('Unsupported filter condition op');
  });

  it('evaluates event_types wildcards and JSON conditions identically to forwarder', () => {
    const payload = JSON.stringify({
      id: 'evt_1',
      type: 'payment_intent.succeeded',
      data: { object: { currency: 'usd', amount: 4900, tags: ['pro'] } },
    });

    const pass = evaluateFilterRules(
      {
        event_types: ['payment_intent.*'],
        conditions: [
          { path: 'data.object.currency', op: 'eq', value: 'usd' },
          { path: 'data.object.amount', op: 'gte', value: 2500 },
          { path: 'data.object.tags', op: 'contains', value: 'pro' },
        ],
      },
      {},
      payload,
    );
    expect(pass.matched).toBe(true);
    expect(pass.event_type).toBe('payment_intent.succeeded');

    const fail = evaluateFilterRules(
      {
        event_types: ['customer.subscription.*'],
      },
      {},
      payload,
    );
    expect(fail.matched).toBe(false);
    expect(fail.reason).toContain('did not match allowed event_types');
  });

  it('extracts provider event types and deterministic idempotency keys', () => {
    expect(extractWebhookEventType({ 'X-GitHub-Event': 'release' }, '{}')).toBe('release');
    expect(extractIdempotencyKey('github', { 'X-GitHub-Delivery': 'gh-99' }, '{}')).toBe('gh-99');
    expect(extractIdempotencyKey('stripe', {}, '{"id":"evt_abc"}')).toBe('evt_abc');
    expect(extractIdempotencyKey('generic', {}, 'plain')).toMatch(/^sha256:[0-9a-f]{32}$/);
  });

  it('validates outbound custom headers and blocks reserved headers', () => {
    const ok = validateOutboundCustomHeaders({ 'X-Internal-Source': 'hookguard' });
    expect(ok.error).toBeUndefined();
    expect(ok.keys).toEqual(['X-Internal-Source']);

    const bad = validateOutboundCustomHeaders({ 'webhook-signature': 'spoofed' });
    expect(bad.error).toContain('reserved');
  });
});
