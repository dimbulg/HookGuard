import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';
import test from 'node:test';
import {
  signStandardWebhook,
  verifyHookGuardSignature,
  verifyStandardWebhook,
  WebhookVerificationError,
} from '../dist/index.js';

const WHSEC = `whsec_${Buffer.from('0123456789abcdef0123456789abcdef').toString('base64')}`;

test('signStandardWebhook and verifyStandardWebhook round-trip with whsec_ key and rotation list', async () => {
  const payload = JSON.stringify({ event: 'invoice.paid', amount: 4900 });
  const now = 1750000000;
  const headers = await signStandardWebhook(payload, WHSEC, {
    webhookId: 'msg_test_001',
    timestamp: now,
  });

  const verified = await verifyStandardWebhook(payload, headers, ['whsec_c2VjcmV0', WHSEC], {
    nowUnixSeconds: now + 30,
  });
  assert.equal(verified.webhookId, 'msg_test_001');
  assert.equal(verified.timestamp, now);

  await assert.rejects(
    () => verifyStandardWebhook('{"tampered":true}', headers, WHSEC, { nowUnixSeconds: now }),
    (err) => err instanceof WebhookVerificationError && err.code === 'INVALID_SIGNATURE',
  );

  await assert.rejects(
    () => verifyStandardWebhook(payload, headers, WHSEC, { nowUnixSeconds: now + 600, toleranceSeconds: 300 }),
    (err) => err instanceof WebhookVerificationError && err.code === 'TIMESTAMP_EXPIRED',
  );
});

test('verifyHookGuardSignature verifies generic sha256= hex digest', async () => {
  const payload = '{"ok":true}';
  const secret = 'test-secret';
  const expected = `sha256=${createHmac('sha256', secret).update(payload).digest('hex')}`;
  assert.equal(await verifyHookGuardSignature(payload, expected, secret), true);
  assert.equal(await verifyHookGuardSignature('{"ok":false}', expected, secret), false);
});
