import { test } from 'node:test';
import assert from 'node:assert/strict';
import { fRemaining } from '../lib/format.ts';

test('fRemaining: time left until an expiry', () => {
  const now = Date.UTC(2026, 9, 27, 12, 0, 0);
  assert.equal(fRemaining(null, now), 'never expires');
  assert.equal(fRemaining(now - 1, now), 'expired');
  assert.equal(fRemaining(now + 20 * 1000, now), '1 min left');
  assert.equal(fRemaining(now + 45 * 60000, now), '45 min left');
  assert.equal(fRemaining(now + 3600000, now), '1 h left');
  assert.equal(fRemaining(now + 23.6 * 3600000, now), '24 h left');
  assert.equal(fRemaining(now + 86400000 + 1000, now), '1 day left');
  assert.equal(fRemaining(now + 6.5 * 86400000, now), '6 days left');
});
