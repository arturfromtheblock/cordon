import { test } from 'node:test';
import assert from 'node:assert/strict';
import { wafOutcome } from '../lib/waf.ts';

test('waf outcome: ModSecurity 403 is blocked, whatever nginx logged', () => {
  assert.equal(wafOutcome(403, null), 'blocked');
  assert.equal(wafOutcome(403, 444), 'blocked');
  assert.equal(wafOutcome(200, 403), 'blocked');
});

test('waf outcome: nginx closed the request afterwards', () => {
  assert.equal(wafOutcome(200, 444), 'dropped');
  assert.equal(wafOutcome(null, 444), 'dropped');
  assert.equal(wafOutcome(200, 429), 'limited');
  assert.equal(wafOutcome(400, 400), 'rejected');
});

test('waf outcome: reached the application or unknown', () => {
  assert.equal(wafOutcome(200, 200), 'passed');
  assert.equal(wafOutcome(200, 404), 'passed');
  assert.equal(wafOutcome(200, null), 'logged');
  assert.equal(wafOutcome(null, null), 'logged');
});
