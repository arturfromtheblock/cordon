import { test } from 'node:test';
import assert from 'node:assert/strict';
import { getRange, firstParams } from '../lib/range.ts';

test('getRange ignores object property names', () => {
  assert.equal(getRange('constructor').key, '24h');
  assert.equal(getRange('__proto__').key, '24h');
  assert.equal(getRange('7d').key, '7d');
});

test('firstParams uses the first of repeated parameters', () => {
  assert.deepEqual(firstParams({ ip: ['1.2.3.4', '5.6.7.8'], r: '24h', q: undefined }), { ip: '1.2.3.4', r: '24h', q: undefined });
});
