import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { emailOk, EMAIL_MAX } from '../lib/email.ts';

// shared with the control agent (monitor/control/test/email.test.mjs) – both must accept and refuse the same addresses
const F = JSON.parse(readFileSync(new URL('./fixtures/email-cases.json', import.meta.url), 'utf8')) as { valid: string[]; invalid: string[]; max: number };

test('emailOk accepts plain addresses (shared cases)', () => {
  for (const ok of F.valid) assert.equal(emailOk(ok), true, ok);
});

test('emailOk refuses shell characters, quotes, spaces, line breaks, bad host names (shared cases)', () => {
  for (const bad of F.invalid) assert.equal(emailOk(bad), false, JSON.stringify(bad));
  assert.equal(emailOk(42), false);
  assert.equal(emailOk(null), false);
});

test('emailOk: local part at most 64, whole address at most EMAIL_MAX characters', () => {
  assert.equal(EMAIL_MAX, F.max);
  assert.equal(emailOk('a'.repeat(64) + '@example.com'), true);
  assert.equal(emailOk('a'.repeat(65) + '@example.com'), false);
  const host = `${'b'.repeat(60)}.${'c'.repeat(60)}.${'d'.repeat(60)}.example`; // 191 characters
  assert.equal(emailOk(`${'a'.repeat(EMAIL_MAX - host.length - 1)}@${host}`), true);
  assert.equal(emailOk(`${'a'.repeat(EMAIL_MAX - host.length)}@${host}`), false);
});
