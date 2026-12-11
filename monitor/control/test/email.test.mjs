// Agent side of the e-mail rule (Let's Encrypt contact). Same cases as the monitor (monitor/app/test/email.test.ts).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { emailOk, EMAIL_MAX } from '../sites.mjs';

const F = JSON.parse(readFileSync(new URL('../../app/test/fixtures/email-cases.json', import.meta.url), 'utf8'));

test('agent emailOk accepts the shared valid cases', () => {
  for (const ok of F.valid) assert.equal(emailOk(ok), true, ok);
});
test('agent emailOk refuses the shared invalid cases (shell characters, quotes, spaces, line breaks)', () => {
  for (const bad of F.invalid) assert.equal(emailOk(bad), false, JSON.stringify(bad));
  for (const v of [42, null, undefined, {}, ['a@example.com']]) assert.equal(emailOk(v), false);
  assert.equal(EMAIL_MAX, F.max);
});
