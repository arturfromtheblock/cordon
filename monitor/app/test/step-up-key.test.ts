// Failed password prompts (step-up) are counted in login_failures, next to failed sign-ins. Their key used to be
// 'step-up:<id>' – the same text an anonymous sign-in with that email wrote, so ten failed sign-ins from two LAN
// addresses made passwordOk refuse a person's correct password on every password-confirmed action. The key now has
// capital letters, which the stored sign-in text (failureKey) never contains.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { SCHEMA } from '../lib/db.ts';
import { failureKey, stepUpFailKey } from '../lib/auth-db.ts';

test('failureKey: trimmed, lower-case, at most 200 characters (as stored for sign-in failures)', () => {
  assert.equal(failureKey('  Admin@Example.COM \n'), 'admin@example.com');
  assert.equal(failureKey('A'.repeat(300)), 'a'.repeat(200));
  assert.equal(failureKey('-passkey-'), '-passkey-');
});

test('stepUpFailKey: no sign-in email is stored as a step-up key', () => {
  for (const id of [1, 2, 42]) {
    const key = stepUpFailKey(id);
    assert.match(key, /[A-Z]/);
    for (const email of [key, key.toLowerCase(), `step-up:${id}`, `Step-Up:${id}`, ` ${key} `, `\t${key}`, key + ' '.repeat(300)]) {
      assert.notEqual(failureKey(email), key, JSON.stringify(email));
    }
  }
  // whatever the text, the stored form has no capital letter left
  for (const email of ['STEP-UP:1', 'ÄÖÜ@X.DE', 'İSTANBUL', 'K', 'ǅ', 'ΣΑΣ', 'Ａ']) {
    assert.doesNotMatch(failureKey(email), /[A-Z]/, JSON.stringify(email));
  }
});

test('step-up count ignores sign-in failures, the overall count keeps both', () => {
  const d = new DatabaseSync(':memory:');
  d.exec(SCHEMA);
  const now = Date.now();
  const add = (ip: string, email: string) => d.prepare('INSERT INTO login_failures(ts, ip, email) VALUES (?,?,?)').run(now, ip, email);
  // what checkCredentials records for anonymous sign-ins aimed at user 1
  for (let i = 0; i < 5; i++) { add('192.0.2.10', failureKey('step-up:1')); add('192.0.2.11', failureKey('STEP-UP:1')); }
  // the step-up query of lib/auth.ts passwordOk
  const stepUp = (id: number) => (d.prepare('SELECT COUNT(*) AS n FROM login_failures WHERE ts > ? AND email = ?')
    .get(now - 15 * 60000, stepUpFailKey(id)) as { n: number }).n;
  assert.equal(stepUp(1), 0);
  add('-', stepUpFailKey(1));
  assert.equal(stepUp(1), 1);
  assert.equal(stepUp(2), 0);
  // failureDelay and the login_failures notification count every row, step-up failures included
  assert.equal((d.prepare('SELECT COUNT(*) AS n FROM login_failures WHERE ts > ?').get(now - 15 * 60000) as { n: number }).n, 11);
});
