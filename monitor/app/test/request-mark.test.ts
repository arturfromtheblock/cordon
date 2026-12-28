// Badges of the user-agent rules and the bot check (lib/request-mark.ts) and the SQL condition for "403 that is not the
// bot check's own answer".
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { BLOCKED_403, checkedHint, isBotAnswer, MARK_VIEW, requestMark } from '../lib/request-mark.ts';
import { en } from '../lib/i18n/en.ts';
import { de } from '../lib/i18n/de.ts';

test('requestMark: user agent only for a 444 a rule caused; the bot check marks by their letter', () => {
  assert.equal(requestMark(444, 1, null), 'userAgent');
  assert.equal(requestMark(444, 3, null), 'attackTool'); // Cordon's own list of attack tools
  assert.equal(requestMark(444, 0, null), null);      // probe path, ban, country …
  assert.equal(requestMark(444, null, null), null);   // default server or a line of an older version
  assert.equal(requestMark(200, 1, null), null);      // never written by nginx; not a rejection
  assert.equal(requestMark(403, 2, 'c'), 'checked');
  assert.equal(requestMark(403, 0, 'c'), 'checked');
  assert.equal(requestMark(403, 2, 'd'), 'checked');
  assert.equal(requestMark(403, 0, 'f'), 'checkFailed');
  assert.equal(requestMark(204, 0, 'p'), 'checkPassed');
  assert.equal(requestMark(403, 0, null), null);      // WAF or the application
  assert.equal(requestMark(403, 2, null), null);
  assert.equal(requestMark(200, 2, null), null);      // rule "check" applied, valid cookie: nothing to show
  assert.equal(requestMark(200, undefined, undefined), null);
  assert.equal(requestMark(403, 0, 'x'), null);
});

test('isBotAnswer: the 403 of the check page, of the refusal without page and of a forged solution', () => {
  for (const b of ['c', 'd', 'f']) assert.equal(isBotAnswer(403, b), true, b);
  assert.equal(isBotAnswer(403, null), false);
  assert.equal(isBotAnswer(403, 'p'), false);
  assert.equal(isBotAnswer(204, 'p'), false);
  assert.equal(isBotAnswer(200, 'c'), false);
});

test('every mark has an existing badge tone and texts in both languages; "d" has its own hover text', () => {
  for (const [k, v] of Object.entries(MARK_VIEW)) {
    assert.match(v.tone, /^(rej|info|warn|ok)$/, k);
    for (const key of [v.label, v.hint]) { assert.ok(en[key], key); assert.ok(de[key], key); }
  }
  assert.equal(en[MARK_VIEW.userAgent.label], 'user agent');
  assert.equal(en[MARK_VIEW.checked.label], 'checked');
  assert.equal(en[MARK_VIEW.checkFailed.label], 'check failed');
  assert.equal(en[MARK_VIEW.checkPassed.label], 'check passed');
  assert.equal(checkedHint('c'), MARK_VIEW.checked.hint);
  assert.notEqual(checkedHint('d'), checkedHint('c'));
  assert.ok(en[checkedHint('d')] && de[checkedHint('d')]);
});

test('BLOCKED_403: counts the WAF/application 403, never the bot check\'s own, also for rows without the column value', () => {
  const d = new DatabaseSync(':memory:');
  d.exec('CREATE TABLE requests (status INTEGER NOT NULL, bot TEXT)');
  const ins = d.prepare('INSERT INTO requests VALUES (?, ?)');
  for (const [s, b] of [[403, null], [403, null], [403, 'c'], [403, 'd'], [403, 'f'], [204, 'p'], [200, null], [444, null], [403, 'p']] as const) ins.run(s, b);
  const n = (d.prepare(`SELECT COALESCE(SUM(${BLOCKED_403}), 0) AS n FROM requests`).get() as { n: number }).n;
  assert.equal(n, 3); // the two plain ones, and a 403 marked "p" (never written by the edge) is not hidden either
});
