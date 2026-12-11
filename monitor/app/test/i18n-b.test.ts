import { test } from 'node:test';
import assert from 'node:assert/strict';
import { makeT } from '../lib/i18n/index.ts';
import { explainError, likelyCause } from '../lib/explain.ts';
import { wafOutcomeHint, wafOutcomeLabel } from '../lib/waf.ts';
import { shortAgent } from '../lib/user-agent.ts';
import { abuseSubject, abuseText, type AbuseData } from '../lib/abuse-text.ts';

const en = makeT('en').t, de = makeT('de').t;

test('explainError: English by default, German on request, same key', () => {
  const msg = 'connect() failed (111: Connection refused) while connecting to upstream';
  assert.equal(explainError(msg).title, 'The application refused the connection');
  assert.equal(explainError(msg, en).key, 'refused');
  assert.equal(explainError(msg, de).title, 'Die Anwendung hat die Verbindung abgelehnt');
  assert.equal(explainError('something else', de).key, 'other');
  assert.equal(likelyCause([msg], de)?.e.app, true);
});

test('WAF outcome labels and hints exist in both languages', () => {
  for (const o of ['blocked', 'dropped', 'limited', 'rejected', 'passed', 'logged'] as const) {
    assert.ok(wafOutcomeLabel(o, en) && wafOutcomeHint(o, en));
    assert.notEqual(wafOutcomeLabel(o, de), wafOutcomeLabel(o, en));
  }
  assert.equal(wafOutcomeLabel('limited', en), 'rate limited');
});

test('shortAgent fallback is translated', () => {
  assert.equal(shortAgent(null, de), 'Unbekanntes Gerät');
  assert.equal(shortAgent('Mozilla/5.0 (iPhone) Version/17 Safari/605', de), 'Safari · iPhone');
});

test('abuse report text stays English whatever the dashboard language', () => {
  const d: AbuseData = { ip: '203.0.113.7', country: null, hosts: ['example.com'], first: null, last: null, total: 3, rejected: 3, statuses: [], paths: [], uas: [], waf: [], wafTotal: 0, bans: [], manualBan: false, requests: [], contact: null };
  assert.match(abuseSubject(d), /^Abuse report: malicious requests from 203\.0\.113\.7/);
  assert.match(abuseText(d), /^Hello,/);
});
