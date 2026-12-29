// Refused request methods per site (lib/method-refusals.ts) on a SQLite database with the app's own schema.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { SCHEMA } from '../lib/db.ts';
import { parseModsec } from '../lib/parse.ts';
import { methodHint, methodRefusals } from '../lib/method-refusals.ts';

const NOW = 1_797_000_000_000, DAY = 86400000;
const SITES = [{ id: 'app', domains: ['app.example.com', 'www.example.com'] }, { id: 'api', domains: ['api.example.com'] }];
function open() {
  const d = new DatabaseSync(':memory:');
  d.exec(SCHEMA);
  const waf = d.prepare('INSERT INTO waf(ts, unique_id, ip, method, uri, http_code, rule_id, host) VALUES (?,?,?,?,?,?,?,?)');
  return { d, waf: (ts: number, method: string, host: string | null, rule = '911100', code = 403) => { waf.run(ts, `${ts}`, '203.0.113.5', method, '/a', code, rule, host); } };
}
const got = (d: DatabaseSync) => Object.fromEntries(methodRefusals(d, NOW - 30 * DAY, NOW, SITES));

test('counts refused methods per site, all of its domains together', () => {
  const x = open();
  for (const [t, m, h] of [[5, 'PUT', 'app.example.com'], [4, 'PUT', 'www.example.com'], [3, 'DELETE', 'api.example.com'], [3, 'DELETE', 'api.example.com']] as const) {
    x.waf(NOW - t * DAY, m, h); x.waf(NOW - t * DAY, m, h, '949110');
  }
  assert.deepEqual(got(x.d), { app: { PUT: 2 }, api: { DELETE: 2 } });
});

test('not counted: too old, other rules, methods, answers and hosts, rows without a host', () => {
  const x = open(), t = NOW - DAY, H = 'app.example.com';
  x.waf(NOW - 31 * DAY, 'PUT', H); x.waf(t, 'PUT', H, '942100'); x.waf(t, 'PROPFIND', H); x.waf(t, 'PUT', H, '911100', 200);
  x.waf(t, 'PUT', 'other.example.net'); x.waf(t, 'PUT', null);
  assert.deepEqual(got(x.d), {});
  assert.deepEqual([...methodRefusals(x.d, 0, NOW, [])], []);
});

test('the host name comes from the audit log line; older lines have none', () => {
  const line = (request: object) => JSON.stringify({ transaction: { client_ip: '203.0.113.5', time_stamp: 'Tue Dec 29 13:41:00 2026', unique_id: '1.2', request, response: { http_code: 403 },
    messages: [{ message: 'Method is not allowed by policy', details: { ruleId: '911100', data: '|PUT|', severity: '2' } }] } });
  assert.equal(parseModsec(line({ method: 'PUT', hostname: 'App.example.com', uri: '/login' }))[0].host, 'app.example.com');
  assert.equal(parseModsec(line({ method: 'PUT', uri: '/login' }))[0].host, null);
  assert.equal(parseModsec(line({ method: 'PUT', hostname: 7, uri: '/login' }))[0].host, null);
});

test('a large table stays fast: the hits of one rule through its index', () => {
  const x = open();
  x.d.exec('BEGIN');
  for (let i = 0; i < 200_000; i++) x.waf(NOW - DAY + i, 'GET', 'app.example.com', '942100');
  for (let i = 0; i < 5000; i++) x.waf(NOW - DAY + i, 'PUT', 'app.example.com');
  x.d.exec('COMMIT');
  const t0 = performance.now();
  assert.deepEqual(got(x.d), { app: { PUT: 5000 } });
  assert.ok(performance.now() - t0 < 300, `${performance.now() - t0} ms`);
});

test('hint: only methods the saved site does not allow, only while its WAF blocks, in fixed order', () => {
  const c = { DELETE: 3, PUT: 12 };
  assert.deepEqual(methodHint({ waf: 'on', methods: [] }, c), [['PUT', 12], ['DELETE', 3]]);
  assert.deepEqual(methodHint({ waf: 'on' }, c), [['PUT', 12], ['DELETE', 3]]); // agent before v1.2.3
  assert.deepEqual(methodHint({ waf: 'on', methods: ['PUT'] }, c), [['DELETE', 3]]);
  assert.deepEqual(methodHint({ waf: 'detect', methods: [] }, c), []);
  assert.deepEqual(methodHint({ waf: 'off', methods: [] }, c), []);
  assert.deepEqual(methodHint({ waf: 'on', methods: [] }, undefined), []);
});
