import { test } from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { SCHEMA } from '../lib/db.ts';
import { migrate } from '../lib/schema.ts';
import { byDay, ipBanned, ipSums, ipBanCount, ipBans, ipPathCount, ipPathPage, ipPaths, ipReport, ipUaCount, ipUaPage, ipUas, ipWaf, ipWafCount, parsePeriod, periodStart, REPORT_MAX } from '../lib/ip-report.ts';

const IP = '203.0.113.7', NOW = Date.UTC(2026, 11, 30, 12), H = 3600000;
function fill() {
  const d = new DatabaseSync(':memory:');
  d.exec(SCHEMA); migrate(d);
  const q = d.prepare('INSERT INTO requests(ts, ip, method, uri, status, bytes, host, ua, bot) VALUES (?,?,?,?,?,?,?,?,?)');
  const hook = '/api/hooks/x?type=paid';
  for (let i = 0; i < 40; i++) q.run(NOW - i * H, IP, 'POST', hook, 200, 100, 'app.example.org', 'Guzzle/7', null);
  q.run(NOW - 2 * H, IP, 'HEAD', hook, 403, 0, 'app.example.org', 'Guzzle/7', null);
  q.run(NOW - 2 * H, IP, 'GET', '/.env', 444, 0, 'app.example.org', 'curl/8', null);
  q.run(NOW - 2 * H, IP, 'GET', '/', 403, 0, 'app.example.org', 'curl/8', 'c'); // check page of the bot check: not a block
  q.run(NOW - 3 * H, IP, null, null, 400, 0, null, null, null);
  q.run(NOW, '203.0.113.70', 'GET', '/other', 200, 1, 'app.example.org', 'x', null);
  const w = d.prepare('INSERT INTO waf(ts, unique_id, ip, method, uri, http_code, rule_id, msg) VALUES (?,?,?,?,?,?,?,?)');
  w.run(NOW, 'a', IP, 'GET', '/.env', 403, '930130', 'Restricted File Access Attempt');
  w.run(NOW, 'a', IP, 'GET', '/.env', 403, '949110', 'Inbound Anomaly Score Exceeded'); // summary rule
  const f = d.prepare('INSERT INTO f2b_events(ts, jail, action, ip) VALUES (?,?,?,?)');
  f.run(NOW - 5 * H, 'cordon-probe', 'ban', IP); f.run(NOW - 5 * H, 'cordon-probe', 'found', IP); f.run(NOW - 4 * H, 'cordon-probe', 'unban', IP);
  const a = d.prepare('INSERT INTO audit(ts, actor, action, target, ok) VALUES (?,?,?,?,1)');
  a.run(NOW, 'a@example.com', 'Ban', IP); a.run(NOW, 'a@example.com', 'Allowlist entry added', `${IP}/32 (f2b)`); a.run(NOW, 'a@example.com', 'Ban', '203.0.113.70');
  return d;
}

test('paths: one row per path and answer, each with its own number', () => {
  const d = fill();
  const rows = ipPaths(d, IP, { limit: 10 });
  assert.deepEqual(rows.map((r) => [r.uri, r.status, r.n]), [['/api/hooks/x?type=paid', 200, 40], ['/', 403, 1], ['/.env', 444, 1], ['/api/hooks/x?type=paid', 403, 1]]);
  assert.equal(ipPathCount(d, IP), 4);
  assert.deepEqual(ipPaths(d, IP, { limit: 2, offset: 2 }), rows.slice(2));
  assert.equal(ipPathCount(d, IP, NOW - H), 1);
});

test('user agents, WAF hits without the summary rules, bans without "found"', () => {
  const d = fill();
  assert.equal(ipUaCount(d, IP), 2);
  assert.deepEqual(ipUas(d, IP, { limit: 1 }).map((u) => [u.ua, u.n]), [['Guzzle/7', 41]]);
  assert.equal(ipWafCount(d, IP), 1);
  assert.deepEqual(ipWaf(d, IP, { limit: 9 }).map((x) => x.rule_id), ['930130']);
  assert.equal(ipBanCount(d, IP), 2);
  assert.deepEqual(ipBans(d, IP, { limit: 9 }).map((x) => x.action), ['unban', 'ban']);
});

test('report: sums, period, only this address; the action log only when allowed', () => {
  const d = fill();
  const r = ipReport(d, IP, 0, { actions: true });
  assert.deepEqual([r.total, r.rejected, r.blocked, r.passed, r.errors, r.bytes], [44, 2, 1, 40, 0, 4000]);
  assert.deepEqual(r.methods, [{ method: 'POST', n: 40 }, { method: 'GET', n: 2 }, { method: 'HEAD', n: 1 }]);
  assert.deepEqual(r.hosts, [{ host: 'app.example.org', n: 43 }]);
  assert.deepEqual(r.rules.map((x) => [x.rule_id, x.n, x.blocked]), [['930130', 1, 1]]);
  assert.deepEqual(r.actions.map((x) => x.target).sort(), [IP, `${IP}/32 (f2b)`]);
  assert.equal(r.hours.reduce((s, h) => s + h.n, 0), 44);
  assert.equal(r.requests.length, 44);
  const day = ipReport(d, IP, periodStart('day', NOW), { actions: false });
  assert.equal(day.total, 29); // 25 hourly ones including the one at the start of the period, and four more
  assert.deepEqual(day.actions, []);
  assert.deepEqual([ipSums(d, IP).total, ipSums(d, IP).passed, ipBanned(d, IP)], [r.total, r.passed, r.banned]);
  const none = ipReport(d, '198.51.100.1', 0, { actions: true });
  assert.deepEqual([none.total, none.rejected, none.first, none.paths.length], [0, 0, null, 0]);
});

test('lists of the report are capped, the totals are not', () => {
  const d = fill();
  const q = d.prepare("INSERT INTO requests(ts, ip, method, uri, status) VALUES (?, ?, 'GET', ?, 404)");
  d.exec('BEGIN'); for (let i = 0; i < 700; i++) q.run(NOW, IP, `/p${i}`); d.exec('COMMIT');
  const r = ipReport(d, IP, 0, { actions: false });
  assert.equal(r.paths.length, REPORT_MAX.paths); assert.equal(r.pathTotal, 704);
  assert.equal(r.requests.length, REPORT_MAX.requests); assert.equal(r.total, 744);
});

test('period from the address; days added up from hours', () => {
  assert.equal(parsePeriod('week'), 'week');
  for (const x of [undefined, '', 'year', ['day'], '__proto__']) assert.equal(parsePeriod(x), 'all');
  assert.equal(periodStart('all', NOW), 0);
  const utc = (ms: number) => new Date(ms).toISOString().slice(0, 10);
  assert.deepEqual(byDay([{ ts: NOW - 24 * H, n: 1, stopped: 1 }, { ts: NOW, n: 2, stopped: 0 }, { ts: NOW + H, n: 3, stopped: 1 }], utc),
    [{ day: '2026-12-30', n: 5, stopped: 1 }, { day: '2026-12-29', n: 1, stopped: 1 }]);
});

test('one page of paths or user agents with its bar; an old link past the end shows the last page', () => {
  const d = fill();
  const add = d.prepare("INSERT INTO requests(ts, ip, method, uri, status, ua) VALUES (?, ?, 'GET', ?, 404, 'curl/8')");
  for (let i = 0; i < 20; i++) add.run(NOW, IP, `/x${i}`);
  const all = ipPaths(d, IP, { limit: 100 }).map((r) => r.uri);
  const two = ipPathPage(d, IP, { page: 2, per: 10 });
  assert.deepEqual([two.page.total, two.page.pages, two.page.first, two.page.last], [24, 3, 11, 20]);
  assert.deepEqual(two.rows.map((r) => r.uri), all.slice(10, 20));
  const past = ipPathPage(d, IP, { page: 99, per: 10 });
  assert.deepEqual([past.page.page, past.rows.length], [3, 4]);
  assert.equal(ipUaPage(d, IP, { page: 1, per: 10 }).page.total, 2);
  const none = ipPathPage(d, '192.0.2.1', { page: 5, per: 10 });
  assert.deepEqual([none.page.total, none.rows.length], [0, 0]);
});
