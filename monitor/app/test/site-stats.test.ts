// Figures per site (host name) for the overview and the host filter of the request log.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { SCHEMA } from '../lib/db.ts';
import { migrate } from '../lib/schema.ts';
import { botStats, botStatsBySite, hostFilter, siteStats, SITE_STATS_MAX } from '../lib/site-stats.ts';

const NOW = Date.UTC(2026, 10, 10, 12, 0, 0);
const HOUR = 3600000;

function freshDb(): DatabaseSync {
  const d = new DatabaseSync(':memory:');
  d.exec(SCHEMA);
  migrate(d, NOW);
  return d;
}
function add(d: DatabaseSync, ts: number, host: string | null, status: number, method: string | null = 'GET') {
  d.prepare('INSERT INTO requests(ts, ip, cc, method, uri, proto, status, bytes, rt, geo, ban, mode, allow, host, ua) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)')
    .run(ts, '203.0.113.5', 'DE', method, method ? '/' : null, 'HTTP/2.0', status, 100, 0.01, 1, 0, 0, null, host, 'test');
}
const plain = (rows: object[]) => rows.map((r) => ({ ...r }));

test('siteStats: requests, rejected, WAF/app 403 and server errors per host, most requests first', () => {
  const d = freshDb();
  for (let i = 0; i < 5; i++) add(d, NOW - i * 1000, 'app.example.com', 200);
  add(d, NOW - 100, 'app.example.com', 502);
  add(d, NOW - 200, 'app.example.com', 504);
  add(d, NOW - 300, 'app.example.com', 403);
  add(d, NOW - 400, 'shop.example.com', 200);
  add(d, NOW - 500, 'shop.example.com', 444);
  add(d, NOW - 600, 'shop.example.com', 429);
  assert.deepEqual(plain(siteStats(d, NOW - HOUR, NOW + 1)), [
    { host: 'app.example.com', total: 8, rejected: 0, blocked: 1, errors: 2 },
    { host: 'shop.example.com', total: 3, rejected: 2, blocked: 0, errors: 0 },
  ]);
});

test('siteStats: only the chosen period (from inclusive, to exclusive)', () => {
  const d = freshDb();
  add(d, NOW - 2 * HOUR, 'app.example.com', 200);
  add(d, NOW - HOUR, 'app.example.com', 200);
  add(d, NOW, 'app.example.com', 200);
  assert.equal(siteStats(d, NOW - HOUR, NOW)[0].total, 1);
});

test('siteStats: requests without a host name are one row (host null); "- - -" 400 counts as rejected', () => {
  const d = freshDb();
  add(d, NOW - 1, null, 400, null);
  add(d, NOW - 2, null, 400, null);
  add(d, NOW - 3, 'app.example.com', 400); // a real 400 from the application is not "rejected"
  assert.deepEqual(plain(siteStats(d, NOW - HOUR, NOW)), [
    { host: null, total: 2, rejected: 2, blocked: 0, errors: 0 },
    { host: 'app.example.com', total: 1, rejected: 0, blocked: 0, errors: 0 },
  ]);
});

test('siteStats: bounded list (scanners send any host name), same count → name order', () => {
  const d = freshDb();
  for (let i = 0; i < SITE_STATS_MAX + 20; i++) add(d, NOW - i, `h${String(i).padStart(3, '0')}.example.com`, 444);
  assert.equal(siteStats(d, NOW - HOUR, NOW + 1, 100000).length, SITE_STATS_MAX);
  assert.deepEqual(siteStats(d, NOW - HOUR, NOW + 1, 2).map((x) => x.host), ['h000.example.com', 'h001.example.com']);
  assert.equal(siteStats(d, NOW - HOUR, NOW + 1, 0).length, 1);
  assert.equal(siteStats(d, NOW - HOUR, NOW + 1, Number.NaN).length, 12);
  assert.deepEqual(siteStats(freshDb(), NOW - HOUR, NOW), []);
});

test('hostFilter: host names and addresses as nginx logs them, "-" for no host name, anything else is no filter', () => {
  assert.deepEqual(hostFilter('App.Example.com'), { sql: 'host = ?', params: ['app.example.com'] });
  assert.deepEqual(hostFilter(' shop.example.com '), { sql: 'host = ?', params: ['shop.example.com'] });
  assert.deepEqual(hostFilter('192.0.2.10'), { sql: 'host = ?', params: ['192.0.2.10'] });
  assert.deepEqual(hostFilter('[2001:db8::1]'), { sql: 'host = ?', params: ['[2001:db8::1]'] });
  assert.deepEqual(hostFilter('my_app'), { sql: 'host = ?', params: ['my_app'] });
  assert.deepEqual(hostFilter('_'), { sql: 'host = ?', params: ['_'] });
  assert.deepEqual(hostFilter('-'), { sql: 'host IS NULL', params: [] });
  for (const no of [undefined, '', ' ', 'a b', "x' OR 1=1--", 'a%', 'a/b', 'a"b', 'ä.example.com', 'x'.repeat(256)]) assert.equal(hostFilter(no), null, String(no));
});

// ── grouped by configured site: its domains together, ingest host on its own, everything else in one row ──
import { siteRows, OTHER_HOSTS } from '../lib/site-stats.ts';

const SITES = [
  { id: 'main', enabled: true, domains: ['app.example.com', 'www.example.com'], ingest: { hostname: 'ingest.example.com' } },
  { id: 'notes', enabled: true, domains: ['notes.example.org'], ingest: null },
  { id: 'old', enabled: false, domains: ['old.example.com'], ingest: null },
];

test('siteRows: one row per enabled site (all its domains), ingest host separate, the rest summed as "other"', () => {
  const d = freshDb();
  add(d, NOW - 1, 'app.example.com', 200); add(d, NOW - 2, 'www.example.com', 200); add(d, NOW - 3, 'www.example.com', 502);
  add(d, NOW - 4, 'ingest.example.com', 200, 'POST');
  add(d, NOW - 5, '192.0.2.10', 444); add(d, NOW - 6, '_', 444); add(d, NOW - 7, null, 400, null); add(d, NOW - 8, 'old.example.com', 444);
  add(d, NOW - 9, 'evil.example.net', 444);
  const rows = siteRows(d, NOW - HOUR, NOW + 1, SITES);
  assert.deepEqual(plain(rows), [
    { key: 'main', kind: 'site', label: 'app.example.com', host: 'app.example.com', total: 3, rejected: 0, blocked: 0, errors: 1 },
    { key: 'notes', kind: 'site', label: 'notes.example.org', host: 'notes.example.org', total: 0, rejected: 0, blocked: 0, errors: 0 },
    { key: 'main:ingest', kind: 'ingest', label: 'ingest.example.com', host: 'ingest.example.com', total: 1, rejected: 0, blocked: 0, errors: 0 },
    { key: OTHER_HOSTS, kind: 'other', label: '', host: OTHER_HOSTS, total: 5, rejected: 5, blocked: 0, errors: 0 },
  ]);
});

test('siteRows: no "other" row without such requests; works without any site', () => {
  const d = freshDb();
  add(d, NOW - 1, 'notes.example.org', 200);
  assert.deepEqual(siteRows(d, NOW - HOUR, NOW + 1, SITES).map((r) => r.kind), ['site', 'site', 'ingest']);
  // no sites at all: an answered name is its own row, a scan is "other"
  add(d, NOW - 2, '192.0.2.10', 444);
  assert.deepEqual(plain(siteRows(d, NOW - HOUR, NOW + 1, [])), [
    { key: 'host:notes.example.org', kind: 'host', label: 'notes.example.org', host: 'notes.example.org', total: 1, rejected: 0, blocked: 0, errors: 0 },
    { key: OTHER_HOSTS, kind: 'other', label: '', host: OTHER_HOSTS, total: 1, rejected: 1, blocked: 0, errors: 0 }]);
  assert.deepEqual(siteRows(freshDb(), NOW - HOUR, NOW, null), []);
});

test('hostFilter: "~" with the known hosts means every other host name (also none); without known hosts it is no filter', () => {
  assert.deepEqual(hostFilter(OTHER_HOSTS, ['app.example.com', 'notes.example.org']), { sql: '(host IS NULL OR host NOT IN (?, ?))', params: ['app.example.com', 'notes.example.org'] });
  assert.deepEqual(hostFilter(OTHER_HOSTS, []), { sql: 'host IS NULL OR host IS NOT NULL', params: [] });
  assert.equal(hostFilter(OTHER_HOSTS), null);
  assert.deepEqual(hostFilter('app.example.com', ['x.example.com']), { sql: 'host = ?', params: ['app.example.com'] });
  assert.deepEqual(hostFilter('-', ['x.example.com']), { sql: 'host IS NULL', params: [] });
});

test('siteRows: a name outside the sites that was answered (e.g. an ingest host from .env) gets its own row, scans stay "other"', () => {
  const d = freshDb();
  add(d, NOW - 1, 'ingest.internal', 200, 'POST'); add(d, NOW - 2, 'ingest.internal', 204, 'POST'); add(d, NOW - 3, 'ingest.internal', 444, 'POST');
  add(d, NOW - 4, '192.0.2.10', 444); add(d, NOW - 5, '_', 444);
  assert.deepEqual(plain(siteRows(d, NOW - HOUR, NOW + 1, SITES)).slice(3), [
    { key: 'host:ingest.internal', kind: 'host', label: 'ingest.internal', host: 'ingest.internal', total: 3, rejected: 1, blocked: 0, errors: 0 },
    { key: OTHER_HOSTS, kind: 'other', label: '', host: OTHER_HOSTS, total: 2, rejected: 2, blocked: 0, errors: 0 },
  ]);
  // extra = 0: no single rows, everything outside the sites is "other"
  assert.deepEqual(siteRows(d, NOW - HOUR, NOW + 1, SITES, 0).slice(3).map((r) => [r.kind, r.total]), [['other', 5]]);
});

// ── v0.14.0: user-agent rules and bot check ──

function addMarked(d: DatabaseSync, ts: number, host: string | null, status: number, uar: number | null, bot: string | null) {
  d.prepare('INSERT INTO requests(ts, ip, cc, method, uri, proto, status, bytes, rt, geo, ban, mode, allow, host, ua, uar, bot) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)')
    .run(ts, '203.0.113.5', 'DE', 'GET', '/', 'HTTP/2.0', status, 100, 0.01, 1, 0, 0, null, host, 'test', uar, bot);
}

test('siteStats / siteRows: a user-agent block counts as rejected, the bot check\'s own 403 is not "blocked" and no error', () => {
  const d = freshDb();
  addMarked(d, NOW - 100, 'app.example.com', 444, 1, null);   // user-agent rule
  addMarked(d, NOW - 200, 'app.example.com', 403, 2, 'c');    // check page
  addMarked(d, NOW - 300, 'app.example.com', 403, 0, 'd');    // refused without page
  addMarked(d, NOW - 400, 'app.example.com', 403, 0, 'f');    // forged solution
  addMarked(d, NOW - 500, 'app.example.com', 204, 0, 'p');    // passed
  addMarked(d, NOW - 600, 'app.example.com', 403, 0, null);   // WAF
  add(d, NOW - 700, 'app.example.com', 403);                  // stored before the columns existed
  assert.deepEqual(plain(siteStats(d, NOW - HOUR, NOW + 1)), [{ host: 'app.example.com', total: 7, rejected: 1, blocked: 2, errors: 0 }]);
  const rows = siteRows(d, NOW - HOUR, NOW + 1, [{ id: 'app', enabled: true, domains: ['app.example.com'], ingest: null }]);
  assert.deepEqual(rows.map((r) => [r.key, r.total, r.rejected, r.blocked, r.errors]), [['app', 7, 1, 2, 0]]);
});

test('botStats: checked = pages shown, passed, not solved = checked − passed (never below 0); only the given hosts and range', () => {
  const d = freshDb();
  for (let i = 0; i < 5; i++) addMarked(d, NOW - 1000 - i, 'shop.example.com', 403, 0, 'c');
  for (let i = 0; i < 3; i++) addMarked(d, NOW - 500 - i, 'shop.example.com', 204, 0, 'p');
  addMarked(d, NOW - 400, 'www.example.com', 403, 2, 'c');     // second domain of the same site
  addMarked(d, NOW - 300, 'shop.example.com', 403, 0, 'd');    // refused without page: no check shown
  addMarked(d, NOW - 200, 'shop.example.com', 403, 0, 'f');    // forged: not "checked"
  addMarked(d, NOW - 100, 'app.example.com', 403, 0, 'c');     // another site
  addMarked(d, NOW - 3 * HOUR, 'shop.example.com', 403, 0, 'c'); // before the range
  addMarked(d, NOW - 50, 'shop.example.com', 200, 0, null);
  assert.deepEqual(botStats(d, NOW - HOUR, NOW + 1, ['shop.example.com', 'www.example.com']), { checked: 6, passed: 3, notSolved: 3 });
  assert.deepEqual(botStats(d, NOW - HOUR, NOW + 1, ['app.example.com']), { checked: 1, passed: 0, notSolved: 1 });
  assert.deepEqual(botStats(d, NOW - HOUR, NOW + 1, ['none.example.com']), { checked: 0, passed: 0, notSolved: 0 });
  assert.deepEqual(botStats(d, NOW - HOUR, NOW + 1, []), { checked: 0, passed: 0, notSolved: 0 });
  // more passed than shown inside the range (the page was shown before it): not negative
  const e = freshDb();
  addMarked(e, NOW - 100, 'shop.example.com', 204, 0, 'p');
  addMarked(e, NOW - 90, 'shop.example.com', 204, 0, 'p');
  addMarked(e, NOW - 80, 'shop.example.com', 403, 0, 'c');
  assert.deepEqual(botStats(e, NOW - HOUR, NOW + 1, ['shop.example.com']), { checked: 1, passed: 2, notSolved: 0 });
});

test('botStatsBySite: one entry per site, the same figures as botStats', () => {
  const d = freshDb();
  for (let i = 0; i < 4; i++) addMarked(d, NOW - 1000 - i, 'shop.example.com', 403, 0, 'c');
  addMarked(d, NOW - 500, 'www.example.com', 204, 0, 'p');
  addMarked(d, NOW - 400, 'app.example.com', 403, 0, 'c');
  addMarked(d, NOW - 300, 'other.example.org', 403, 0, 'c');
  const sites = [{ id: 'shop', domains: ['shop.example.com', 'www.example.com'] }, { id: 'app', domains: ['app.example.com'] }, { id: 'api', domains: ['api.example.com'] }];
  const m = botStatsBySite(d, NOW - HOUR, NOW + 1, sites);
  assert.deepEqual([...m.keys()], ['shop', 'app', 'api']);
  for (const s of sites) assert.deepEqual(m.get(s.id), botStats(d, NOW - HOUR, NOW + 1, s.domains), s.id);
  assert.deepEqual(m.get('shop'), { checked: 4, passed: 1, notSolved: 3 });
  assert.deepEqual(m.get('api'), { checked: 0, passed: 0, notSolved: 0 });
  assert.equal(botStatsBySite(d, NOW - HOUR, NOW + 1, []).size, 0);
});
