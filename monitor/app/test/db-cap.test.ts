// Byte limit of the monitor's database (lib/db-cap.ts): a flood of long log lines must not grow monitor.db past the
// limit, whatever the row limits allow. Invented data only.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { SCHEMA } from '../lib/db.ts';
import { migrate } from '../lib/schema.ts';
import { HOUR, requestTotals, rollStep } from '../lib/rollup.ts';
import { capBytes, dbLimitBytes, DEFAULT_DB_MB, MIN_DB_MB, usedBytes } from '../lib/db-cap.ts';

const MB = 1024 * 1024;
const NOW = Date.UTC(2026, 10, 10, 12, 20, 0);
// what a flood line can carry: 2000 characters of URI that take 2 bytes each in SQLite, a 500-character user agent
const LONG_URI = '/' + 'ÿ'.repeat(1999);
const LONG_UA = 'x'.repeat(500);

function freshDb(): DatabaseSync {
  const d = new DatabaseSync(':memory:');
  d.exec(SCHEMA);
  migrate(d, NOW);
  return d;
}
const count = (d: DatabaseSync, t: string) => (d.prepare(`SELECT COUNT(*) AS n FROM ${t}`).get() as { n: number }).n;
const minTs = (d: DatabaseSync, t: string) => (d.prepare(`SELECT MIN(ts) AS t FROM ${t}`).get() as { t: number | null }).t;
const maxTs = (d: DatabaseSync, t: string) => (d.prepare(`SELECT MAX(ts) AS t FROM ${t}`).get() as { t: number | null }).t;
const fileBytes = (d: DatabaseSync) => {
  const p = (n: string) => Number((d.prepare(`PRAGMA ${n}`).get() as Record<string, number>)[n]);
  return p('page_count') * p('page_size');
};

/** `n` request lines from `start` on, one per second, plus a WAF hit and an nginx error for every fifth line */
function flood(d: DatabaseSync, start: number, n: number, uri = LONG_URI, ua = LONG_UA) {
  const req = d.prepare('INSERT INTO requests(ts, ip, cc, method, uri, proto, status, bytes, rt, geo, ban, mode, host, ua, uar, bot) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)');
  const waf = d.prepare('INSERT INTO waf(ts, unique_id, ip, cc, method, uri, http_code, rule_id, msg, severity, data, matched) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)');
  const err = d.prepare('INSERT INTO nginx_errors(ts, level, msg, client, modsec) VALUES (?,?,?,?,?)');
  d.exec('BEGIN');
  for (let i = 0; i < n; i++) {
    const ts = start + i * 1000;
    req.run(ts, '203.0.113.7', 'DE', 'GET', uri, 'HTTP/2.0', 444, 0, 0, 1, 0, 0, 'unknown.example.net', ua, 0, null);
    if (i % 5 === 0) {
      waf.run(ts, `u${ts}`, '203.0.113.7', 'DE', 'GET', uri, 403, '942100', 'SQL Injection Attack Detected', 'CRITICAL', uri, uri);
      err.run(ts, 'error', `client sent invalid request ${uri}`, '203.0.113.7', 0);
    }
  }
  d.exec('COMMIT');
}

test('the limit comes from MAX_DB_MB: default when unset or not a positive number, never below the minimum', () => {
  assert.equal(dbLimitBytes(undefined), DEFAULT_DB_MB * MB);
  assert.equal(dbLimitBytes(''), DEFAULT_DB_MB * MB);
  assert.equal(dbLimitBytes('lots'), DEFAULT_DB_MB * MB);
  assert.equal(dbLimitBytes('-1'), DEFAULT_DB_MB * MB);
  assert.equal(dbLimitBytes('0'), DEFAULT_DB_MB * MB);
  assert.equal(dbLimitBytes('10'), MIN_DB_MB * MB);
  assert.equal(dbLimitBytes('8192'), 8192 * MB);
});

test('below the limit nothing is deleted', () => {
  const d = freshDb();
  flood(d, NOW - 3600000, 200);
  assert.equal(capBytes(d, usedBytes(d) + MB), 0);
  assert.equal(count(d, 'requests'), 200);
  assert.equal(count(d, 'waf'), 40);
  assert.equal(count(d, 'nginx_errors'), 40);
});

test('over the limit the oldest log lines go, the newest and every other table stay', () => {
  const d = freshDb();
  d.prepare("INSERT INTO audit(ts, actor, action, target, reason, ok, detail) VALUES (?, 'admin@example.com', 'mode', 'site', NULL, 1, NULL)").run(NOW - 86400000);
  const start = NOW - 3 * 3600000;
  flood(d, start, 3000);
  const newest = maxTs(d, 'requests');
  const limit = 4 * MB;
  assert.ok(usedBytes(d) > 3 * limit, 'the flood is far over the limit');
  assert.ok(capBytes(d, limit) > 0);
  assert.ok(usedBytes(d) <= limit, `in use ${usedBytes(d)} > limit ${limit}`);
  // cut from the old end, the newest line of every log table is still there
  assert.equal(maxTs(d, 'requests'), newest);
  assert.ok(minTs(d, 'requests')! > start);
  for (const t of ['waf', 'nginx_errors']) {
    assert.ok(count(d, t) > 0, `${t} keeps its newest lines`);
    assert.ok(minTs(d, t)! > start, `${t} lost its oldest lines`);
  }
  assert.equal(count(d, 'audit'), 1);
  assert.equal(count(d, 'users'), 0);
});

test('a sustained flood keeps the file at the limit: freed pages are reused, the file does not keep growing', () => {
  const d = freshDb();
  const limit = 3 * MB;
  let ts = NOW - 6 * 3600000;
  let biggest = 0;
  // 40 reads of 100 long lines each (about 18 MB of rows in all, six times the limit)
  for (let round = 0; round < 40; round++) {
    flood(d, ts, 100);
    ts += 100 * 1000;
    capBytes(d, limit);
    assert.ok(usedBytes(d) <= limit);
    biggest = Math.max(biggest, fileBytes(d));
  }
  // one read past the limit at most (100 lines of about 5 KB plus their WAF hits and errors), not the whole flood
  assert.ok(biggest <= limit + 2 * MB, `file grew to ${biggest} bytes`);
  assert.equal(maxTs(d, 'requests'), ts - 1000);
});

test('the hourly sums lose the hours that were cut and still match the request log', () => {
  const d = freshDb();
  const start = Date.UTC(2026, 10, 10, 6, 0, 0);
  flood(d, start, 4 * 3600, '/short', 'agent'); // one short line per second for four hours
  flood(d, start + 4 * 3600000, 1500); // then a flood of long lines
  rollStep(d, NOW, { maxHours: 100000, budgetMs: 60000 });
  const limit = 4 * MB;
  assert.ok(capBytes(d, limit) > 0);
  const first = minTs(d, 'requests')!;
  const hour = Math.floor(first / HOUR) * HOUR;
  const older = (d.prepare('SELECT COUNT(*) AS n FROM requests_hourly WHERE hour < ?').get(hour) as { n: number }).n;
  assert.equal(older, 0);
  const to = Math.floor(NOW / HOUR) * HOUR;
  assert.equal(requestTotals(d, start, to).total, (d.prepare('SELECT COUNT(*) AS n FROM requests WHERE ts >= ? AND ts < ?').get(start, to) as { n: number }).n);
});

test('when other tables alone are over the limit, the log tables are emptied once and it stops', () => {
  const d = freshDb();
  flood(d, NOW - 3600000, 50);
  const ins = d.prepare("INSERT INTO audit(ts, actor, action, target, reason, ok, detail) VALUES (?, 'admin@example.com', 'note', NULL, NULL, 1, ?)");
  d.exec('BEGIN');
  for (let i = 0; i < 500; i++) ins.run(NOW - i, 'd'.repeat(4000));
  d.exec('COMMIT');
  assert.equal(capBytes(d, MB), 50 + 10 + 10);
  for (const t of ['requests', 'waf', 'nginx_errors']) assert.equal(count(d, t), 0);
  assert.equal(count(d, 'audit'), 500);
  assert.equal(capBytes(d, MB), 0);
});

test('a database far over the limit is trimmed in pieces: one transaction per call when the time budget is used up', () => {
  const d = freshDb();
  flood(d, NOW - 6 * 3600000, 12000, '/short-' + 'a'.repeat(300), 'agent');
  const limit = Math.floor(usedBytes(d) / 4);
  const before = count(d, 'requests') + count(d, 'waf') + count(d, 'nginx_errors');
  const first = capBytes(d, limit, { budgetMs: 0 });
  assert.ok(first > 0 && first <= 5000 + 3, `one batch at most, deleted ${first}`);
  assert.ok(usedBytes(d) > limit, 'still over the limit after one piece');
  let calls = 1;
  while (usedBytes(d) > limit && calls < 50) { capBytes(d, limit, { budgetMs: 0 }); calls++; }
  assert.ok(usedBytes(d) <= limit, `not below the limit after ${calls} calls`);
  assert.ok(calls > 1);
  const left = count(d, 'requests') + count(d, 'waf') + count(d, 'nginx_errors');
  assert.ok(left > 0 && left < before);
});
