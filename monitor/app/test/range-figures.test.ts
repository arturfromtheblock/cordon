// The menu's figures per time range (lib/range-figures.ts): the same with and without the hourly sums, and each range
// counts only its own stretch – a longer range never shows the 24-hour figure.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { SCHEMA } from '../lib/db.ts';
import { migrate } from '../lib/schema.ts';
import { HOUR, rollStep } from '../lib/rollup.ts';
import { rangeFigures } from '../lib/range-figures.ts';

const DAY = 24 * HOUR;
const NOW = Date.UTC(2026, 10, 10, 12, 20, 0);
const TO = Math.ceil(NOW / HOUR) * HOUR;

function db(): DatabaseSync {
  const d = new DatabaseSync(':memory:');
  d.exec(SCHEMA);
  migrate(d, NOW);
  return d;
}
function req(d: DatabaseSync, ts: number, status = 200, cc: string | null = 'DE', method: string | null = 'GET') {
  d.prepare('INSERT INTO requests(ts, ip, cc, method, uri, proto, status, bytes, rt, geo, ban, mode, host, ua) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)')
    .run(ts, '203.0.113.5', cc, method, method ? '/' : null, 'HTTP/2.0', status, 100, 0.01, 1, 0, 0, 'app.example.com', 'test');
}
function seed(d: DatabaseSync) {
  // one day old: 3 requests (US, 444, 502); a week old: 2 (CN, 429); 20 days old: 1 (FR); 40 days: outside every range
  for (const [age, status, cc] of [[2 * HOUR, 200, 'DE'], [5 * HOUR, 444, 'US'], [20 * HOUR, 502, 'DE'], [3 * DAY, 429, 'CN'], [6 * DAY, 200, 'LAN'],
    [20 * DAY, 200, 'FR'], [40 * DAY, 200, 'JP']] as const) req(d, NOW - age, status, cc);
  req(d, NOW - 10 * 60000, 200, 'NL'); // within the last hour
  d.prepare("INSERT INTO waf(ts, unique_id, ip, http_code, rule_id) VALUES (?, 'a', '203.0.113.5', 403, '942100'), (?, 'a', '203.0.113.5', 403, '949110'), (?, 'b', '203.0.113.6', 403, '942100'), (?, 'c', '203.0.113.7', 200, '920350')")
    .run(NOW - 3 * HOUR, NOW - 3 * HOUR, NOW - 10 * DAY, NOW - HOUR);
  d.prepare("INSERT INTO nginx_errors(ts, level, msg, modsec) VALUES (?, 'error', 'x', 0), (?, 'warn', 'y', 0), (?, 'error', 'z', 1), (?, 'crit', 'w', 0)")
    .run(NOW - 2 * HOUR, NOW - 2 * HOUR, NOW - 2 * HOUR, NOW - 25 * DAY);
}
const ranges = { '1h': TO - HOUR, '24h': TO - DAY, '7d': TO - 7 * DAY, '30d': TO - 30 * DAY };
const all = (d: DatabaseSync) => Object.fromEntries(Object.entries(ranges).map(([k, from]) => [k, rangeFigures(d, from, TO)]));

test('each range counts its own stretch', () => {
  const d = db();
  seed(d);
  const f = all(d);
  assert.deepEqual(f['1h'], { requests: 1, rejected: 0, countries: 1, waf: 0, errors: 0 });
  assert.deepEqual(f['24h'], { requests: 4, rejected: 1, countries: 3, waf: 1, errors: 2 });
  assert.deepEqual(f['7d'], { requests: 6, rejected: 2, countries: 4, waf: 1, errors: 2 });
  assert.deepEqual(f['30d'], { requests: 7, rejected: 2, countries: 5, waf: 2, errors: 3 });
});

test('the same figures from the hourly sums as from the request log', () => {
  const d = db();
  seed(d);
  const before = all(d);
  while (!rollStep(d, NOW, { maxHours: 1000, budgetMs: 10000 }).done) { /* catch up */ }
  assert.ok((d.prepare('SELECT COUNT(*) AS n FROM requests_hourly').get() as { n: number }).n > 0);
  assert.deepEqual(plain(all(d)), plain(before));
});

test('an empty database gives zeros', () => {
  assert.deepEqual(rangeFigures(db(), TO - DAY, TO), { requests: 0, rejected: 0, countries: 0, waf: 0, errors: 0 });
});

function plain<T>(v: T): T { return JSON.parse(JSON.stringify(v)) as T; }
