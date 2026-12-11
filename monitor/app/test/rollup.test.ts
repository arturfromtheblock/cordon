// Hourly sums of the request log (lib/rollup.ts): long ranges read them instead of every request line. The figures
// must be the same with and without the sums – every test compares against the plain request log.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { SCHEMA } from '../lib/db.ts';
import { migrate } from '../lib/schema.ts';
import { HOUR, pruneRollup, requestBuckets, requestsByCountry, requestTotals, resetRollup, rolledThrough, rollStep, splitAt } from '../lib/rollup.ts';
import { siteRows } from '../lib/site-stats.ts';

const DAY = 24 * HOUR;
// 12:20 UTC – an hour is under way, the day is not over
const NOW = Date.UTC(2026, 10, 10, 12, 20, 0);
const TO = Date.UTC(2026, 10, 11, 0, 0, 0);
const FROM = TO - 30 * DAY;

function freshDb(): DatabaseSync {
  const d = new DatabaseSync(':memory:');
  d.exec(SCHEMA);
  migrate(d, NOW);
  return d;
}
function rawDb(): DatabaseSync {
  const d = new DatabaseSync(':memory:');
  d.exec(SCHEMA);
  return d;
}
interface Row { ts: number; host?: string | null; cc?: string | null; status?: number; method?: string | null; geo?: number | null; uar?: number | null; bot?: string | null }
function add(d: DatabaseSync, r: Row) {
  const method = r.method === undefined ? 'GET' : r.method;
  d.prepare('INSERT INTO requests(ts, ip, cc, method, uri, proto, status, bytes, rt, geo, ban, mode, host, ua, uar, bot) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)')
    .run(r.ts, '203.0.113.5', r.cc === undefined ? 'DE' : r.cc, method, method ? '/' : null, 'HTTP/2.0', r.status ?? 200, 100, 0.01,
      r.geo === undefined ? 1 : r.geo, 0, 0, r.host === undefined ? 'app.example.com' : r.host, 'test', r.uar ?? null, r.bot ?? null);
}
/** the same invented traffic for every database: every kind of line the figures tell apart, spread over 12 days */
function seed(d: DatabaseSync, until = NOW, days = 12) {
  let s = 7;
  const rnd = () => (s = (s * 1103515245 + 12345) & 0x7fffffff) / 0x7fffffff;
  const pick = <T,>(a: T[]) => a[Math.floor(rnd() * a.length)];
  const hosts = ['app.example.com', 'www.example.com', 'shop.example.com', 'in.example.com', '192.0.2.10', 'other.example.net', null];
  const ccs = ['DE', 'DE', 'US', 'CN', 'LAN', 'VPN', null, 'xx'];
  const statuses = [200, 200, 200, 304, 404, 444, 444, 429, 403, 400, 502, 503, 504, 500];
  d.exec('BEGIN');
  for (let i = 0; i < 4000; i++) {
    const status = pick(statuses);
    add(d, {
      ts: until - Math.floor(rnd() * days * DAY), host: pick(hosts), cc: pick(ccs), status,
      method: status === 400 && rnd() < 0.7 ? null : 'GET', geo: pick([1, 0, null]),
      uar: status === 444 ? pick([0, 1, null]) : null, bot: status === 403 ? pick([null, 'c', 'd', 'f']) : rnd() < 0.05 ? 'p' : null,
    });
  }
  d.exec('COMMIT');
}
const SITES = [
  { id: 'app', enabled: true, domains: ['app.example.com', 'www.example.com'], ingest: { hostname: 'in.example.com' } },
  { id: 'shop', enabled: true, domains: ['shop.example.com'], ingest: null },
];
const plain = <T,>(v: T): T => JSON.parse(JSON.stringify(v)) as T;
const byCc = (rows: { cc: string }[]) => [...rows].sort((a, b) => a.cc.localeCompare(b.cc));
/** every figure of the overview that comes from the request log */
function figures(d: DatabaseSync, from = FROM, to = TO, bucketMs = DAY) {
  return plain({
    totals: requestTotals(d, from, to),
    buckets: requestBuckets(d, from, to, bucketMs),
    countries: byCc(requestsByCountry(d, from, to)),
    sites: siteRows(d, from, to, SITES),
  });
}
const rollAll = (d: DatabaseSync, now = NOW) => rollStep(d, now, { maxHours: 100000, budgetMs: 60000 });
const hours = (d: DatabaseSync) => (d.prepare('SELECT COUNT(DISTINCT hour) AS n FROM requests_hourly').get() as { n: number }).n;

test('the figures are the same with and without hourly sums (30 days, 7 days)', () => {
  const plainDb = rawDb(); seed(plainDb);
  const d = freshDb(); seed(d);
  const before = figures(d);
  assert.deepEqual(before, figures(plainDb));
  assert.ok(before.totals.total > 3000);
  const r = rollAll(d);
  assert.equal(r.done, true);
  assert.equal(r.through, Date.UTC(2026, 10, 10, 12, 0, 0));
  assert.ok(hours(d) > 200);
  // the long ranges now read the sums up to the last full hour
  assert.equal(splitAt(d, FROM, TO), r.through);
  assert.deepEqual(figures(d), before);
  const week = [TO - 7 * DAY, TO, 6 * HOUR] as const;
  assert.deepEqual(figures(d, ...week), figures(plainDb, ...week));
});

test('a range that does not start on a full hour reads the request log only', () => {
  const plainDb = rawDb(); seed(plainDb);
  const d = freshDb(); seed(d); rollAll(d);
  const from = NOW - HOUR + 120000, to = NOW + 120000;
  assert.equal(splitAt(d, from, to), from);
  assert.deepEqual(figures(d, from, to, 120000), figures(plainDb, from, to, 120000));
});

test('rollStep works in steps: a half-built table already gives the right figures', () => {
  const d = freshDb(); seed(d);
  const want = figures(d);
  const a = rollStep(d, NOW, { maxHours: 30, budgetMs: 60000 });
  assert.equal(a.rolled, 30);
  assert.equal(a.done, false);
  assert.deepEqual(figures(d), want);
  let n = 0;
  while (!rollStep(d, NOW, { maxHours: 50, budgetMs: 60000 }).done) { assert.deepEqual(figures(d), want); if (++n > 100) assert.fail('never done'); }
  assert.deepEqual(figures(d), want);
  // nothing left to do: no hour is written again
  assert.deepEqual(plain(rollStep(d, NOW, { maxHours: 50, budgetMs: 60000 })), { rolled: 0, through: Date.UTC(2026, 10, 10, 12, 0, 0), done: true });
});

test('the hour under way is not summed up; a finished hour is, one minute after it ended and once a later line is stored', () => {
  const d = freshDb();
  const h11 = Date.UTC(2026, 10, 10, 11, 0, 0), h12 = h11 + HOUR, h13 = h12 + HOUR;
  add(d, { ts: h11 + 5 }); add(d, { ts: h12 + 5 });
  assert.equal(rollAll(d, NOW).through, h12);
  assert.equal(rollAll(d, h13 + 30000).through, h12);
  // no line after 12:00 yet: the log may still be read up to there (after a pause) – the hour stays open
  assert.equal(rollAll(d, h13 + 61000).through, h12);
  add(d, { ts: h13 + 2000 });
  assert.equal(rollAll(d, h13 + 30000).through, h12);
  assert.equal(rollAll(d, h13 + 61000).through, h13);
  assert.equal(requestTotals(d, FROM, TO).total, 3);
});

test('a log read in pieces after a pause: no hour is summed before its lines are in, none twice', () => {
  const plainDb = rawDb();
  const d = freshDb();
  const start = Date.UTC(2026, 10, 10, 2, 0, 0);
  let written = 0;
  // six hours of backlog arrive in ten pieces while the clock already shows 12:20
  for (let piece = 0; piece < 10; piece++) {
    for (let i = 0; i < 60; i++) {
      const ts = start + Math.floor(((piece * 60 + i) / 600) * 6 * HOUR);
      for (const x of [plainDb, d]) add(x, { ts, status: i % 3 ? 200 : 444 });
    }
    const r = rollStep(d, NOW, { maxHours: 100000, budgetMs: 60000 });
    written += r.rolled;
    assert.ok(r.through <= Math.floor((start + ((piece * 60 + 59) / 600) * 6 * HOUR) / HOUR) * HOUR);
    assert.deepEqual(figures(d), figures(plainDb));
  }
  assert.equal(written, 5); // 02:00 to 06:59 – the hour of the newest line (07:xx) stays open
});

test('lines that arrive late for an hour already summed up are counted (the hour is built again)', () => {
  const plainDb = rawDb(); seed(plainDb);
  const d = freshDb(); seed(d); rollAll(d);
  for (const x of [plainDb, d]) {
    add(x, { ts: NOW - 3 * DAY + 17, host: 'shop.example.com', status: 444, cc: 'US' });
    add(x, { ts: NOW - 5 * HOUR, host: 'late.example.net', status: 200, cc: 'FR' });
  }
  // before the next step: the sums are stale, so the result may lag – after it, it must be exact
  const r = rollAll(d);
  assert.ok(r.rolled >= 3 * 24);
  assert.deepEqual(figures(d), figures(plainDb));
});

test('new lines of the hour under way are counted at once, without a step', () => {
  const plainDb = rawDb(); seed(plainDb);
  const d = freshDb(); seed(d); rollAll(d);
  for (const x of [plainDb, d]) add(x, { ts: NOW + 1000, host: 'app.example.com', status: 502, cc: 'DE' });
  assert.deepEqual(figures(d), figures(plainDb));
});

test('pruneRollup: hours before the oldest stored request go, the hour the cut went through is summed again', () => {
  const plainDb = rawDb(); seed(plainDb);
  const d = freshDb(); seed(d); rollAll(d);
  const cut = NOW - 6 * DAY; // 12:20 – inside an hour
  for (const x of [plainDb, d]) x.prepare('DELETE FROM requests WHERE ts < ?').run(cut);
  const before = hours(d);
  assert.notDeepEqual(figures(d), figures(plainDb)); // the sums still count the deleted lines
  pruneRollup(d);
  assert.ok(hours(d) < before);
  const oldest = (d.prepare('SELECT MIN(hour) AS h FROM requests_hourly').get() as { h: number }).h;
  assert.equal(oldest, Math.floor(cut / HOUR) * HOUR);
  // every figure matches the request log again, also for ranges that start before the cut
  assert.deepEqual(figures(d), figures(plainDb));
  assert.deepEqual(figures(d, TO - 7 * DAY, TO, 6 * HOUR), figures(plainDb, TO - 7 * DAY, TO, 6 * HOUR));
});

test('an emptied request log (demo start-over) empties the sums; resetRollup does the same', () => {
  const d = freshDb(); seed(d); rollAll(d);
  d.exec('DELETE FROM requests');
  rollAll(d);
  assert.equal(hours(d), 0);
  assert.equal(rolledThrough(d), 0);
  assert.equal(requestTotals(d, FROM, TO).total, 0);
  seed(d); rollAll(d);
  assert.ok(hours(d) > 0);
  resetRollup(d);
  assert.equal(hours(d), 0);
  assert.equal(rolledThrough(d), 0);
  const plainDb = rawDb(); seed(plainDb);
  assert.deepEqual(figures(d), figures(plainDb));
});

test('a log that shrank and grew again between two steps is noticed (ids start over)', () => {
  const plainDb = rawDb(); seed(plainDb, NOW, 3);
  const d = freshDb(); seed(d); rollAll(d);
  d.exec('DELETE FROM requests');
  seed(d, NOW, 3);
  rollAll(d);
  assert.deepEqual(figures(d), figures(plainDb));
});

test('without the tables (database of an older version) everything reads the request log', () => {
  const d = rawDb(); seed(d);
  assert.equal(rolledThrough(d), 0);
  assert.equal(splitAt(d, FROM, TO), FROM);
  assert.ok(requestTotals(d, FROM, TO).total > 3000);
});

test('requestTotals: an empty range gives zeros, not NULL', () => {
  const d = freshDb();
  assert.deepEqual(plain(requestTotals(d, FROM, TO)), { total: 0, rejected: 0, r444: 0, rUa: 0, r429: 0, r400: 0, s5xx: 0, s502: 0, s504: 0, s503: 0 });
  assert.deepEqual(requestBuckets(d, FROM, TO, DAY), []);
  assert.deepEqual(requestsByCountry(d, FROM, TO), []);
});

test('requestsByCountry: only two-letter countries; allowed when nginx let one request in', () => {
  const d = freshDb();
  add(d, { ts: NOW - 2 * DAY, cc: 'DE', geo: 0, status: 444 });
  add(d, { ts: NOW - 2 * DAY + 1, cc: 'DE', geo: 1, status: 429 });
  add(d, { ts: NOW - 2 * DAY + 2, cc: 'CN', geo: 0, status: 444 });
  add(d, { ts: NOW - 2 * DAY + 3, cc: 'LAN', geo: 1 });
  add(d, { ts: NOW - 2 * DAY + 4, cc: null, geo: null });
  const want = [{ cc: 'CN', total: 1, rejected: 1, rate: 0, allowed: 0 }, { cc: 'DE', total: 2, rejected: 2, rate: 1, allowed: 1 }];
  assert.deepEqual(plain(byCc(requestsByCountry(d, FROM, TO))), want);
  rollAll(d);
  assert.deepEqual(plain(byCc(requestsByCountry(d, FROM, TO))), want);
});

test('siteRows: the rows handed to the process do not grow with the number of different host names', () => {
  // any Host header is logged, so the number of names is up to the internet – the split must stay in SQL
  for (const rolled of [false, true]) {
    const d = freshDb();
    d.exec('BEGIN');
    for (let i = 0; i < 3000; i++) add(d, { ts: NOW - 2 * DAY + i, host: `scan-${i}.example.net`, status: 444, cc: 'US' });
    for (let i = 0; i < 80; i++) add(d, { ts: NOW - 2 * DAY + i, host: `answered-${i}.example.net`, status: 200 });
    add(d, { ts: NOW - 2 * DAY, host: 'app.example.com', status: 200 });
    d.exec('COMMIT');
    if (rolled) rollAll(d);
    let handed = 0;
    const counting = new Proxy(d, {
      get(target, prop) {
        if (prop !== 'prepare') { const v = Reflect.get(target, prop) as unknown; return typeof v === 'function' ? (v as (...a: unknown[]) => unknown).bind(target) : v; }
        return (sql: string) => {
          const st = target.prepare(sql);
          return {
            all: (...p: (string | number)[]) => { const rows = st.all(...p); handed += rows.length; return rows; },
            get: (...p: (string | number)[]) => { handed += 1; return st.get(...p); },
          };
        };
      },
    }) as DatabaseSync;
    const rows = siteRows(counting, FROM, TO, SITES, 8);
    assert.equal(rows.filter((r) => r.kind === 'host').length, 8);
    assert.equal(rows.find((r) => r.kind === 'other')?.total, 3000 + 80 - 8);
    assert.equal(rows.find((r) => r.key === 'app')?.total, 1);
    // the sites' names (at most 4 here), one sum, 8 answered names – plus the state row read by splitAt
    assert.ok(handed <= 4 + 1 + 8 + 1, `rows handed to the process: ${handed}`);
  }
});
