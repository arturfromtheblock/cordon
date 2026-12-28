// Hourly sums of the request log. The overview's long ranges (7 and 30 days) would otherwise read every stored request
// several times on each refresh – with a few million lines that takes many seconds on a small NAS. The sums hold one
// row per hour, host name and country; a long range reads them up to the last finished hour and the request log only
// for the rest, so the figures are the same as before and new requests still show at once.
//
// Kept up to date by rollStep (called after each log read, lib/ingest.ts), a bounded piece of work per call: the first
// run after an update fills the table from the oldest stored request onwards, a few hours of log per call. Until it has
// caught up – and in a database without these tables – every figure comes from the request log as before.
// Takes the database handle first and imports with .ts, so the tests can load it without the app.
import type { DatabaseSync } from 'node:sqlite';
import { BLOCKED_403, REJECTED, UA_CLOSED } from './request-mark.ts';
import { immediate } from './tx.ts';

export const HOUR = 3600000;
/** an hour counts as finished this long after it ended (the logs are read every 2 s; later lines are still caught) */
const SETTLE_MS = 60000;

/** created by schema step 7 (lib/schema.ts). No unique key: host and cc may be NULL, and an hour is always written whole. */
export const ROLLUP_SCHEMA = `
CREATE TABLE IF NOT EXISTS requests_hourly (
  hour INTEGER NOT NULL,             -- start of the hour, ms since epoch
  host TEXT,
  cc TEXT,
  total INTEGER NOT NULL,
  rejected INTEGER NOT NULL,
  r444 INTEGER NOT NULL,
  rua INTEGER NOT NULL,              -- of the 444: closed because of the user agent (rule or attack list)
  r429 INTEGER NOT NULL,
  r400 INTEGER NOT NULL,             -- TLS without a server name
  s5xx INTEGER NOT NULL,
  s502 INTEGER NOT NULL,
  s503 INTEGER NOT NULL,
  s504 INTEGER NOT NULL,
  blocked INTEGER NOT NULL,          -- 403 of the WAF or the application
  geo1 INTEGER NOT NULL              -- requests nginx let in by country (geo = 1)
);
CREATE INDEX IF NOT EXISTS requests_hourly_hour ON requests_hourly(hour);
CREATE TABLE IF NOT EXISTS requests_hourly_state (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  through INTEGER NOT NULL,          -- every hour before this one is summed up; 0 = nothing yet
  last_id INTEGER NOT NULL,          -- newest request seen by the last step, and its time
  last_ts INTEGER NOT NULL
);
INSERT OR IGNORE INTO requests_hourly_state VALUES (1, 0, 0, 0);
`;

const COLS = 'total, rejected, r444, rua, r429, r400, s5xx, s502, s503, s504, blocked, geo1';
/** one request line as a row of sums – the same columns as requests_hourly */
const RAW = `1 AS total, ${REJECTED} AS rejected, status = 444 AS r444, ${UA_CLOSED} AS rua, status = 429 AS r429,
  (status = 400 AND method IS NULL) AS r400, status >= 500 AS s5xx, status = 502 AS s502, status = 503 AS s503, status = 504 AS s504,
  ${BLOCKED_403} AS blocked, geo = 1 AS geo1`;
const sum0 = (c: string) => `COALESCE(SUM(${c}), 0)`;

interface State { through: number; last_id: number; last_ts: number }
function state(d: DatabaseSync): State | null {
  try {
    return (d.prepare('SELECT through, last_id, last_ts FROM requests_hourly_state WHERE id = 1').get() as unknown as State | undefined) ?? null;
  } catch { return null; } // tables not there (database of an older version)
}
const save = (d: DatabaseSync, s: State) => { d.prepare('UPDATE requests_hourly_state SET through = ?, last_id = ?, last_ts = ? WHERE id = 1').run(s.through, s.last_id, s.last_ts); };
const floorHour = (ts: number) => Math.floor(ts / HOUR) * HOUR;

/** every hour before this time is summed up (0: nothing) */
export function rolledThrough(d: DatabaseSync): number {
  return state(d)?.through ?? 0;
}

/** forgets all sums; the next steps build them again */
export function resetRollup(d: DatabaseSync) {
  if (!state(d)) return;
  immediate(d, () => {
    d.exec('DELETE FROM requests_hourly');
    save(d, { through: 0, last_id: 0, last_ts: 0 });
  });
}

/** writes one hour's sums from the request log, replacing what was there (inside the caller's transaction) */
function sumHour(d: DatabaseSync, h: number) {
  d.prepare('DELETE FROM requests_hourly WHERE hour = ?').run(h);
  d.prepare(`INSERT INTO requests_hourly(hour, host, cc, ${COLS})
    SELECT ?, host, cc, ${COLS.split(', ').map(sum0).join(', ')} FROM (SELECT host, cc, ${RAW} FROM requests WHERE ts >= ? AND ts < ?) GROUP BY host, cc`).run(h, h, h + HOUR);
}

/** after old requests were deleted (retention, row limit – both cut from the old end): drops the hours that lie wholly
 *  before the oldest stored request and sums the hour the cut went through again, so it counts only what is left */
export function pruneRollup(d: DatabaseSync) {
  const st = state(d);
  if (!st) return;
  const first = (d.prepare('SELECT MIN(ts) AS t FROM requests').get() as { t: number | null }).t;
  if (first === null) return; // an empty log is handled by rollStep
  const h = floorHour(first);
  immediate(d, () => {
    d.prepare('DELETE FROM requests_hourly WHERE hour < ?').run(h);
    if (h < st.through) sumHour(d, h);
  });
}

export interface RollResult { /** hours written by this call */ rolled: number; through: number; /** nothing left to do for now */ done: boolean }

/**
 * Sums up finished hours (ended a minute ago, and a later line is already stored), oldest first: at most `maxHours` and for about `budgetMs` per call (always at least one hour),
 * each hour in its own transaction. Lines that arrived for an hour already summed up (the monitor was stopped, a log
 * was read late) set the mark back, and those hours are written again. A request log that was emptied or replaced
 * (demo data) starts the sums over.
 */
export function rollStep(d: DatabaseSync, now: number = Date.now(), opts: { maxHours?: number; budgetMs?: number } = {}): RollResult {
  const st = state(d);
  if (!st) return { rolled: 0, through: 0, done: true };
  const maxHours = Math.max(1, opts.maxHours ?? 24);
  const budgetMs = opts.budgetMs ?? 150;
  const started = Date.now();
  const newest = d.prepare('SELECT id, ts FROM requests ORDER BY id DESC LIMIT 1').get() as { id: number; ts: number } | undefined;
  if (!newest) {
    if (st.through || st.last_id) resetRollup(d);
    return { rolled: 0, through: 0, done: true };
  }
  let through = st.through;
  if (st.last_id) {
    // the newest line of the last step is gone or another one: the log was emptied or replaced – start over
    const seen = d.prepare('SELECT ts FROM requests WHERE id = ?').get(st.last_id) as { ts: number } | undefined;
    if (newest.id < st.last_id || !seen || seen.ts !== st.last_ts) {
      resetRollup(d);
      through = 0;
    } else if (newest.id > st.last_id && through) {
      // "+ts" keeps SQLite on the id range (the new lines) instead of walking the time index
      const min = (d.prepare('SELECT MIN(+ts) AS t FROM requests WHERE id > ?').get(st.last_id) as { t: number | null }).t;
      if (min !== null && min < through) through = floorHour(min);
    }
  }
  if (!through) {
    const first = (d.prepare('SELECT MIN(ts) AS t FROM requests').get() as { t: number | null }).t;
    through = floorHour(first ?? now);
  }
  // never past the hour of the newest stored line: after a pause the log is read in pieces, and an hour whose lines
  // are still being read would be summed again on every run
  const latest = (d.prepare('SELECT MAX(ts) AS t FROM requests').get() as { t: number }).t;
  const end = Math.min(floorHour(now - SETTLE_MS), floorHour(latest));
  let rolled = 0;
  const mark = (t: number) => save(d, { through: t, last_id: newest.id, last_ts: newest.ts });
  if (through !== st.through || newest.id !== st.last_id) immediate(d, () => mark(through));
  while (through < end && rolled < maxHours && (rolled === 0 || Date.now() - started < budgetMs)) {
    const h = through;
    immediate(d, () => { sumHour(d, h); mark(h + HOUR); });
    through = h + HOUR;
    rolled++;
  }
  return { rolled, through, done: through >= end };
}

/** where a range changes from the sums to the request log: `from` when the sums cannot be used (range not on full
 *  hours, nothing summed up yet), otherwise the end of the summed hours, at most `to` */
export function splitAt(d: DatabaseSync, from: number, to: number): number {
  if (from % HOUR !== 0 || to <= from) return from;
  const through = rolledThrough(d);
  return through > from ? Math.min(through, floorHour(to)) : from;
}

/**
 * The requests in [from, to) as rows of sums (ts, host, cc and the columns of requests_hourly) for a FROM clause:
 * hourly rows up to the last finished hour, single request lines after it. Aggregate with SUM(total) instead of COUNT(*).
 */
export function requestSource(d: DatabaseSync, from: number, to: number): { sql: string; params: number[] } {
  const mid = splitAt(d, from, to);
  const raw = `SELECT ts, host, cc, ${RAW} FROM requests WHERE ts >= ? AND ts < ?`;
  if (mid <= from) return { sql: `(${raw})`, params: [from, to] };
  const sums = `SELECT hour AS ts, host, cc, ${COLS} FROM requests_hourly WHERE hour >= ? AND hour < ?`;
  if (mid >= to) return { sql: `(${sums})`, params: [from, to] };
  return { sql: `(${sums} UNION ALL ${raw})`, params: [from, mid, mid, to] };
}

export interface RequestTotals { total: number; rejected: number; r444: number; rUa: number; r429: number; r400: number; s5xx: number; s502: number; s504: number; s503: number }
/** the request figures of the overview's key figures */
export function requestTotals(d: DatabaseSync, from: number, to: number): RequestTotals {
  const s = requestSource(d, from, to);
  return d.prepare(`SELECT ${sum0('total')} AS total, ${sum0('rejected')} AS rejected, ${sum0('r444')} AS r444, ${sum0('rua')} AS rUa, ${sum0('r429')} AS r429,
      ${sum0('r400')} AS r400, ${sum0('s5xx')} AS s5xx, ${sum0('s502')} AS s502, ${sum0('s504')} AS s504, ${sum0('s503')} AS s503 FROM ${s.sql}`)
    .get(...s.params) as unknown as RequestTotals;
}

/** requests per bar of the chart: bar number from 0, only bars with requests. `bucketMs` is a whole number of hours
 *  whenever the sums are used (ranges on full hours have bars of full hours, lib/range.ts) */
export function requestBuckets(d: DatabaseSync, from: number, to: number, bucketMs: number): { b: number; total: number; rejected: number }[] {
  const s = requestSource(d, from, to);
  return d.prepare(`SELECT CAST((ts - ?) / ? AS INTEGER) AS b, SUM(total) AS total, ${sum0('rejected')} AS rejected FROM ${s.sql} GROUP BY b ORDER BY b`)
    .all(from, bucketMs, ...s.params) as unknown as { b: number; total: number; rejected: number }[];
}

/** per country (two capital letters only) for the world map; allowed = nginx let at least one request in */
export function requestsByCountry(d: DatabaseSync, from: number, to: number): { cc: string; total: number; rejected: number; rate: number; allowed: number }[] {
  const s = requestSource(d, from, to);
  return d.prepare(`SELECT cc, SUM(total) AS total, ${sum0('rejected')} AS rejected, ${sum0('r429')} AS rate, COALESCE(SUM(geo1) > 0, 0) AS allowed
      FROM ${s.sql} WHERE cc GLOB '[A-Z][A-Z]' GROUP BY cc`).all(...s.params) as unknown as { cc: string; total: number; rejected: number; rate: number; allowed: number }[];
}
