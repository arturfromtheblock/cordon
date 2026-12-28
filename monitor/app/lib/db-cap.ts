// Byte limit of the monitor's database. The row limits (lib/ingest.ts) count rows and run once an hour, but a single
// log line carries text chosen by whoever sent the request (URI, user agent, host name; the WAF and the nginx error
// log more), so a flood of such lines from the internet could grow monitor.db on the host disk far beyond what the row
// limits suggest. capBytes runs after every log read: while the pages in use exceed the limit, it deletes the oldest
// lines of the log tables, the same share of each, for at most a time budget per read (at least as long as the read
// took, so deleting keeps up with a flood). SQLite reuses the freed pages for the next lines, so the file grows about
// one read past the limit (it never shrinks by itself – nothing runs VACUUM; a file that is already larger keeps its size).
// Takes the database handle first and imports with .ts, so the tests can load it without the app.
import type { DatabaseSync } from 'node:sqlite';
import { pruneRollup } from './rollup.ts';
import { immediate } from './tx.ts';

/** the tables filled from the logs with text of any length; small fixed-size rows (Fail2Ban events) are left alone */
export const CAPPED_TABLES = ['requests', 'waf', 'waf_watch', 'nginx_errors'] as const;
const MB = 1024 * 1024;
export const DEFAULT_DB_MB = 4096;
export const MIN_DB_MB = 256;
/** trims this share below the limit, so a full database is not trimmed again on every read */
const HEADROOM = 0.05;
/** rows deleted per transaction at most (keeps the write-ahead log small) */
const BATCH = 5000;
/** time per call after which no further transaction starts (a large database is trimmed over several reads) */
export const DEFAULT_BUDGET_MS = 250;

/** limit in bytes from MAX_DB_MB (megabytes): the default when unset or not a number, never below MIN_DB_MB */
export function dbLimitBytes(v: string | undefined): number {
  const n = Number(v);
  const mb = v !== undefined && v.trim() !== '' && Number.isFinite(n) && n > 0 ? n : DEFAULT_DB_MB;
  return Math.floor(Math.max(MIN_DB_MB, mb) * MB);
}

const pragma = (d: DatabaseSync, name: string) => Number((d.prepare(`PRAGMA ${name}`).get() as Record<string, number | bigint>)[name]);
/** bytes in pages that hold data (the file can be larger: pages on the free list are reused before it grows) */
export function usedBytes(d: DatabaseSync): number {
  return (pragma(d, 'page_count') - pragma(d, 'freelist_count')) * pragma(d, 'page_size');
}

/**
 * Keeps the pages in use at or below `maxBytes`: over the limit, it deletes the oldest lines (by time) of the log tables,
 * the same share of each, in small transactions, until the database is a little below the limit, the tables are
 * empty or `budgetMs` is used up (at least one transaction runs; the next call goes on); then drops the hourly sums of
 * the hours that are gone (pruneRollup). Returns the number of rows deleted.
 */
export function capBytes(d: DatabaseSync, maxBytes: number, opts: { budgetMs?: number } = {}): number {
  const started = Date.now();
  const budgetMs = opts.budgetMs ?? DEFAULT_BUDGET_MS;
  let used = usedBytes(d);
  if (used <= maxBytes) return 0;
  const target = maxBytes * (1 - HEADROOM);
  const rows = new Map<string, number>();
  for (const t of CAPPED_TABLES) rows.set(t, Number((d.prepare(`SELECT COUNT(*) AS n FROM ${t}`).get() as { n: number }).n));
  let deleted = 0;
  while (used > target) {
    const total = [...rows.values()].reduce((a, b) => a + b, 0);
    if (!total) break;
    const share = Math.min((used - target) / used, BATCH / total);
    const largest = CAPPED_TABLES.reduce((a, b) => (rows.get(b)! > rows.get(a)! ? b : a));
    let n = 0;
    immediate(d, () => {
      for (const t of CAPPED_TABLES) {
        let k = Math.floor(rows.get(t)! * share);
        if (t === largest) k = Math.max(1, k); // always progress, even when the share rounds down to nothing
        if (!k) continue;
        const c = Number(d.prepare(`DELETE FROM ${t} WHERE id IN (SELECT id FROM ${t} ORDER BY ts LIMIT ?)`).run(k).changes);
        rows.set(t, rows.get(t)! - c);
        n += c;
      }
    });
    if (!n) break;
    deleted += n;
    used = usedBytes(d);
    if (Date.now() - started >= budgetMs) break;
  }
  if (deleted) pruneRollup(d);
  return deleted;
}
