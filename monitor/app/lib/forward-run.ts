// One run of the log forwarding: reads what follows the stored positions in batches, sends each over its own connection and
// moves the positions on only after the receiver has taken it. A failure ends the run; the next try waits longer each time,
// up to 5 minutes. A receiver too slow for a batch (timeout, or no goodbye) gets half as much the next time, down to a single
// entry; the size grows again when a batch went quickly. Otherwise the same entries would be sent over and over. Reading is a bounded query per batch and sending is asynchronous, so the log reader is never held up.
// Pure apart from the injected transport and clock. Tested in test/forward.test.ts.
import type { DatabaseSync } from 'node:sqlite';
import { sourcesOf, syslogLine, type ForwardConfig, type ForwardSource } from './forward.ts';
import { TABLE, clampCursors, forwardRev, readForward, readForwardState, rowLine, writeForwardState, type ForwardState } from './forward-store.ts';
import type { SendResult } from './forward-send.ts';
import { immediate } from './tx.ts';

const WAIT_MS = [5_000, 10_000, 30_000, 60_000, 120_000, 300_000];
export const BATCH = 1000;
const LONGEST_WAIT_MS = Math.max(...WAIT_MS);
/** a batch confirmed within this time may be followed by one twice the size: that one then still ends well before the limits of
 *  forward-send.ts, so a slow receiver is not driven into a failure (and into doubled entries) again and again */
export const QUICK_MS = 20_000;
/** a run ends after this time, the next one goes on (a new setting then applies soon) */
export const RUN_MS = 60_000;

export interface RunDeps { send: (c: ForwardConfig, lines: string[]) => Promise<SendResult>; now: () => number; host: string; batch?: number; budgetMs?: number; quickMs?: number }

export function failed(s: ForwardState, category: ForwardState['error'], now: number): ForwardState {
  const failures = s.failures + 1;
  return { ...s, error: category, errorAt: now, failSince: Math.min(s.failSince ?? now, now), failures, retryAt: now + WAIT_MS[Math.min(failures, WAIT_MS.length) - 1] };
}
export const succeeded = (s: ForwardState, now: number): ForwardState => ({ ...s, lastOk: now, error: null, errorAt: null, failSince: null, failures: 0, retryAt: null });

/** the next rows of all sources (at most `size`) as lines in order of time, and the positions after them */
function next(d: DatabaseSync, c: ForwardConfig, s: ForwardState, host: string, size: number): { lines: string[]; cursors: ForwardState['cursors']; read: number } {
  const cursors = { ...s.cursors }, entries: { ts: number; line: string }[] = [];
  const sources = sourcesOf(c);
  let read = 0;
  const take = (src: ForwardSource, limit: number): boolean => {
    const rows = d.prepare(`SELECT * FROM ${TABLE[src]} WHERE id > ? ORDER BY id LIMIT ?`).all(cursors[src] ?? 0, limit) as Record<string, unknown>[];
    for (const r of rows) {
      const e = rowLine(src, r, c.kinds);
      if (e) entries.push({ ts: e.ts, line: syslogLine(e, host) });
      cursors[src] = Number(r.id);
    }
    read += rows.length;
    return rows.length === limit;
  };
  // the same share for every source, so a flood of one kind does not hold up the others; what is left goes to those with more
  const share = Math.max(1, Math.floor(size / Math.max(1, sources.length)));
  for (const src of sources.filter((x) => take(x, share))) if (read < size) take(src, size - read);
  entries.sort((a, b) => a.ts - b.ts);
  return { lines: entries.map((e) => e.line), cursors, read };
}

export async function runForward(d: DatabaseSync, deps: RunDeps): Promise<void> {
  const end = Date.now() + (deps.budgetMs ?? RUN_MS), max = deps.batch ?? BATCH, quick = deps.quickMs ?? QUICK_MS;
  clampCursors(d);
  for (;;) {
    const c = readForward(d), rev = forwardRev(d), s = readForwardState(d), started = deps.now();
    // a time further ahead than the longest pause was written while the clock was wrong
    if (!c.enabled || (s.retryAt !== null && started < s.retryAt && s.retryAt - started <= LONGEST_WAIT_MS)) return;
    const size = Math.max(1, Math.min(s.size ?? max, max));
    const b = next(d, c, s, deps.host, size);
    if (!b.read) return;
    const r: SendResult | null = b.lines.length ? await deps.send(c, b.lines) : null;
    const go = immediate(d, () => {
      if (forwardRev(d) !== rev) return true;   // saved meanwhile: the new settings start from their own state
      const now = readForwardState(d);          // read again: rows may have been deleted while it was sending
      const moved = { ...now, cursors: { ...now.cursors } };
      if (r === null || r.ok) for (const k of Object.keys(b.cursors) as (keyof typeof b.cursors)[]) if (now.cursors[k] === s.cursors[k]) moved.cursors[k] = b.cursors[k];
      const ended = deps.now();
      if (r?.ok) moved.size = ended - started <= quick ? Math.min(max, size * 2) : size;
      else if (r && (r.category === 'timeout' || r.category === 'unconfirmed')) moved.size = Math.max(1, Math.floor(size / 2));
      writeForwardState(d, r === null ? moved : r.ok ? succeeded(moved, ended) : failed(moved, r.category, ended));
      return r === null || r.ok;
    });
    if (!go || Date.now() >= end) return;
    await new Promise((next) => setImmediate(next));   // also after a round without anything to send
  }
}
