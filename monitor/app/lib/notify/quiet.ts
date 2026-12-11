// Quiet hours: a per-channel window on the host's local wall clock (the container's TZ is set). Non-urgent messages that
// arise inside the window are stored as `held` (state.ts enqueue); when it ends, flushQuiet replaces them by ONE digest.
// Decision for the held rows: they are kept for the list in the interface with result `sent`, attempts 0 and error
// 'digest' (never sent on their own); the digest row is `pending`, so dueDeliveries stays "pending rows only".
import type { DatabaseSync } from 'node:sqlite';
import { makeT } from '../i18n/index.ts';
import { immediate } from '../tx.ts';
import type { Channel } from './config.ts';
import { digestMessage } from './message.ts';

export const DIGEST_EVENT = 'digest';
const minutesOf = (hhmm: string): number => Number(hhmm.slice(0, 2)) * 60 + Number(hhmm.slice(3, 5));

/** true when `now` (local time) is inside the window [from, to); a window may cross midnight; equal ends are never active */
export function inQuiet(q: Channel['quiet'], now: Date): boolean {
  if (!q) return false;
  const from = minutesOf(q.from), to = minutesOf(q.to), m = now.getHours() * 60 + now.getMinutes();
  if (from === to) return false;
  return from < to ? m >= from && m < to : m >= from || m < to;
}

/** true when the window was on at `prev` and is over at `now`: once per end, also when the tick is late */
export function quietEnded(q: Channel['quiet'], prev: Date, now: Date): boolean {
  return inQuiet(q, prev) && !inQuiet(q, now);
}

/**
 * For every enabled channel that has held rows and whose window is over: one pending digest row (in the channel's language)
 * and the held rows marked as described in the header. `prev` is the previous tick; a channel whose window ended without
 * being seen (restart, quiet hours removed) is flushed as well, as soon as it is not inside a window. Returns the digests made.
 */
export function flushQuiet(d: DatabaseSync, channels: readonly Channel[], prev: Date, now: Date): number {
  let made = 0;
  const nowMs = now.getTime();
  for (const c of channels) {
    if (!c.enabled || !(quietEnded(c.quiet, prev, now) || !inQuiet(c.quiet, now))) continue;
    immediate(d, () => {
      const held = d.prepare("SELECT id, ts, payload FROM notifications WHERE channel_id = ? AND result = 'held' ORDER BY id").all(c.id) as { id: number; ts: number; payload: string }[];
      if (!held.length) return;
      const items = held.map((h) => {
        let title = '';
        try { title = String((JSON.parse(h.payload) as { subject?: unknown }).subject ?? ''); } catch { /* an unreadable payload shows an empty title */ }
        return { title, time: new Date(h.ts).toISOString() };
      });
      const m = digestMessage(makeT(c.lang).t, items, nowMs);
      d.prepare(`INSERT INTO notifications(ts, event, subject, channel_id, channel_name, kind, recovered, attempts, next_try, result, error, payload)
        VALUES (?, ?, NULL, ?, ?, ?, 0, 0, ?, 'pending', NULL, ?)`).run(nowMs, DIGEST_EVENT, c.id, c.name, c.kind, nowMs, JSON.stringify(m));
      const mark = d.prepare("UPDATE notifications SET result = 'sent', error = 'digest', next_try = NULL WHERE id = ?");
      for (const h of held) mark.run(h.id);
      made++;
    });
  }
  return made;
}
