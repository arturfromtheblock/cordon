// The notification list shown in the dashboard: newest first, without the stored message (`payload`).
// Rows folded into a digest (result 'sent', error 'digest', see quiet.ts) are reported as `digested`, never as sent.
import type { DatabaseSync } from 'node:sqlite';
import type { NotificationRow } from './state.ts';

export const RECENT_LIMIT = 200;
export type RecentStatus = NotificationRow['result'] | 'digested';
export type RecentRow = Omit<NotificationRow, 'payload' | 'result' | 'channel_id'> & { status: RecentStatus };

export function recentNotifications(d: DatabaseSync, limit = RECENT_LIMIT): RecentRow[] {
  const rows = d.prepare(`SELECT id, ts, event, subject, channel_name, kind, recovered, attempts, next_try, result, error
    FROM notifications ORDER BY ts DESC, id DESC LIMIT ?`).all(Math.min(Math.max(1, limit), RECENT_LIMIT)) as unknown as
    Omit<NotificationRow, 'payload' | 'channel_id'>[];
  return rows.map(({ result, error, ...r }) => {
    const folded = result === 'sent' && error === 'digest';
    return { ...r, status: folded ? 'digested' : result, error: folded ? null : error };
  });
}

/** the newest delivery of each channel (rows held for quiet hours or folded into a digest were not delivered on their own) */
export interface LastDelivery { channelId: string; ts: number; status: 'pending' | 'sent' | 'failed'; error: string | null; nextTry: number | null }
export function lastDeliveries(d: DatabaseSync): Map<string, LastDelivery> {
  const rows = d.prepare(`SELECT channel_id, ts, result, error, next_try FROM notifications WHERE id IN (
      SELECT MAX(id) FROM notifications WHERE result IN ('pending', 'sent', 'failed') AND (error IS NULL OR error <> 'digest') GROUP BY channel_id)`)
    .all() as { channel_id: string; ts: number; result: LastDelivery['status']; error: string | null; next_try: number | null }[];
  return new Map(rows.map((r) => [r.channel_id, { channelId: r.channel_id, ts: r.ts, status: r.result, error: r.error, nextTry: r.next_try }]));
}

/** true when the newest delivery of one of `channelIds` (the enabled channels) failed or failed and waits for its next try:
 *  the hint in the header (the same rule as "failing" of the last-delivery column, lib/notify/view.ts lastView) */
export function deliveryFailing(d: DatabaseSync, channelIds: readonly string[]): boolean {
  const last = lastDeliveries(d);
  return channelIds.some((id) => {
    const l = last.get(id);
    return !!l && (l.status === 'failed' || l.error !== null);
  });
}

/** the mode and the person of the mode changes named by `ids` (the subject of a mode_changed row is the audit row id) */
export function modeChanges(d: DatabaseSync, ids: readonly string[]): Map<string, { mode: string | null; actor: string }> {
  const nums = [...new Set(ids)].filter((x) => /^\d{1,15}$/.test(x)).slice(0, 50);
  if (!nums.length) return new Map();
  const rows = d.prepare(`SELECT id, target, actor FROM audit WHERE id IN (${nums.map(() => '?').join(',')})`).all(...nums.map(Number)) as { id: number; target: string | null; actor: string }[];
  return new Map(rows.map((r) => [String(r.id), { mode: r.target, actor: r.actor }]));
}
