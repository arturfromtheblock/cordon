// How much comes in: the figure the automatic of the attack protection compares with its threshold, and the busiest minute
// of the last 24 hours as a guide for choosing it. Counted are requests from the internet that nginx has to work for: not the
// own network, not allowlisted addresses, not connections closed without an answer (444: banned, not allowed country).
import type { DatabaseSync } from 'node:sqlite';

const COUNTED = "status <> 444 AND allow IS NULL AND (cc IS NULL OR cc NOT IN ('LAN', 'VPN'))";
const MIN = 60000;

/** requests of the last 60 seconds */
export function requestsLastMinute(d: DatabaseSync, now: number): number {
  return (d.prepare(`SELECT COUNT(*) AS n FROM requests WHERE ts > ? AND ts <= ? AND ${COUNTED}`).get(now - MIN, now) as { n: number }).n;
}
/** most requests in one minute of the last 24 hours; null without any */
export function busiestMinute(d: DatabaseSync, now: number): { at: number; n: number } | null {
  const r = d.prepare(`SELECT ts / ${MIN} AS m, COUNT(*) AS n FROM requests WHERE ts > ? AND ts <= ? AND ${COUNTED} GROUP BY m ORDER BY n DESC, m DESC LIMIT 1`)
    .get(now - 24 * 60 * MIN, now) as { m: number; n: number } | undefined;
  return r ? { at: Math.floor(r.m) * MIN, n: r.n } : null;
}
