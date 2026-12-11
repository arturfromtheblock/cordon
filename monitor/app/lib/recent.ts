// Latest requests for the overview: the newest access-log lines of every site, with the host name that was called.
// Read-only and bounded; ordered through the index on ts (id breaks ties – lines are stored in log order).
import type { DatabaseSync } from 'node:sqlite';

export interface RecentRequest {
  id: number; ts: number; ip: string; cc: string | null; method: string | null; uri: string | null; status: number;
  /** host name of the request ($host) – null for requests without one (TLS without a server name) */
  host: string | null;
  /** allowlist flags that applied (access log allow=), null for none */
  allow: string | null;
  /** user-agent rule (access log uar=) and bot check mark (bot=) – see lib/request-mark.ts; null for none */
  uar: number | null; bot: string | null;
  /** country filter (geo=0 refused), ban (1 banned, 2 threat list) and mode (444 lockdown) of the access log – for the reason line */
  geo: number | null; ban: number | null; mode: number | null;
  /** response time in seconds, bytes sent, user agent – null when the log line has none */
  rt: number | null; bytes: number | null; ua: string | null;
}

export const RECENT_DEFAULT = 20;
export const RECENT_MAX = 100; // the overview offers 10, 25, 50 or 100 rows (lib/appearance.ts LATEST_OPTIONS)

export function recentRequests(d: DatabaseSync, limit: number = RECENT_DEFAULT): RecentRequest[] {
  const n = Number.isFinite(limit) ? Math.min(RECENT_MAX, Math.max(1, Math.floor(limit))) : RECENT_DEFAULT;
  return d.prepare('SELECT id, ts, ip, cc, method, uri, status, host, allow, uar, bot, geo, ban, mode, rt, bytes, ua FROM requests ORDER BY ts DESC, id DESC LIMIT ?').all(n) as unknown as RecentRequest[];
}
