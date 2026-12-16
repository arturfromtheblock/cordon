// What a ban path matches in the request log: the preview of the "Add rule" dialog (requests, addresses, and whether the
// application ever answered such a path or it came from the own network – then the path is in use) and the hits per rule
// in the table. Read-only, bounded by the time index (requests_ts) and a row limit. The log stores the raw request line
// ($request_uri); it is turned into what nginx compares (path without query, percent-decoded, "//" merged) here.
// Anyone can put paths into the log, and one call runs on the process's only thread: matching takes time linear in a
// path (lib/ban-paths.ts), and one call stops after BP_BUDGET_MS. A call that stopped says so (partial) – its figures
// are then lower than the real ones and the page tells the reader; it never returns a lower figure as if complete.
import type { DatabaseSync } from 'node:sqlite';
import { banPathMatcher } from './ban-paths.ts';

export const BP_WINDOW_MS = 24 * 3600000;
const PREVIEW_ROWS_MAX = 20000;
const HITS_GROUPS_MAX = 5000;
/** longest time one preview or one count of hits keeps the process busy (200 ordinary rules over 5000 paths take about
 *  a tenth of it) */
export const BP_BUDGET_MS = 1000;
/** the clock of the budget (tests put in their own) */
export type BpClock = () => number;
const clock: BpClock = () => performance.now();

/** the request line's path the way nginx's $uri has it (best effort: an invalid escape is left as it is) */
export function uriPath(requestUri: string | null): string {
  let p = (requestUri ?? '').split('?')[0].split('#')[0];
  p = p.replace(/%[0-9a-f]{2}/gi, (m) => { try { return decodeURIComponent(m); } catch { return m; } });
  return p.replace(/\/{2,}/g, '/');
}

/** the longest run of plain characters in a pattern, as a LIKE filter for the log (any case, % _ \ escaped); an
 *  encoded request ("%2egit") is caught by the wider filter on its letters */
export function likeFilter(path: string): string {
  const runs = path.split(/[*/]+/).map((r) => r.replace(/^[^A-Za-z0-9]+|[^A-Za-z0-9]+$/g, '')).filter(Boolean);
  const best = runs.sort((a, b) => b.length - a.length)[0] ?? '';
  return `%${best.replace(/[\\%_]/g, (m) => `\\${m}`)}%`;
}

export interface BpPreview {
  /** requests of the last 24 hours the pattern hits */
  n: number;
  /** distinct addresses among them */
  ips: number;
  /** of those: answered by the application (2xx/3xx) – the path is in use */
  used: number;
  /** of those: from the own network (LAN/VPN) – never banned, but a sign the path is in use */
  own: number;
  top: { path: string; n: number }[];
  /** true when the time ran out before every request was looked at: the figures above are lower bounds */
  partial: boolean;
}

export function bpPreview(d: DatabaseSync, path: string, now: number, top = 5, budgetMs = BP_BUDGET_MS, time: BpClock = clock): BpPreview {
  const end = time() + budgetMs;
  const hits = banPathMatcher(path);
  const rows = d.prepare("SELECT uri, status, ip, cc FROM requests WHERE ts >= ? AND ts <= ? AND uri LIKE ? ESCAPE '\\' ORDER BY ts DESC LIMIT ?")
    .all(now - BP_WINDOW_MS, now, likeFilter(path), PREVIEW_ROWS_MAX) as unknown as { uri: string | null; status: number; ip: string; cc: string | null }[];
  const out: BpPreview = { n: 0, ips: 0, used: 0, own: 0, top: [], partial: false };
  const ips = new Set<string>();
  const byPath = new Map<string, number>();
  for (const r of rows) {
    if (time() > end) { out.partial = true; break; }
    const p = uriPath(r.uri);
    if (!hits(p)) continue;
    out.n++;
    ips.add(r.ip);
    if (r.status >= 200 && r.status < 400) out.used++;
    if (r.cc === 'LAN' || r.cc === 'VPN') out.own++;
    byPath.set(p, (byPath.get(p) ?? 0) + 1);
  }
  out.ips = ips.size;
  out.top = [...byPath].sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1)).slice(0, top).map(([p, n]) => ({ path: p, n }));
  return out;
}

export interface BpRuleHits {
  /** hits per rule, keyed by the rule's path in lower case */
  byRule: Map<string, number>;
  /** true when the time ran out before every request line was looked at: the figures are lower bounds */
  partial: boolean;
}

/** requests of the last 24 hours closed with 444 from outside the own network, per rule (the first rule in list order
 *  that hits the path). ONE query, grouped by request line, the most frequent first. */
export function bpRuleHits(d: DatabaseSync, rules: readonly { path: string }[], now: number, budgetMs = BP_BUDGET_MS, time: BpClock = clock): BpRuleHits {
  const end = time() + budgetMs;
  const rows = d.prepare("SELECT uri, COUNT(*) AS n FROM requests WHERE ts >= ? AND ts <= ? AND status = 444 AND (cc IS NULL OR cc NOT IN ('LAN', 'VPN')) GROUP BY uri ORDER BY n DESC LIMIT ?")
    .all(now - BP_WINDOW_MS, now, HITS_GROUPS_MAX) as unknown as { uri: string | null; n: number }[];
  const ms = rules.map((r) => ({ key: r.path.toLowerCase(), hits: banPathMatcher(r.path) }));
  const out: BpRuleHits = { byRule: new Map(), partial: false };
  for (const r of rows) {
    if (time() > end) { out.partial = true; break; }
    const p = uriPath(r.uri);
    const m = ms.find((x) => x.hits(p));
    if (m) out.byRule.set(m.key, (out.byRule.get(m.key) ?? 0) + r.n);
  }
  return out;
}
