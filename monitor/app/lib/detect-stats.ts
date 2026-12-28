// Figures of Bans › Detection: what each part hit in the last 24 hours (tripwires: ever, as far back as WAF hits are kept).
// Takes the database handle first – tested in test/detect.test.ts.
import type { DatabaseSync } from 'node:sqlite';
import { FETCHERS, RULE_DECOY_NAME, RULE_TRIPWIRE } from './detect-limits.ts';
import { matchName } from './detect.ts';

const DAY = 86400000;
/** different logged texts looked at per rule */
const MAX_TEXTS = 1000;

export interface DetectStats {
  /** requests closed because of the list of attack tools */
  attack: number;
  /** requests below the decoy path, per site id: closed (444) or, for a browser, answered with 404. Not counted: addresses
   *  that are banned already, the own network, allowlisted addresses, search engines and link previews */
  paths: Record<string, number>;
  names: Map<string, number>;
  wires: Map<string, { n: number; last: number }>;
  /** requests only the watch level noticed */
  watch: number;
}

export function detectStats(d: DatabaseSync, o: { paths: Record<string, string>; names: readonly string[]; wires: readonly string[] }, now: number): DetectStats {
  const from = now - DAY;
  const n = (sql: string, ...p: (string | number)[]) => Number((d.prepare(sql).get(...p) as { n: number | null }).n ?? 0);
  const sites = Object.entries(o.paths);
  const paths: Record<string, number> = {};
  if (sites.length) {
    const row = d.prepare(`SELECT ${sites.map((_, i) => `SUM(substr(uri, 1, ?) = ?) AS p${i}`).join(', ')} FROM requests
      WHERE (status = 444 OR (status = 404 AND COALESCE(cc, '') NOT IN ('LAN', 'VPN') AND COALESCE(allow, '') = ''
        AND NOT (${FETCHERS.map(() => "instr(lower(COALESCE(ua, '')), ?) > 0").join(' OR ')})))
        AND ts >= ? AND ts <= ? AND COALESCE(ban, 0) = 0`).get(...sites.flatMap(([, p]) => [p.length, p]), ...FETCHERS.map((f) => f.toLowerCase()), from, now) as Record<string, number | null>;
    sites.forEach(([id], i) => { paths[id] = Number(row[`p${i}`] ?? 0); });
  }
  const texts = (rule: string, since: number) => d.prepare(`SELECT data, matched, COUNT(*) AS n, MAX(ts) AS last FROM waf
    WHERE rule_id = ? AND ts >= ? GROUP BY data, matched ORDER BY n DESC LIMIT ?`).all(rule, since, MAX_TEXTS) as { data: string | null; matched: string | null; n: number; last: number }[];
  const names = new Map<string, number>();
  if (o.names.length) for (const r of texts(RULE_DECOY_NAME, from)) {
    const name = matchName(r.data, r.matched, o.names);
    if (name) names.set(name, (names.get(name) ?? 0) + r.n);
  }
  const wires: DetectStats['wires'] = new Map();
  if (o.wires.length) for (const r of texts(RULE_TRIPWIRE, 0)) {
    const name = matchName(r.data, r.matched, o.wires);
    if (!name) continue;
    const was = wires.get(name);
    wires.set(name, { n: (was?.n ?? 0) + r.n, last: Math.max(was?.last ?? 0, r.last) });
  }
  return {
    attack: n('SELECT COUNT(*) AS n FROM requests WHERE status = 444 AND ts >= ? AND ts <= ? AND uar = 3', from, now),
    paths, names, wires,
    watch: n('SELECT COUNT(DISTINCT unique_id) AS n FROM waf_watch WHERE ts >= ? AND ts <= ?', from, now),
  };
}
