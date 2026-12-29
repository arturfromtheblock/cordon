// "Refused in the last 30 days: PUT 12, DELETE 3" in the site form: requests the WAF turned away because of their method
// (rule 911100), per site. Takes the database handle first and imports with .ts, so the tests can load it without the app.
//
// The site comes from the host name ModSecurity writes into its audit log (waf.host, stored since v1.2.3). Rows from
// before have none and are left out: the access log cannot fill it in reliably – it has no request id, and nginx logs a
// request it refused itself as "GET" (the error page is a GET inside nginx).
// Cost: only the hits of this one rule are read, through the index waf_rule_ts.
import type { DatabaseSync } from 'node:sqlite';
import { EXTRA_METHODS, type ExtraMethod } from './site-methods.ts';

export const METHOD_RULE = '911100';
export const METHOD_DAYS = 30;
export type MethodCounts = Partial<Record<ExtraMethod, number>>;

/** refused requests per site id and method in [from, to); a site without any is not in the map */
export function methodRefusals(d: DatabaseSync, from: number, to: number, sites: readonly { id: string; domains: readonly string[] }[]): Map<string, MethodCounts> {
  const out = new Map<string, MethodCounts>();
  const siteOf = new Map(sites.flatMap((s) => s.domains.map((h) => [h, s.id] as const)));
  if (!siteOf.size) return out;
  // the names stand in the query: a scan with invented host names must not grow the result
  const rows = d.prepare(`SELECT host, method, COUNT(*) AS n FROM waf INDEXED BY waf_rule_ts
    WHERE rule_id = ? AND ts >= ? AND ts < ? AND http_code = 403 AND method IN (${EXTRA_METHODS.map(() => '?').join(',')}) AND host IN (${[...siteOf].map(() => '?').join(',')})
    GROUP BY host, method`).all(METHOD_RULE, from, to, ...EXTRA_METHODS, ...siteOf.keys()) as unknown as { host: string; method: ExtraMethod; n: number }[];
  for (const r of rows) {
    const id = siteOf.get(r.host)!;
    const c = out.get(id) ?? {};
    c[r.method] = (c[r.method] ?? 0) + r.n;
    out.set(id, c);
  }
  return out;
}

/** the methods worth a hint: refused ones the saved site does not allow, in fixed order; [] = no hint. Only for a site
 *  whose WAF blocks: otherwise no method is refused. */
export function methodHint(s: { waf: string; methods?: readonly string[] }, c: MethodCounts | undefined): [ExtraMethod, number][] {
  if (s.waf !== 'on' || !c) return [];
  return EXTRA_METHODS.filter((m) => c[m] && !(s.methods ?? []).includes(m)).map((m) => [m, c[m]!]);
}
