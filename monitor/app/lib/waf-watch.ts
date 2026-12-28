// Watch level (v1.2.0): the WAF also looks with the next, stricter rule level without blocking for it. A request only that
// level notices is written to the audit log by rule 12110. Such hits get their own table: the figures, alerts and lists
// built on the table "waf" stay what they were. Pure queries, database handle first – tested in test/waf-watch.test.ts.
import type { DatabaseSync } from 'node:sqlite';
import { SUMMARY_RULES, type WafHit } from './parse.ts';
import { RULE_DECOY_NAME, RULE_TRIPWIRE, RULE_WATCH } from './detect-limits.ts';
import type { T } from './i18n/index.ts';

/** created by schema step 14 – the columns of the table "waf" */
export const WATCH_SCHEMA = `
CREATE TABLE IF NOT EXISTS waf_watch (
  id INTEGER PRIMARY KEY,
  ts INTEGER NOT NULL,
  unique_id TEXT,
  ip TEXT NOT NULL,
  cc TEXT,
  method TEXT,
  uri TEXT,
  http_code INTEGER,
  rule_id TEXT NOT NULL,
  msg TEXT,
  severity TEXT,
  data TEXT,
  matched TEXT
);
CREATE INDEX IF NOT EXISTS waf_watch_ts ON waf_watch(ts);
CREATE INDEX IF NOT EXISTS waf_watch_rule_ts ON waf_watch(rule_id, ts);
`;

/** the rules that decide to block (request, response, also early in phase 1 and 3): with one of them the transaction is an
 *  ordinary WAF hit – also in mode "detect", where the answer is not a 403. The same goes for decoy names, tripwires and
 *  the rules that refuse on their own (a body that cannot be read, modsecurity/REQUEST-900-…). Never decided by the status:
 *  an application answers 403 as well. */
const BLOCKING = new Set<string>(['949110', '949111', '959100', '959101', RULE_DECOY_NAME, RULE_TRIPWIRE,
  '200002', '200003', '200004', '200005', '10012', '10013', '10902']);

/** answers whose transactions are in the audit log anyway (SecAuditLogRelevantStatus of the OWASP image) */
const logged = (code: number | null) => code !== null && code >= 400 && code !== 404;

/**
 * The hits of ONE transaction, sorted into WAF hits and watch hits. `level` = the level the WAF blocks at (lib/waf-level.ts).
 * While the watch level is on, every logged transaction also names rules above that level: they never count as WAF hits. In
 * a request that was blocked, or that did not reach the threshold of the watch level (no 12110), they are left out.
 * The marker 12110 itself is kept only when it is all there is.
 */
export function splitWatch(hits: readonly WafHit[], level: number | null): { waf: WafHit[]; watch: WafHit[] } {
  const marker = hits.filter((h) => h.ruleId === RULE_WATCH);
  const rest = hits.filter((h) => h.ruleId !== RULE_WATCH);
  const named = (list: WafHit[]) => list.filter((h) => !SUMMARY_RULES.has(h.ruleId));
  const above = (h: WafHit) => level !== null && h.level !== null && h.level > level;
  const own = rest.filter((h) => !above(h));
  const decided = hits.some((h) => BLOCKING.has(h.ruleId));
  // only summaries left over: without the watch level there would have been no hit at all
  const waf = own.length === rest.length || decided || named(own).length ? own : [];
  if (!marker.length || decided) return { waf, watch: [] };
  if (level !== null && logged(marker[0].httpCode) && named(waf).length) return { waf, watch: rest.some(above) ? named(rest.filter(above)) : [] };
  return { waf: [], watch: named(rest).length ? named(rest) : marker.slice(0, 1) };
}

/** the text of a rule: Cordon's own rules in the person's language, others as ModSecurity logged them */
export function wafRuleText(rule: string, msg: string | null, t: T['t']): string {
  if (rule === RULE_DECOY_NAME) return t('evt.decoyName');
  if (rule === RULE_TRIPWIRE) return t('evt.tripwire');
  if (rule === RULE_WATCH) return t('evt.watchOnly');
  return msg ?? '';
}

export interface WatchFilter { rule?: string; ip?: string }
function where(from: number, to: number, f: WatchFilter) {
  const w = ['ts >= ?', 'ts < ?'], p: (string | number)[] = [from, to];
  if (f.rule) { w.push('rule_id = ?'); p.push(f.rule); }
  if (f.ip) { w.push('ip = ?'); p.push(f.ip); }
  return { sql: w.join(' AND '), p };
}

export function watchTotals(d: DatabaseSync, from: number, to: number): { requests: number; rules: number; ips: number } {
  return d.prepare('SELECT COUNT(DISTINCT unique_id) AS requests, COUNT(DISTINCT rule_id) AS rules, COUNT(DISTINCT ip) AS ips FROM waf_watch WHERE ts >= ? AND ts < ?')
    .get(from, to) as { requests: number; rules: number; ips: number };
}
export function watchRules(d: DatabaseSync, from: number, to: number, limit = 100): { rule_id: string; msg: string | null; n: number; ips: number }[] {
  return d.prepare('SELECT rule_id, MAX(msg) AS msg, COUNT(*) AS n, COUNT(DISTINCT ip) AS ips FROM waf_watch WHERE ts >= ? AND ts < ? GROUP BY rule_id ORDER BY n DESC, rule_id LIMIT ?')
    .all(from, to, limit) as { rule_id: string; msg: string | null; n: number; ips: number }[];
}
/** the addresses with the most noticed requests: somebody trying things out shows here first */
export function watchIps(d: DatabaseSync, from: number, to: number, limit = 6): { ip: string; cc: string | null; n: number }[] {
  return d.prepare('SELECT ip, MAX(cc) AS cc, COUNT(DISTINCT unique_id) AS n FROM waf_watch WHERE ts >= ? AND ts < ? GROUP BY ip ORDER BY n DESC, ip LIMIT ?')
    .all(from, to, limit) as { ip: string; cc: string | null; n: number }[];
}
export function watchCount(d: DatabaseSync, from: number, to: number, f: WatchFilter): number {
  const { sql, p } = where(from, to, f);
  return (d.prepare(`SELECT COUNT(*) AS n FROM waf_watch WHERE ${sql}`).get(...p) as { n: number }).n;
}
export interface WatchRow { id: number; ts: number; ip: string; cc: string | null; method: string | null; uri: string | null; http_code: number | null; rule_id: string; msg: string | null; data: string | null }
export function watchList(d: DatabaseSync, from: number, to: number, f: WatchFilter & { limit: number; offset: number }): WatchRow[] {
  const { sql, p } = where(from, to, f);
  return d.prepare(`SELECT id, ts, ip, cc, method, uri, http_code, rule_id, msg, data FROM waf_watch WHERE ${sql} ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?`)
    .all(...p, f.limit, f.offset) as unknown as WatchRow[];
}
