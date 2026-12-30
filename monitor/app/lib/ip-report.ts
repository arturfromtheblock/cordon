// Everything stored about one IP address: the tables of its page (one page of rows each) and the full report
// (/ip/<ip>/report). Takes the database as a parameter – tested in test/ip-report.test.ts.
import type { DatabaseSync } from 'node:sqlite';
import { SUMMARY_RULES } from './parse.ts';
import { paginate, type Page, type Paging } from './paging.ts';
import { REPORT_PERIODS, type ReportPeriod } from './report-periods.ts';
import { BLOCKED_403, REJECTED } from './request-mark.ts';

const SUMMARY = [...SUMMARY_RULES].map((r) => `'${r}'`).join(',');
const DAY = 86400000;

const DAYS: Record<ReportPeriod, number> = { day: 1, week: 7, month: 30, all: 0 };
export const parsePeriod = (v: unknown): ReportPeriod => (REPORT_PERIODS as readonly unknown[]).includes(v) ? (v as ReportPeriod) : 'all';
/** start of a period in ms; 'all' → 0 */
export const periodStart = (p: ReportPeriod, now: number) => (DAYS[p] ? now - DAYS[p] * DAY : 0);

export { REPORT_PERIODS, type ReportPeriod };

/** rows shown per list in the report; the page says when there are more */
export const REPORT_MAX = { paths: 500, waf: 500, requests: 200, bans: 500, uas: 100, actions: 200 } as const;

export interface Slice { limit: number; offset?: number }
export interface PathRow { uri: string; status: number; n: number; first: number; last: number }
export interface UaRow { ua: string; n: number; first: number; last: number }
export interface WafRow { id: number; ts: number; method: string | null; uri: string | null; http_code: number | null; rule_id: string; msg: string | null; data: string | null; host: string | null }
export interface BanRow { id: number; ts: number; jail: string; action: string }
export interface RequestRow { id: number; ts: number; method: string | null; uri: string | null; status: number; host: string | null; ua: string | null; uar: number | null; bot: string | null }
export interface ActionRow { id: number; ts: number; actor: string; action: string; target: string | null; reason: string | null; ok: number }

const many = <R>(d: DatabaseSync, sql: string, ...p: (string | number)[]) => d.prepare(sql).all(...p).map((r) => ({ ...r })) as R[];
const count = (d: DatabaseSync, sql: string, ...p: (string | number)[]) => (d.prepare(sql).get(...p) as { n: number }).n;

// ── one list each: number of rows and one page of them ──

const PATH_GROUPS = 'FROM requests WHERE ip = ? AND ts >= ? AND uri IS NOT NULL GROUP BY uri, status';
export const ipPathCount = (d: DatabaseSync, ip: string, from = 0) => count(d, `SELECT COUNT(*) AS n FROM (SELECT 1 ${PATH_GROUPS})`, ip, from);
/** paths by answer: a path that got 200 and 403 has two rows, each with its own number */
export const ipPaths = (d: DatabaseSync, ip: string, s: Slice, from = 0) => many<PathRow>(d,
  `SELECT uri, status, COUNT(*) AS n, MIN(ts) AS first, MAX(ts) AS last ${PATH_GROUPS} ORDER BY n DESC, uri, status LIMIT ? OFFSET ?`, ip, from, s.limit, s.offset ?? 0);

const UA_GROUPS = 'FROM requests WHERE ip = ? AND ts >= ? AND ua IS NOT NULL GROUP BY ua';
export const ipUaCount = (d: DatabaseSync, ip: string, from = 0) => count(d, `SELECT COUNT(*) AS n FROM (SELECT 1 ${UA_GROUPS})`, ip, from);
export const ipUas = (d: DatabaseSync, ip: string, s: Slice, from = 0) => many<UaRow>(d,
  `SELECT ua, COUNT(*) AS n, MIN(ts) AS first, MAX(ts) AS last ${UA_GROUPS} ORDER BY n DESC, ua LIMIT ? OFFSET ?`, ip, from, s.limit, s.offset ?? 0);

/** one page of a grouped list and its bar. The number of groups comes along with the rows: an address with hundreds of
 *  thousands of requests is read once, not twice. Only an empty page (an old link) needs the count and a second look. */
function groupPage<R>(p: Paging, rows: (s: Slice) => (R & { total: number })[], total: () => number): { rows: R[]; page: Page } {
  const at = (x: Paging) => rows({ limit: x.per, offset: (x.page - 1) * x.per });
  const got = at(p);
  if (got.length) return { rows: got, page: paginate(got[0].total, p) };
  const page = paginate(p.page > 1 ? total() : 0, p);
  return { rows: page.total ? at(page) : [], page };
}
export const ipPathPage = (d: DatabaseSync, ip: string, p: Paging) => groupPage<PathRow>(p, (s) => many(d,
  `SELECT uri, status, COUNT(*) AS n, MIN(ts) AS first, MAX(ts) AS last, COUNT(*) OVER () AS total ${PATH_GROUPS} ORDER BY n DESC, uri, status LIMIT ? OFFSET ?`, ip, 0, s.limit, s.offset ?? 0), () => ipPathCount(d, ip));
export const ipUaPage = (d: DatabaseSync, ip: string, p: Paging) => groupPage<UaRow>(p, (s) => many(d,
  `SELECT ua, COUNT(*) AS n, MIN(ts) AS first, MAX(ts) AS last, COUNT(*) OVER () AS total ${UA_GROUPS} ORDER BY n DESC, ua LIMIT ? OFFSET ?`, ip, 0, s.limit, s.offset ?? 0), () => ipUaCount(d, ip));

const WAF = `FROM waf WHERE ip = ? AND ts >= ? AND rule_id NOT IN (${SUMMARY})`;
export const ipWafCount = (d: DatabaseSync, ip: string, from = 0) => count(d, `SELECT COUNT(*) AS n ${WAF}`, ip, from);
export const ipWaf = (d: DatabaseSync, ip: string, s: Slice, from = 0) => many<WafRow>(d,
  `SELECT id, ts, method, uri, http_code, rule_id, msg, data, host ${WAF} ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?`, ip, from, s.limit, s.offset ?? 0);

const BANS = "FROM f2b_events WHERE ip = ? AND ts >= ? AND action IN ('ban', 'unban', 'restore')";
export const ipBanCount = (d: DatabaseSync, ip: string, from = 0) => count(d, `SELECT COUNT(*) AS n ${BANS}`, ip, from);
export const ipBans = (d: DatabaseSync, ip: string, s: Slice, from = 0) => many<BanRow>(d,
  `SELECT id, ts, jail, action ${BANS} ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?`, ip, from, s.limit, s.offset ?? 0);

export interface HourCount { ts: number; n: number; stopped: number }
/** requests per hour (start of the hour in ms) */
export const ipHours = (d: DatabaseSync, ip: string, from = 0) => many<HourCount>(d,
  `SELECT CAST(ts / 3600000 AS INTEGER) * 3600000 AS ts, COUNT(*) AS n, SUM(${REJECTED} OR ${BLOCKED_403}) AS stopped FROM requests WHERE ip = ? AND ts >= ? GROUP BY 1 ORDER BY 1`, ip, from);
export interface RuleRow { rule_id: string; msg: string | null; n: number; blocked: number; last: number }
export const ipRules = (d: DatabaseSync, ip: string, from = 0) => many<RuleRow>(d,
  `SELECT rule_id, MAX(msg) AS msg, COUNT(*) AS n, SUM(COALESCE(http_code, 0) = 403) AS blocked, MAX(ts) AS last ${WAF} GROUP BY rule_id ORDER BY n DESC, rule_id`, ip, from);
export type IpSums = Pick<IpReport, 'total' | 'rejected' | 'blocked' | 'passed' | 'errors' | 'bytes' | 'first' | 'last'>;
export const ipSums = (d: DatabaseSync, ip: string, from = 0) => ({ ...d.prepare(
  `SELECT COUNT(*) AS total, COALESCE(SUM(${REJECTED}), 0) AS rejected, COALESCE(SUM(${BLOCKED_403}), 0) AS blocked, COALESCE(SUM(status < 400), 0) AS passed,
     COALESCE(SUM(status >= 500), 0) AS errors, COALESCE(SUM(bytes), 0) AS bytes, MIN(ts) AS first, MAX(ts) AS last FROM requests WHERE ip = ? AND ts >= ?`).get(ip, from) }) as unknown as IpSums;
export const ipBanned = (d: DatabaseSync, ip: string, from = 0) => count(d, "SELECT COUNT(*) AS n FROM f2b_events WHERE ip = ? AND ts >= ? AND action = 'ban'", ip, from);
/** requests by one column (host, method, status), the most frequent first */
export const ipGroup = <R>(d: DatabaseSync, ip: string, col: 'host' | 'method' | 'status', from = 0) => many<R>(d,
  `SELECT ${col}, COUNT(*) AS n FROM requests WHERE ip = ? AND ts >= ? AND ${col} IS NOT NULL AND ${col} <> '' GROUP BY ${col} ORDER BY n DESC, ${col} LIMIT 50`, ip, from);
/** the action log about this address – only for people who may read the action log; targets are the address itself,
 *  "address/32 …" (allowlist) or "address …" */
export const ipActions = (d: DatabaseSync, ip: string, from = 0) => many<ActionRow>(d,
  "SELECT id, ts, actor, action, target, reason, ok FROM audit WHERE ts >= ? AND (target = ? OR substr(target, 1, ?) IN (?, ?)) ORDER BY ts DESC, id DESC LIMIT ?",
  from, ip, ip.length + 1, `${ip}/`, `${ip} `, REPORT_MAX.actions);

// ── the report ──

export interface IpReport {
  from: number;
  total: number; rejected: number; blocked: number; passed: number; errors: number; bytes: number;
  first: number | null; last: number | null;
  /** requests per hour (start of the hour in ms); the page adds them up to days in its time zone */
  hours: HourCount[];
  hosts: { host: string; n: number }[];
  methods: { method: string; n: number }[];
  statuses: { status: number; n: number }[];
  paths: PathRow[]; pathTotal: number;
  uas: UaRow[]; uaTotal: number;
  rules: RuleRow[];
  waf: WafRow[]; wafTotal: number;
  /** bans and unbans; `banned` counts the bans alone */
  bans: BanRow[]; banTotal: number; banned: number;
  requests: RequestRow[];
  actions: ActionRow[];
}

/** `actions`: also the action log about this address – only for people who may read the action log */
export function ipReport(d: DatabaseSync, ip: string, from: number, opts: { actions: boolean }): IpReport {
  return {
    from, ...ipSums(d, ip, from),
    hours: ipHours(d, ip, from),
    hosts: ipGroup(d, ip, 'host', from), methods: ipGroup(d, ip, 'method', from), statuses: ipGroup(d, ip, 'status', from),
    paths: ipPaths(d, ip, { limit: REPORT_MAX.paths }, from), pathTotal: ipPathCount(d, ip, from),
    uas: ipUas(d, ip, { limit: REPORT_MAX.uas }, from), uaTotal: ipUaCount(d, ip, from),
    rules: ipRules(d, ip, from),
    waf: ipWaf(d, ip, { limit: REPORT_MAX.waf }, from), wafTotal: ipWafCount(d, ip, from),
    bans: ipBans(d, ip, { limit: REPORT_MAX.bans }, from), banTotal: ipBanCount(d, ip, from),
    banned: ipBanned(d, ip, from),
    requests: many(d, 'SELECT id, ts, method, uri, status, host, ua, uar, bot FROM requests WHERE ip = ? AND ts >= ? ORDER BY ts DESC, id DESC LIMIT ?', ip, from, REPORT_MAX.requests),
    actions: opts.actions ? ipActions(d, ip, from) : [],
  };
}

/** hours → days, `label` names the day of a time (the viewer's or UTC); newest first */
export function byDay(hours: IpReport['hours'], label: (ms: number) => string): { day: string; n: number; stopped: number }[] {
  const out = new Map<string, { day: string; n: number; stopped: number }>();
  for (const h of hours) {
    const day = label(h.ts), x = out.get(day) ?? { day, n: 0, stopped: 0 };
    x.n += h.n; x.stopped += h.stopped;
    out.set(day, x);
  }
  return [...out.values()].reverse();
}
