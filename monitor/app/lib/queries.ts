// Queries for the views
import path from 'node:path';
import crypto from 'node:crypto';
import { all, db, get } from './db';
import { SUMMARY_RULES } from './parse';
import type { Range } from './range';
import { CORDON_REJECT_STATUSES } from './waf';
import { readRegularFileSync } from './safe-file';
import { CORDON_CERTS } from './paths';
import type { CountryTraffic } from './worldmap';
import { makeT, type T } from './i18n/index';
import { hostFilter, REJECTED } from './site-stats';
import { BLOCKED_403 } from './request-mark';
import { requestBuckets, requestsByCountry, requestTotals } from './rollup';

const SUMMARY = [...SUMMARY_RULES].map((r) => `'${r}'`).join(',');
// REJECTED lives in lib/site-stats.ts (testable without the app)
export { REJECTED };
/** Access log line for a WAF hit: same address within ±2 s, the same URI preferred (ModSecurity has no request id in the access log).
 *  Lines the bot check answered itself (bot= c, d, f, p) are left out: the check runs before the WAF, so such a line is
 *  never the request ModSecurity saw – but it has the same address and path as the visitor's next try, and its 403
 *  would be read as "blocked". */
const CORDON_WINDOW_MS = 2000;
const NOT_BOT = 'q.bot IS NULL';
const CORDON_STATUS = `(SELECT q.status FROM requests q WHERE q.ip = waf.ip AND q.ts BETWEEN waf.ts - ${CORDON_WINDOW_MS} AND waf.ts + ${CORDON_WINDOW_MS} AND ${NOT_BOT}
  ORDER BY (q.uri IS waf.uri) DESC, ABS(q.ts - waf.ts) LIMIT 1)`;
/** the host name of that access log line – tells which site a hit belongs to */
const CORDON_HOST = `(SELECT q.host FROM requests q WHERE q.ip = waf.ip AND q.ts BETWEEN waf.ts - ${CORDON_WINDOW_MS} AND waf.ts + ${CORDON_WINDOW_MS} AND ${NOT_BOT}
  ORDER BY (q.uri IS waf.uri) DESC, ABS(q.ts - waf.ts) LIMIT 1)`;
const CORDON_REJECTED = `EXISTS (SELECT 1 FROM requests q WHERE q.ip = waf.ip AND q.ts BETWEEN waf.ts - ${CORDON_WINDOW_MS} AND waf.ts + ${CORDON_WINDOW_MS}
  AND q.status IN (${CORDON_REJECT_STATUSES.join(', ')}))`;

export interface Kpis {
  total: number; prevTotal: number; rejected: number; r444: number; r429: number; r400: number;
  /** of the 444: closed by a user-agent rule (access log uar=1) */
  rUa: number;
  wafBlocked: number; wafDropped: number; wafDetected: number; wafRules: number; wafIps: number; s5xx: number; s502: number; s504: number; s503: number;
}

export function kpis(r: Range): Kpis {
  // long ranges read hourly sums for the finished hours (lib/rollup.ts) – the same figures, far fewer rows
  const a = requestTotals(db(), r.from, r.to);
  // r.to lies up to one bar in the future – compare with an equally long stretch before r.from, not a full range
  const span = Math.max(0, Math.min(r.ms, Date.now() - r.from));
  const prev = get<{ n: number }>('SELECT COUNT(*) AS n FROM requests WHERE ts >= ? AND ts < ?', r.from - span, r.from)!;
  const w = get<Record<string, number>>(`SELECT COUNT(DISTINCT CASE WHEN http_code = 403 THEN unique_id END) AS blocked,
      COUNT(DISTINCT unique_id) AS detected,
      COUNT(DISTINCT CASE WHEN COALESCE(http_code, 0) <> 403 AND ${CORDON_REJECTED} THEN unique_id END) AS dropped,
      COUNT(DISTINCT CASE WHEN rule_id NOT IN (${SUMMARY}) THEN rule_id END) AS rules, COUNT(DISTINCT ip) AS ips
    FROM waf WHERE ts >= ? AND ts < ?`, r.from, r.to)!;
  const z = (v: number | null | undefined) => v ?? 0;
  return {
    total: z(a.total), prevTotal: z(prev.n), rejected: z(a.rejected), r444: z(a.r444), rUa: z(a.rUa), r429: z(a.r429), r400: z(a.r400),
    s5xx: z(a.s5xx), s502: z(a.s502), s504: z(a.s504), s503: z(a.s503),
    wafBlocked: z(w.blocked), wafDropped: z(w.dropped), wafDetected: z(w.detected), wafRules: z(w.rules), wafIps: z(w.ips),
  };
}

export interface Bucket { start: number; passed: number; rejected: number; waf: number }
export function buckets(r: Range): Bucket[] {
  const out: Bucket[] = Array.from({ length: r.buckets }, (_, i) => ({ start: r.from + i * r.bucketMs, passed: 0, rejected: 0, waf: 0 }));
  for (const row of requestBuckets(db(), r.from, r.to, r.bucketMs)) {
    const x = out[row.b]; if (!x) continue;
    x.rejected = row.rejected; x.passed = row.total - x.rejected;
  }
  for (const row of all<{ b: number; n: number }>(
    `SELECT CAST((ts - ?) / ? AS INTEGER) AS b, COUNT(DISTINCT unique_id) AS n FROM waf WHERE http_code = 403 AND ts >= ? AND ts < ? GROUP BY b`,
    r.from, r.bucketMs, r.from, r.to)) {
    const x = out[row.b]; if (!x) continue;
    x.waf = row.n; x.passed = Math.max(0, x.passed - row.n);
  }
  return out;
}

export interface LiveEvent { key: string; ts: number; kind: string; tone: 'ban' | 'rej' | 'rate' | 'waf' | 'ok' | 'neutral'; ip: string; cc: string | null; msg: string;
  /** allowlist flags of a request (access log allow=), '' for none and for WAF/Fail2Ban events */ allow: string }

type ReasonInput = { status: number; method: string | null; uri: string | null; geo: number | null; ban: number | null; mode: number | null; uar: number | null; bot: string | null };

/** why the edge turned a request away (or that the application failed), in one or two words; '' for a normal answer */
export function reqReason(e: ReasonInput, t: T['t']): string {
  if (e.status === 400 && !e.method) return t('evt.tlsNoSni');
  if (e.status === 429) return t('evt.rateLimit');
  // the bot check's own answers: refused without a check page (no page view), forged solution
  if (e.bot === 'd') return t('evt.botRefused');
  if (e.bot === 'f') return t('evt.botForged');
  if (e.status === 444) {
    // uar=1 is only logged when nothing else (ban, country, mode) refused the request
    if (e.uar === 1) return t('evt.userAgent');
    if (e.ban === 1) return t('evt.bannedIp');
    if (e.ban === 2) return t('evt.threatList');
    if (e.geo === 0) return t('evt.countryBlocked');
    if (e.mode === 444) return t('evt.lockdown');
    return t('evt.probe');
  }
  if (e.status >= 500) return t('evt.serverError');
  return '';
}

function reqMessage(e: ReasonInput, t: T['t']): string {
  const path = e.uri ? `${e.method ?? ''} ${e.uri}`.trim() : '';
  const why = reqReason(e, t);
  if (e.status === 400 && !e.method) return why;
  return why ? `${why} · ${path}` : path;
}

/** `t` (default English) translates the texts built here; `kind` stays an identifier (Ban, Unban, WAF, status code) */
export function liveEvents(limit = 30, sinceMs = Date.now() - 86400000, ip?: string, t: T['t'] = makeT('en').t): LiveEvent[] {
  const ipCond = ip ? 'AND ip = ?' : '';
  const p = ip ? [sinceMs, ip] : [sinceMs];
  const rows = all<{ id: number; ts: number; src: string; ip: string; cc: string | null; status: number; method: string | null; uri: string | null;
    extra: string | null; geo: number | null; ban: number | null; mode: number | null; allow: string | null; uar: number | null; bot: string | null }>(
    // a 403 of the WAF or the application, and of the bot check only what it refused (d) or found forged (f) – a check
    // page shown (c) is the normal start of a visit on a site that checks, not an event
    `SELECT * FROM (
       SELECT id, ts, 'req' AS src, ip, cc, status, method, uri, NULL AS extra, geo, ban, mode, allow, uar, bot FROM requests
         WHERE ts > ? ${ipCond} AND (${REJECTED} OR ${BLOCKED_403} OR (status = 403 AND bot IN ('d', 'f')) OR status >= 500) ORDER BY ts DESC LIMIT ${limit}
     ) UNION ALL SELECT * FROM (
       SELECT id, ts, 'waf', ip, cc, http_code, method, uri, rule_id || '|' || COALESCE(msg, ''), NULL, NULL, NULL, NULL, NULL, NULL FROM waf
         WHERE ts > ? ${ipCond} AND rule_id NOT IN (${SUMMARY}) ORDER BY ts DESC LIMIT ${limit}
     ) UNION ALL SELECT * FROM (
       SELECT id, ts, 'f2b', ip, cc, 0, action, NULL, jail, NULL, NULL, NULL, NULL, NULL, NULL FROM f2b_events
         WHERE ts > ? ${ipCond} AND action IN ('ban', 'unban') ORDER BY ts DESC LIMIT ${limit}
     ) ORDER BY ts DESC LIMIT ${limit}`, ...p, ...p, ...p);
  return rows.map((r) => {
    if (r.src === 'f2b') {
      const ban = r.method === 'ban';
      return { key: `f${r.id}`, ts: r.ts, kind: ban ? 'Ban' : 'Unban', tone: ban ? 'ban' : 'ok', ip: r.ip, cc: r.cc, msg: `${r.extra ?? ''}${ban ? '' : ` · ${t('evt.banLifted')}`}`, allow: '' };
    }
    if (r.src === 'waf') {
      const [rule, msg] = (r.extra ?? '|').split('|');
      // one short badge for every WAF event; "logged only" (detection mode, no 403) goes into the text
      return { key: `w${r.id}`, ts: r.ts, kind: 'WAF', tone: 'waf', ip: r.ip, cc: r.cc, msg: `${r.status === 403 ? '' : `${t('evt.loggedOnly')} · `}${rule} ${msg}`.trim(), allow: '' };
    }
    const tone = r.status >= 500 ? 'neutral' : r.status === 429 ? 'rate' : 'rej';
    return { key: `r${r.id}`, ts: r.ts, kind: String(r.status), tone, ip: r.ip, cc: r.cc, msg: reqMessage(r, t), allow: r.allow ?? '' };
  });
}

export function topRules(r: Range, limit = 6, q?: string) {
  const term = q && q.trim() ? `%${q.trim()}%` : null;
  if (term) {
    return all<{ rule_id: string; msg: string | null; n: number; ips: number }>(
      `SELECT rule_id, MAX(msg) AS msg, COUNT(*) AS n, COUNT(DISTINCT ip) AS ips FROM waf
       WHERE ts >= ? AND ts < ? AND rule_id NOT IN (${SUMMARY}) AND (rule_id LIKE ? OR msg LIKE ?)
       GROUP BY rule_id ORDER BY n DESC LIMIT ?`, r.from, r.to, term, term, limit);
  }
  return all<{ rule_id: string; msg: string | null; n: number; ips: number }>(
    `SELECT rule_id, MAX(msg) AS msg, COUNT(*) AS n, COUNT(DISTINCT ip) AS ips FROM waf
     WHERE ts >= ? AND ts < ? AND rule_id NOT IN (${SUMMARY}) GROUP BY rule_id ORDER BY n DESC LIMIT ?`, r.from, r.to, limit);
}

export function rejectedByCountry(r: Range, limit = 6) {
  return all<{ cc: string | null; n: number; ips: number }>(
    `SELECT cc, COUNT(*) AS n, COUNT(DISTINCT ip) AS ips FROM requests WHERE ts >= ? AND ts < ? AND ${REJECTED}
     GROUP BY cc ORDER BY n DESC LIMIT ?`, r.from, r.to, limit);
}

export function trafficByCountry(r: Range, limit = 50) {
  return all<{ cc: string | null; total: number; rejected: number; ips: number }>(
    `SELECT cc, COUNT(*) AS total, SUM(${REJECTED}) AS rejected, COUNT(DISTINCT ip) AS ips FROM requests
     WHERE ts >= ? AND ts < ? GROUP BY cc ORDER BY total DESC LIMIT ?`, r.from, r.to, limit);
}

/** per country for the world map: requests, rejected, WAF hits (distinct requests) and whether nginx let the country in */
export function mapTraffic(r: Range): CountryTraffic[] {
  const m = new Map<string, CountryTraffic>();
  const blank = (cc: string): CountryTraffic => ({ cc, total: 0, rejected: 0, rate: 0, waf: 0, bans: 0, allowed: false });
  for (const x of requestsByCountry(db(), r.from, r.to)) {
    m.set(x.cc, { ...blank(x.cc), total: x.total, rejected: x.rejected, rate: x.rate, allowed: x.allowed === 1 });
  }
  for (const x of all<{ cc: string; n: number }>(
    `SELECT cc, COUNT(DISTINCT unique_id) AS n FROM waf
     WHERE ts >= ? AND ts < ? AND cc GLOB '[A-Z][A-Z]' AND rule_id NOT IN (${SUMMARY}) GROUP BY cc`, r.from, r.to)) {
    const e = m.get(x.cc) ?? blank(x.cc);
    e.waf = x.n; m.set(x.cc, e);
  }
  for (const x of all<{ cc: string; n: number }>(
    `SELECT cc, COUNT(*) AS n FROM f2b_events
     WHERE ts >= ? AND ts < ? AND action = 'ban' AND cc GLOB '[A-Z][A-Z]' GROUP BY cc`, r.from, r.to)) {
    const e = m.get(x.cc) ?? blank(x.cc);
    e.bans = x.n; m.set(x.cc, e);
  }
  return [...m.values()];
}

export function statusClasses(r: Range) {
  return all<{ cls: string; n: number }>(
    `SELECT CASE WHEN ${REJECTED} THEN 'rejected' WHEN status >= 500 THEN '5xx' WHEN status >= 400 THEN '4xx'
                 WHEN status >= 300 THEN '3xx' ELSE '2xx' END AS cls, COUNT(*) AS n
     FROM requests WHERE ts >= ? AND ts < ? GROUP BY cls`, r.from, r.to);
}

/** levels: only these nginx levels (one placeholder each, values from lib/appearance ERR_GROUP_LEVELS); [] = none */
export function recentErrors(limit = 6, sinceMs = 0, level?: string, levels?: readonly string[], offset = 0) {
  if (levels && levels.length === 0) return [];
  const inList = levels ? `AND level IN (${levels.map(() => '?').join(', ')})` : '';
  return all<{ id: number; ts: number; level: string; msg: string; client: string | null }>(
    `SELECT id, ts, level, msg, client FROM nginx_errors WHERE modsec = 0 AND ts >= ? ${level ? 'AND level = ?' : ''} ${inList} ORDER BY ts DESC LIMIT ? OFFSET ?`,
    sinceMs, ...(level ? [level] : []), ...(levels ?? []), limit, offset);
}
/** entries of the error log since a point in time (one level or all), for the paging bar */
export function errorCount(sinceMs = 0, level?: string) {
  return all<{ n: number }>(`SELECT COUNT(*) AS n FROM nginx_errors WHERE modsec = 0 AND ts >= ? ${level ? 'AND level = ?' : ''}`, ...(level ? [sinceMs, level] : [sinceMs]))[0]?.n ?? 0;
}

export function errorLevels(r: Range) {
  return all<{ level: string; n: number }>('SELECT level, COUNT(*) AS n FROM nginx_errors WHERE modsec = 0 AND ts >= ? AND ts < ? GROUP BY level ORDER BY n DESC', r.from, r.to);
}

export function serverErrors(r: Range, limit = 50, offset = 0) {
  return all<{ id: number; ts: number; ip: string; cc: string | null; method: string | null; uri: string | null; status: number; rt: number | null }>(
    'SELECT id, ts, ip, cc, method, uri, status, rt FROM requests WHERE status >= 500 AND ts >= ? AND ts < ? ORDER BY ts DESC LIMIT ? OFFSET ?', r.from, r.to, limit, offset);
}
export function serverErrorCount(r: Range) {
  return all<{ n: number }>('SELECT COUNT(*) AS n FROM requests WHERE status >= 500 AND ts >= ? AND ts < ?', r.from, r.to)[0]?.n ?? 0;
}

export interface RequestFilter { ip?: string; status?: string; q?: string; cc?: string; only?: string; /** host name asked for ("-" = none, "~" = not one of knownHosts) */ host?: string; knownHosts?: readonly string[] }
function requestWhere(r: Range, f: RequestFilter) {
  const where = ['ts >= ?', 'ts < ?'];
  const p: (string | number)[] = [r.from, r.to];
  if (f.ip) { where.push('ip = ?'); p.push(f.ip); }
  if (f.cc) { where.push('cc = ?'); p.push(f.cc.toUpperCase()); }
  if (f.q) { where.push("uri LIKE ? ESCAPE '\\'"); p.push(`%${f.q.replace(/[\\%_]/g, (m) => `\\${m}`)}%`); }
  if (f.status && /^\d{3}$/.test(f.status)) { where.push('status = ?'); p.push(+f.status); }
  else if (f.status && /^[2-5]xx$/.test(f.status)) { where.push('status >= ? AND status < ?'); p.push(+f.status[0] * 100, +f.status[0] * 100 + 100); }
  const h = hostFilter(f.host, f.knownHosts);
  if (h) { where.push(h.sql); p.push(...h.params); }
  if (f.only === 'rejected') where.push(REJECTED);
  if (f.only === 'external') where.push("(cc IS NULL OR cc NOT IN ('LAN', 'VPN'))");
  // user-agent rules and bot check (v0.14.0): closed by a rule / everything the bot check answered or passed
  if (f.only === 'ua') where.push('(status = 444 AND uar = 1)');
  if (f.only === 'bot') where.push('bot IS NOT NULL');
  return { where, p };
}
/** rows matching the filter (for the paging bar) */
export function requestCount(r: Range, f: RequestFilter) {
  const { where, p } = requestWhere(r, f);
  return all<{ n: number }>(`SELECT COUNT(*) AS n FROM requests WHERE ${where.join(' AND ')}`, ...p)[0]?.n ?? 0;
}
/** one page of the request log, newest first */
export function requestList(r: Range, f: RequestFilter, pg: { offset: number; limit: number }) {
  const { where, p } = requestWhere(r, f);
  return all<{ id: number; ts: number; ip: string; cc: string | null; method: string | null; uri: string | null; status: number; bytes: number; rt: number | null; ua: string | null; mode: number | null; allow: string | null; host: string | null; uar: number | null; bot: string | null }>(
    `SELECT id, ts, ip, cc, method, uri, status, bytes, rt, ua, mode, allow, host, uar, bot FROM requests WHERE ${where.join(' AND ')} ORDER BY ts DESC LIMIT ? OFFSET ?`,
    ...p, pg.limit, pg.offset);
}

function wafWhere(r: Range, f: { rule?: string; ip?: string }) {
  const where = ['ts >= ?', 'ts < ?', `rule_id NOT IN (${SUMMARY})`];
  const p: (string | number)[] = [r.from, r.to];
  if (f.rule) { where.push('rule_id = ?'); p.push(f.rule); }
  if (f.ip) { where.push('ip = ?'); p.push(f.ip); }
  return { where, p };
}
export function wafCount(r: Range, f: { rule?: string; ip?: string }) {
  const { where, p } = wafWhere(r, f);
  return all<{ n: number }>(`SELECT COUNT(*) AS n FROM waf WHERE ${where.join(' AND ')}`, ...p)[0]?.n ?? 0;
}
export function wafList(r: Range, f: { rule?: string; ip?: string; limit?: number; offset?: number }) {
  const { where, p } = wafWhere(r, f);
  return all<{ id: number; ts: number; ip: string; cc: string | null; method: string | null; uri: string | null; http_code: number | null; cordon_status: number | null; rule_id: string; msg: string | null; data: string | null; severity: string | null; matched: string | null; host: string | null }>(
    `SELECT id, ts, ip, cc, method, uri, http_code, ${CORDON_STATUS} AS cordon_status, rule_id, msg, data, severity, matched, ${CORDON_HOST} AS host FROM waf WHERE ${where.join(' AND ')} ORDER BY ts DESC LIMIT ? OFFSET ?`, ...p, f.limit ?? 200, f.offset ?? 0);
}

/** possible false positives: hits from own networks */
export function internalWafHits(r: Range) {
  return all<{ rule_id: string; msg: string | null; n: number; ips: string }>(
    `SELECT rule_id, MAX(msg) AS msg, COUNT(*) AS n, GROUP_CONCAT(DISTINCT ip) AS ips FROM waf
     WHERE ts >= ? AND ts < ? AND cc IN ('LAN', 'VPN') AND rule_id NOT IN (${SUMMARY}) GROUP BY rule_id ORDER BY n DESC LIMIT 10`, r.from, r.to);
}

export function f2bHistory(limit = 100, ip?: string, offset = 0) {
  return all<{ id: number; ts: number; jail: string; action: string; ip: string; cc: string | null }>(
    `SELECT id, ts, jail, action, ip, cc FROM f2b_events WHERE action IN ('ban', 'unban', 'restore') ${ip ? 'AND ip = ?' : ''} ORDER BY ts DESC LIMIT ? OFFSET ?`,
    ...(ip ? [ip, limit, offset] : [limit, offset]));
}
export function f2bHistoryCount() {
  return all<{ n: number }>(`SELECT COUNT(*) AS n FROM f2b_events WHERE action IN ('ban', 'unban', 'restore')`)[0]?.n ?? 0;
}

export function jailStats(r: Range) {
  return all<{ jail: string; bans: number; found: number }>(
    `SELECT jail, SUM(action = 'ban') AS bans, SUM(action = 'found') AS found FROM f2b_events WHERE ts >= ? AND ts < ? GROUP BY jail ORDER BY bans DESC`, r.from, r.to);
}

export function requestCounts(ips: string[], sinceMs: number): Map<string, number> {
  const m = new Map<string, number>();
  if (!ips.length) return m;
  for (let i = 0; i < ips.length; i += 400) {
    const chunk = ips.slice(i, i + 400);
    for (const r of all<{ ip: string; n: number }>(`SELECT ip, COUNT(*) AS n FROM requests WHERE ts >= ? AND ip IN (${chunk.map(() => '?').join(',')}) GROUP BY ip`, sinceMs, ...chunk)) m.set(r.ip, r.n);
  }
  return m;
}

export function ipSummary(ip: string) {
  const s = get<{ total: number; first: number | null; last: number | null; rejected: number; ok: number; cc: string | null }>(
    `SELECT COUNT(*) AS total, MIN(ts) AS first, MAX(ts) AS last, SUM(${REJECTED}) AS rejected, SUM(status < 400) AS ok, MAX(cc) AS cc FROM requests WHERE ip = ?`, ip)!;
  const paths = all<{ uri: string; n: number; status: number }>(
    'SELECT uri, COUNT(*) AS n, MAX(status) AS status FROM requests WHERE ip = ? AND uri IS NOT NULL GROUP BY uri ORDER BY n DESC LIMIT 12', ip);
  const uas = all<{ ua: string; n: number }>('SELECT ua, COUNT(*) AS n FROM requests WHERE ip = ? AND ua IS NOT NULL GROUP BY ua ORDER BY n DESC LIMIT 3', ip);
  const waf = get<{ n: number }>('SELECT COUNT(*) AS n FROM waf WHERE ip = ?', ip)!.n;
  const bans = get<{ n: number }>("SELECT COUNT(*) AS n FROM f2b_events WHERE ip = ? AND action = 'ban'", ip)!.n;
  return { ...s, paths, uas, waf, bans };
}

export function certInfo(): { notAfter: number; issuer: string; subject: string } | null {
  try {
    // data/certs is writable by nginx: no links, no FIFOs (a blocking open here would stop the whole dashboard)
    const pem = readRegularFileSync(path.join(CORDON_CERTS, 'fullchain.pem'), 1024 * 1024);
    const c = new crypto.X509Certificate(pem);
    return { notAfter: Date.parse(c.validTo), issuer: c.issuer.split('\n').find((l) => l.startsWith('O='))?.slice(2) ?? c.issuer, subject: c.subject.replace(/^CN=/, '') };
  } catch { return null; }
}

export function auditList(limit = 30, offset = 0) {
  return all<{ id: number; ts: number; actor: string; action: string; target: string | null; reason: string | null; ok: number; detail: string | null }>(
    'SELECT * FROM audit ORDER BY ts DESC LIMIT ? OFFSET ?', limit, offset);
}
export function auditCount() {
  return all<{ n: number }>('SELECT COUNT(*) AS n FROM audit')[0]?.n ?? 0;
}

/** Fail2Ban bans and unbans since a point in time */
export function banCounts(sinceMs: number) {
  const r = get<{ bans: number; unbans: number; ips: number }>(
    "SELECT SUM(action = 'ban') AS bans, SUM(action = 'unban') AS unbans, COUNT(DISTINCT CASE WHEN action = 'ban' THEN ip END) AS ips FROM f2b_events WHERE ts >= ?", sinceMs)!;
  return { bans: r.bans ?? 0, unbans: r.unbans ?? 0, ips: r.ips ?? 0 };
}

/** bans per Fail2Ban jail since sinceMs (which rule started them) */
export function bansByJail(sinceMs: number): Map<string, number> {
  return new Map(all<{ jail: string; n: number }>(
    "SELECT jail, COUNT(*) AS n FROM f2b_events WHERE ts >= ? AND action = 'ban' GROUP BY jail", sinceMs).map((r) => [r.jail, r.n]));
}

/** Sensible change against the previous period, or null when the base is too small to mean anything */
export function change(now: number, prev: number): number | null {
  if (prev < 50) return null;
  const d = Math.round(((now - prev) / prev) * 100);
  return Math.abs(d) > 500 ? null : d;
}

export function topWafIps(r: Range, limit = 6) {
  return all<{ ip: string; cc: string | null; n: number; blocked: number }>(
    `SELECT ip, MAX(cc) AS cc, COUNT(DISTINCT unique_id) AS n, COUNT(DISTINCT CASE WHEN http_code = 403 THEN unique_id END) AS blocked FROM waf
     WHERE ts >= ? AND ts < ? AND rule_id NOT IN (${SUMMARY}) GROUP BY ip ORDER BY n DESC LIMIT ?`, r.from, r.to, limit);
}

export function ipStatuses(ip: string) {
  return all<{ status: number; n: number }>('SELECT status, COUNT(*) AS n FROM requests WHERE ip = ? GROUP BY status ORDER BY n DESC LIMIT 6', ip);
}
