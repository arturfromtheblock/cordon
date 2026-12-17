// Figures per site for the overview and the host filter of the request log. "Site" here is the host name a request
// asked for ($host in the access log) – also names no site serves (address scans, foreign domains).
// Read-only and bounded. No imports besides types, so the tests can load it without the app.
import type { DatabaseSync } from 'node:sqlite';
import { BLOCKED_403, REJECTED } from './request-mark.ts';
import { requestSource } from './rollup.ts';

// REJECTED lives in lib/request-mark.ts (the hourly sums in lib/rollup.ts need it too)
export { REJECTED };

export interface SiteStat {
  /** null: requests without a host name (TLS without a server name) */
  host: string | null;
  total: number; rejected: number;
  /** answered with 403 – the WAF's block, or the application's own refusal (not the bot check's own 403) */
  blocked: number;
  /** answered with 5xx */
  errors: number;
}

export const SITE_STATS_DEFAULT = 12;
export const SITE_STATS_MAX = 50;

/** requests per host in [from, to), most requests first (same count: by name) */
export function siteStats(d: DatabaseSync, from: number, to: number, limit: number = SITE_STATS_DEFAULT): SiteStat[] {
  const n = Number.isFinite(limit) ? Math.min(SITE_STATS_MAX, Math.max(1, Math.floor(limit))) : SITE_STATS_DEFAULT;
  return d.prepare(
    `SELECT host, COUNT(*) AS total, COALESCE(SUM(${REJECTED}), 0) AS rejected, COALESCE(SUM(${BLOCKED_403}), 0) AS blocked,
            COALESCE(SUM(status >= 500), 0) AS errors
       FROM requests WHERE ts >= ? AND ts < ? GROUP BY host ORDER BY total DESC, host LIMIT ?`).all(from, to, n) as unknown as SiteStat[];
}

/** ?host= value for "every host name that is not a site" (address scans, foreign names, none) */
export const OTHER_HOSTS = '~';
/** ?host= value for "the own public addresses" (Settings › System › Monitor) */
export const OWN_HOSTS = '~own';

/** ?host= of the request log → SQL condition with its parameters, or null for "no filter". Only characters nginx can
 *  log as $host (host names, addresses, "[v6]", "_"); "-" stands for requests without a host name, "~" for every host
 *  that is not one of `known` (the sites' domains and ingest hosts), "~own" for the own public addresses (`own`: every
 *  value nginx may log for them, lib/host-kind ownHostValues; none set = no row). Values are always parameters. */
export function hostFilter(v: string | undefined, known?: readonly string[], own?: readonly string[]): { sql: string; params: string[] } | null {
  const s = (v ?? '').trim().toLowerCase();
  if (s === OWN_HOSTS) {
    if (!own) return null;
    if (!own.length) return { sql: '0', params: [] };
    return { sql: `host IN (${own.map(() => '?').join(', ')})`, params: [...own] };
  }
  if (s === OTHER_HOSTS) {
    if (!known) return null;
    if (!known.length) return { sql: 'host IS NULL OR host IS NOT NULL', params: [] };
    return { sql: `(host IS NULL OR host NOT IN (${known.map(() => '?').join(', ')}))`, params: [...known] };
  }
  if (s === '-') return { sql: 'host IS NULL', params: [] };
  if (!s || s.length > 255 || !/^[a-z0-9._:\[\]-]+$/.test(s)) return null;
  return { sql: 'host = ?', params: [s] };
}

/** the part of a site these figures need (lib/sites.ts Site fits) */
export interface SiteHosts { id: string; enabled: boolean; domains: string[]; ingest: { hostname: string } | null }
/** every host name the enabled sites answer to: domains and ingest hosts */
export function knownHosts(sites: readonly SiteHosts[] | null): string[] {
  return [...new Set((sites ?? []).filter((s) => s.enabled).flatMap((s) => [...s.domains, ...(s.ingest ? [s.ingest.hostname] : [])]))];
}

export interface SiteRow {
  /** site: a configured site · ingest: its ingest host · host: a name outside the sites that was answered (e.g. an
   *  ingest host set in .env) · other: every remaining name – all of their requests were turned away */
  key: string; kind: 'site' | 'ingest' | 'host' | 'other';
  /** first domain of the site / the ingest host; empty for "other" (the caller names it) */
  label: string;
  /** value for the request log's ?host= filter */
  host: string;
  total: number; rejected: number; blocked: number; errors: number;
}

/**
 * Figures per configured site in [from, to): one row per enabled site (all its domains together, also with no requests),
 * one per ingest host, one per other host name that got an answer (at most `extra`, e.g. an ingest host from .env), and
 * one for all remaining names (address scans, foreign names, no name). Exact – not cut to the busiest names.
 */
export function siteRows(d: DatabaseSync, from: number, to: number, sites: readonly SiteHosts[] | null, extra = 8): SiteRow[] {
  const on = (sites ?? []).filter((s) => s.enabled && s.domains.length);
  const known = knownHosts(on);
  // hourly sums for the finished hours of a long range (lib/rollup.ts). The split into sites, answered names and the
  // rest stays in SQL: host names come from the internet (any Host header is logged), so the rows handed to this
  // process must not grow with the number of different names – at most the sites' names, one sum and `extra` rows.
  const src = requestSource(d, from, to);
  const sums = 'SUM(total) AS total, COALESCE(SUM(rejected), 0) AS rejected, COALESCE(SUM(blocked), 0) AS blocked, COALESCE(SUM(s5xx), 0) AS errors';
  type Sum = { total: number; rejected: number; blocked: number; errors: number };
  const by = new Map<string, Sum>();
  if (known.length) {
    const rows = d.prepare(`SELECT host, ${sums} FROM ${src.sql} WHERE host IN (${known.map(() => '?').join(', ')}) GROUP BY host`)
      .all(...src.params, ...known) as unknown as (Sum & { host: string })[];
    for (const r of rows) by.set(r.host, r);
  }
  const zero = (): Sum => ({ total: 0, rejected: 0, blocked: 0, errors: 0 });
  const sum = (hosts: string[]) => hosts.reduce((a, h) => { const x = by.get(h); return x ? { total: a.total + x.total, rejected: a.rejected + x.rejected, blocked: a.blocked + x.blocked, errors: a.errors + x.errors } : a; }, zero());
  const out: SiteRow[] = on.map((s) => ({ key: s.id, kind: 'site' as const, label: s.domains[0], host: s.domains[0], ...sum(s.domains) }));
  for (const s of on) if (s.ingest) out.push({ key: `${s.id}:ingest`, kind: 'ingest', label: s.ingest.hostname, host: s.ingest.hostname, ...sum([s.ingest.hostname]) });
  const f = hostFilter(OTHER_HOSTS, known)!;
  const o = d.prepare(`SELECT COALESCE(SUM(total), 0) AS total, COALESCE(SUM(rejected), 0) AS rejected, COALESCE(SUM(blocked), 0) AS blocked, COALESCE(SUM(s5xx), 0) AS errors
      FROM ${src.sql} WHERE (${f.sql})`).get(...src.params, ...f.params) as unknown as Sum;
  const other: Sum = { total: o.total, rejected: o.rejected, blocked: o.blocked, errors: o.errors };
  // names outside the sites that were answered at least once get their own row – the rest is scans
  const answered = d.prepare(`SELECT host, ${sums} FROM ${src.sql} WHERE host IS NOT NULL${known.length ? ` AND host NOT IN (${known.map(() => '?').join(', ')})` : ''}
      GROUP BY host HAVING SUM(total) > COALESCE(SUM(rejected), 0) ORDER BY total DESC, host LIMIT ?`)
    .all(...src.params, ...known, Math.min(50, Math.max(0, Math.floor(extra) || 0))) as unknown as (Sum & { host: string })[];
  for (const r of answered) {
    out.push({ key: `host:${r.host}`, kind: 'host', label: r.host, host: r.host, total: r.total, rejected: r.rejected, blocked: r.blocked, errors: r.errors });
    other.total -= r.total; other.rejected -= r.rejected; other.blocked -= r.blocked; other.errors -= r.errors;
  }
  if (other.total > 0) out.push({ key: OTHER_HOSTS, kind: 'other', label: '', host: OTHER_HOSTS, total: other.total, rejected: other.rejected, blocked: other.blocked, errors: other.errors });
  return out;
}

// ── bot check per site (v0.14.0) ──

export interface BotStat {
  /** check pages shown (access log bot=c) */
  checked: number;
  /** checks passed (bot=p) */
  passed: number;
  /** shown but not solved: checked − passed, never below 0 (a check shown before the range can be passed inside it) */
  notSolved: number;
}

/** bot check figures in [from, to) for the given host names together (a site's domains); one query */
export function botStats(d: DatabaseSync, from: number, to: number, hosts: readonly string[]): BotStat {
  if (!hosts.length) return { checked: 0, passed: 0, notSolved: 0 };
  const r = d.prepare(`SELECT COALESCE(SUM(bot = 'c'), 0) AS checked, COALESCE(SUM(bot = 'p'), 0) AS passed FROM requests
      WHERE ts >= ? AND ts < ? AND bot IN ('c', 'p') AND host IN (${hosts.map(() => '?').join(', ')})`).get(from, to, ...hosts) as { checked: number; passed: number };
  return { checked: r.checked, passed: r.passed, notSolved: Math.max(0, r.checked - r.passed) };
}

/** botStats for several sites with ONE query: site id → figures (every given site has an entry) */
export function botStatsBySite(d: DatabaseSync, from: number, to: number, sites: readonly { id: string; domains: readonly string[] }[]): Map<string, BotStat> {
  const out = new Map<string, BotStat>(sites.map((s) => [s.id, { checked: 0, passed: 0, notSolved: 0 }]));
  const owner = new Map<string, string>();
  for (const s of sites) for (const h of s.domains) owner.set(h, s.id);
  if (!owner.size) return out;
  const hosts = [...owner.keys()];
  const rows = d.prepare(`SELECT host, COALESCE(SUM(bot = 'c'), 0) AS checked, COALESCE(SUM(bot = 'p'), 0) AS passed FROM requests
      WHERE ts >= ? AND ts < ? AND bot IN ('c', 'p') AND host IN (${hosts.map(() => '?').join(', ')}) GROUP BY host`).all(from, to, ...hosts) as unknown as { host: string; checked: number; passed: number }[];
  for (const r of rows) {
    const x = out.get(owner.get(r.host)!)!;
    x.checked += r.checked; x.passed += r.passed;
  }
  for (const x of out.values()) x.notSolved = Math.max(0, x.checked - x.passed);
  return out;
}
