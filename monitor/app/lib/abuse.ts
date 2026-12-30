// Abuse report: collects everything stored about an IP address (requests, WAF hits, bans) for lib/abuse-text.ts.
import dns from 'node:dns/promises';
import { all, get } from './db';
import { SUMMARY_RULES } from './parse';
import { REJECTED } from './queries';
import { BLOCKED_403 } from './request-mark';
import { activeBans } from './bans';
import { country, isPrivate } from './geo';
import { countryName } from './country';
import { abuseContact } from './rdap';
import { isDemo } from './demo-flag';
import { threatListsWith } from './threat';
import { byDay, periodStart, type ReportPeriod } from './ip-report';
import { hostKind } from './host-kind';
import { knownHosts } from './site-stats';
import { readSitesFile } from './sites-view';
import { monitorSettings } from './settings-store';
import type { AbuseLines } from './report-periods';
import { abuseSubject, abuseText, evidenceRows, type AbuseBan, type AbuseData, type AbuseRequest, type AbuseWafHit } from './abuse-text';

const SUMMARY = [...SUMMARY_RULES].map((r) => `'${r}'`).join(',');
/** the evidence file holds up to this many requests and as many WAF hits */
const EVIDENCE_MAX = 20000;

/** host name of an address (PTR); null when there is none, undefined when that could not be found out (resolver down or
 *  slower than `ms`, or a name that is none) */
export async function reverseDns(ip: string, ms = 2000): Promise<string | null | undefined> {
  if (isPrivate(ip)) return null;
  if (isDemo()) return 'host-42.example.net';
  let timer: NodeJS.Timeout | undefined;
  try {
    const names = await Promise.race([dns.reverse(ip), new Promise<null>((r) => { timer = setTimeout(() => r(null), ms); })]);
    if (!names) return undefined;
    const name = names[0];
    if (name === undefined) return null;
    // the owner of the address writes this record: only what a host name may contain
    return /^[a-z0-9_.-]{1,253}$/i.test(name) ? name : undefined;
  } catch (e) { return ['ENOTFOUND', 'ENODATA'].includes((e as NodeJS.ErrnoException).code ?? '') ? null : undefined; } finally { clearTimeout(timer); }
}

const wafHits = (ip: string, from: number, limit: number) => all<AbuseWafHit>(
  `SELECT ts, unique_id, method, uri, http_code, rule_id, msg, data, matched, host FROM waf WHERE ip = ? AND ts >= ? AND rule_id NOT IN (${SUMMARY}) ORDER BY ts DESC LIMIT ?`, ip, from, limit);
const requests = (ip: string, from: number, limit: number) => all<AbuseRequest>(
  'SELECT ts, method, uri, status, ua, host FROM requests WHERE ip = ? AND ts >= ? ORDER BY ts DESC LIMIT ?', ip, from, limit);

/** everything the report is made of: the text for the e-mail and the page with charts (/ip/<ip>/abuse) */
export async function abuseData(ip: string, opts: { period: ReportPeriod; lines: AbuseLines }): Promise<AbuseData> {
  const now = Date.now(), from = periodStart(opts.period, now);
  const s = get<{ total: number; first: number | null; last: number | null; rejected: number | null; stopped: number | null; limited: number | null; cc: string | null }>(
    `SELECT COUNT(*) AS total, MIN(ts) AS first, MAX(ts) AS last, SUM(${REJECTED}) AS rejected, SUM(${REJECTED} OR ${BLOCKED_403}) AS stopped, SUM(status = 429) AS limited, MAX(cc) AS cc FROM requests WHERE ip = ? AND ts >= ?`, ip, from)!;
  const wafFirst = get<{ first: number | null; last: number | null; n: number }>(
    `SELECT MIN(ts) AS first, MAX(ts) AS last, COUNT(*) AS n FROM waf WHERE ip = ? AND ts >= ? AND rule_id NOT IN (${SUMMARY})`, ip, from)!;
  const known = new Set(knownHosts(readSitesFile())), own = monitorSettings().ownAddresses;
  const cc = s.cc ?? country(ip);
  const ban = activeBans().find((b) => b.ip === ip);
  const top = <R>(col: string, limit: number) => all<R>(`SELECT ${col}, COUNT(*) AS n FROM requests WHERE ip = ? AND ts >= ? AND ${col} IS NOT NULL AND ${col} <> '' GROUP BY ${col} ORDER BY n DESC LIMIT ${limit}`, ip, from);
  const [contact, rdns] = await Promise.all([abuseContact(ip, isPrivate), reverseDns(ip)]);
  const hours = all<{ ts: number; n: number; stopped: number }>(
    `SELECT CAST(ts / 3600000 AS INTEGER) * 3600000 AS ts, COUNT(*) AS n, SUM(${REJECTED} OR ${BLOCKED_403}) AS stopped FROM requests WHERE ip = ? AND ts >= ? GROUP BY 1 ORDER BY 1`, ip, from);
  return {
    ip,
    country: cc && cc !== 'LAN' && cc !== 'VPN' ? `${countryName(cc, 'en')} (${cc})` : null,
    hosts: top<{ host: string }>('host', 100).map((h) => h.host).filter((h) => ['site', 'own'].includes(hostKind(h, known, own))).slice(0, 10),
    first: [s.first, wafFirst.first].filter((x): x is number => x !== null).sort((a, b) => a - b)[0] ?? null,
    last: [s.last, wafFirst.last].filter((x): x is number => x !== null).sort((a, b) => b - a)[0] ?? null,
    total: s.total,
    rejected: s.rejected ?? 0,
    stopped: s.stopped ?? 0,
    limited: s.limited ?? 0,
    statuses: top<{ status: number; n: number }>('status', 10),
    methods: top<{ method: string; n: number }>('method', 10),
    paths: top<{ uri: string; n: number }>('uri', 25),
    uas: top<{ ua: string }>('ua', 5).map((u) => u.ua),
    hours, days: byDay(hours, (ms) => new Date(ms).toISOString().slice(0, 10)),
    // all WAF reports of the address (upper bound only against runaway mails)
    waf: wafHits(ip, from, 3000),
    wafTotal: wafFirst.n,
    rules: all<{ rule_id: string; n: number }>(`SELECT rule_id, COUNT(*) AS n FROM waf WHERE ip = ? AND ts >= ? AND rule_id NOT IN (${SUMMARY}) GROUP BY rule_id`, ip, from),
    // bans of the jails *-xs left out: the request may have been sent by the visitor's browser for another site
    bans: all<AbuseBan>("SELECT ts, jail FROM f2b_events WHERE ip = ? AND ts >= ? AND action = 'ban' AND jail NOT LIKE 'cordon-%-xs' ORDER BY ts DESC LIMIT 50", ip, from),
    manualBan: !!ban && ban.kind !== 'temporary',
    requests: requests(ip, from, opts.lines),
    contact, rdns, lists: threatListsWith(ip), created: now,
  };
}

/** nothing in the period that could be reported */
export const abuseEmpty = (d: AbuseData) => !d.total && !d.wafTotal && !d.bans.length;

/** The report (subject and text) is always English, whatever the dashboard language: it is e-mailed to the abuse desk of another network. */
export async function abuseReport(ip: string, opts: { period: ReportPeriod; lines: AbuseLines }) {
  const data = await abuseData(ip, opts);
  return { subject: abuseSubject(data), text: abuseText(data, { maxRequests: opts.lines }), contact: data.contact, empty: abuseEmpty(data) };
}

/** rows of the evidence file (head first) */
export const abuseEvidence = (ip: string, period: ReportPeriod) => {
  const from = periodStart(period, Date.now());
  return evidenceRows(ip, requests(ip, from, EVIDENCE_MAX), wafHits(ip, from, EVIDENCE_MAX));
};
