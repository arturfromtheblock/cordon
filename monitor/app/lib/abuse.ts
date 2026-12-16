// Abuse report: collects everything stored about an IP address (requests, WAF hits, bans) for lib/abuse-text.ts.
import { all, get } from './db';
import { SUMMARY_RULES } from './parse';
import { REJECTED } from './queries';
import { activeBans } from './bans';
import { country, isPrivate } from './geo';
import { countryName } from './country';
import { abuseContact } from './rdap';
import { abuseSubject, abuseText, type AbuseBan, type AbuseData, type AbuseRequest, type AbuseWafHit } from './abuse-text';

const SUMMARY = [...SUMMARY_RULES].map((r) => `'${r}'`).join(',');

/** The report (subject and text) is always English, whatever the dashboard language: it is e-mailed to the abuse desk of another network. */
export async function abuseReport(ip: string) {
  const s = get<{ total: number; first: number | null; last: number | null; rejected: number | null; cc: string | null }>(
    `SELECT COUNT(*) AS total, MIN(ts) AS first, MAX(ts) AS last, SUM(${REJECTED}) AS rejected, MAX(cc) AS cc FROM requests WHERE ip = ?`, ip)!;
  const wafFirst = get<{ first: number | null; last: number | null; n: number }>(
    `SELECT MIN(ts) AS first, MAX(ts) AS last, COUNT(*) AS n FROM waf WHERE ip = ? AND rule_id NOT IN (${SUMMARY})`, ip)!;
  const cc = s.cc ?? country(ip);
  const ban = activeBans().find((b) => b.ip === ip);
  const data: AbuseData = {
    ip,
    country: cc && cc !== 'LAN' && cc !== 'VPN' ? `${countryName(cc, 'en')} (${cc})` : null,
    hosts: all<{ host: string }>('SELECT host, COUNT(*) AS n FROM requests WHERE ip = ? AND host IS NOT NULL AND host <> \'\' GROUP BY host ORDER BY n DESC LIMIT 3', ip).map((h) => h.host),
    first: [s.first, wafFirst.first].filter((x): x is number => x !== null).sort((a, b) => a - b)[0] ?? null,
    last: [s.last, wafFirst.last].filter((x): x is number => x !== null).sort((a, b) => b - a)[0] ?? null,
    total: s.total,
    rejected: s.rejected ?? 0,
    statuses: all<{ status: number; n: number }>('SELECT status, COUNT(*) AS n FROM requests WHERE ip = ? GROUP BY status ORDER BY n DESC LIMIT 6', ip),
    paths: all<{ uri: string; n: number }>('SELECT uri, COUNT(*) AS n FROM requests WHERE ip = ? AND uri IS NOT NULL GROUP BY uri ORDER BY n DESC LIMIT 12', ip),
    uas: all<{ ua: string }>('SELECT ua, COUNT(*) AS n FROM requests WHERE ip = ? AND ua IS NOT NULL GROUP BY ua ORDER BY n DESC LIMIT 3', ip).map((u) => u.ua),
    // all WAF reports of the address (upper bound only against runaway mails)
    waf: all<AbuseWafHit>(`SELECT ts, unique_id, method, uri, http_code, rule_id, msg, data, matched FROM waf WHERE ip = ? AND rule_id NOT IN (${SUMMARY}) ORDER BY ts DESC LIMIT 3000`, ip),
    wafTotal: wafFirst.n,
    // bans of the jails *-xs left out: the request may have been sent by the visitor's browser for another site
    bans: all<AbuseBan>("SELECT ts, jail FROM f2b_events WHERE ip = ? AND action = 'ban' AND jail NOT LIKE 'cordon-%-xs' ORDER BY ts DESC LIMIT 50", ip),
    manualBan: !!ban && ban.kind !== 'temporary',
    requests: all<AbuseRequest>('SELECT ts, method, uri, status, ua FROM requests WHERE ip = ? ORDER BY ts DESC LIMIT 30', ip),
    contact: await abuseContact(ip, isPrivate),
  };
  return { subject: abuseSubject(data), text: abuseText(data), contact: data.contact, empty: !data.total && !data.wafTotal && !data.bans.length };
}
