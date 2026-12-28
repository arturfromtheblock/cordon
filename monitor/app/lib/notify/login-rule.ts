// login_new_country: a successful sign-in from a country that was not seen on this site for 90 days (lib/login-country.ts
// decides that when the sign-in is read). One-off like mode_changed: subject = site|country|time of the finding, so every
// finding is its own key; there is no inactive form. New countries of one site are joined into one message
// (bundleNewCountries). FLOOD_MIN or more of them on one site within an hour hardly are people: more likely the application
// answers failed sign-ins with 200. Then one message says so, and what follows on that site waits for an hour and comes in one
// message as well. Waiting findings are not lost: they stay in login_countries, and as long as a flood is on record the search goes
// back to it, not only to the last run (what was announced has its key in alert_state).
import type { DatabaseSync } from 'node:sqlite';
import type { Finding } from './config.ts';
import type { Transition } from './state.ts';

const HOUR = 3600000;
export const FLOOD_MIN = 5;
type Row = { site: string; cc: string; last: number; alerted: number; ip: string | null };

export function newCountryFindings(d: DatabaseSync, sinceTs: number, now: number, siteName: (id: string) => string | null): Finding[] {
  const flood = d.prepare("SELECT MAX(last_sent) AS t FROM alert_state WHERE event = 'login_new_country' AND substr(subject, 1, ?) = ? AND json_extract(data, '$.flood') = 1");
  const rows = d.prepare("SELECT site, cc, last, alerted, ip FROM login_countries WHERE site = ? AND alerted >= ? AND cc <> '' ORDER BY alerted, cc");
  const known = d.prepare("SELECT 1 FROM alert_state WHERE key = 'login_new_country|' || ?");
  const out: Finding[] = [];
  for (const { site } of d.prepare('SELECT DISTINCT site FROM login_countries WHERE alerted IS NOT NULL ORDER BY site').all() as { site: string }[]) {
    const last = (flood.get(site.length + 1, `${site}|`) as { t: number | null }).t;
    if (last !== null && last <= now && now - last < HOUR) continue;
    const list = rows.all(site, Math.min(sinceTs, last ?? sinceTs)) as Row[];
    const open = list.filter((r) => !known.get(`${r.site}|${r.cc}|${r.alerted}`));
    const recent = (d.prepare("SELECT COUNT(*) AS n FROM login_countries WHERE site = ? AND alerted > ? AND cc <> ''").get(site, now - HOUR) as { n: number }).n;
    const total = Math.max(open.length, recent);
    for (const r of open) out.push({ event: 'login_new_country', subject: `${r.site}|${r.cc}|${r.alerted}`, active: true,
      data: { site: siteName(r.site) ?? r.site, id: r.site, cc: r.cc, ip: r.ip ?? '', at: r.last, flood: total >= FLOOD_MIN ? 1 : 0, total } });
  }
  return out;
}

/** the new countries of one site → one transition with a list; a single one without a flood and all other events stay as they are */
export function bundleNewCountries(list: readonly Transition[]): Transition[] {
  const out: Transition[] = [], sites = new Map<string, Transition[]>();
  for (const tr of list) {
    if (tr.finding.event !== 'login_new_country') { out.push(tr); continue; }
    const id = String(tr.finding.data.id);
    sites.set(id, [...(sites.get(id) ?? []), tr]);
  }
  for (const [id, all] of sites) {
    const { data } = all[0].finding;
    if (all.length === 1 && data.flood !== 1) { out.push(all[0]); continue; }
    out.push({ kind: 'raised', finding: { event: 'login_new_country', subject: `${id}|${all.length}|${String(all[0].finding.subject).split('|')[2]}`, active: true,
      data: { site: data.site, id, count: all.length, total: data.total, flood: data.flood,
        list: JSON.stringify(all.map(({ finding: f }) => ({ cc: f.data.cc, ip: f.data.ip, at: f.data.at }))) } } });
  }
  return out;
}

/** site and country, or site and number of countries, of a subject written above; null for anything else */
export function newCountryParts(subject: string | null): { site: string; cc: string } | { site: string; count: number } | null {
  const m = /^([^|]{1,253})\|(?:([A-Z]{2})|(\d{1,4}))\|\d+$/.exec(subject ?? '');
  return !m ? null : m[2] ? { site: m[1], cc: m[2] } : { site: m[1], count: Number(m[3]) };
}
