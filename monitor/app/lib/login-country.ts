// Sign-in from a new country: per site the countries successful sign-ins came from, with the first and the last time. A country
// not seen for 90 days is new and raises the event login_new_country (lib/notify/login-rule.ts). The first 7 days after the
// first sign-in of a site only learn. Sign-ins from the own network, the own public addresses (Settings › System › Monitor)
// never count as a country, but they start the learning time (row with an empty country): the first sign-in from outside on
// something used only at home is worth a message. Without a country (no country database) nothing is stored.
// What a sign-in is: nginx marks requests to a site's login paths (login=0|1, see fail2ban/filter.d/cordon-auth.conf); a POST
// answered with 2xx, 302 or 303 that is not a failed one worked. Who signed in is unknown. Functions take a DatabaseSync.
// Tested in test/login-country.test.ts.
import type { DatabaseSync } from 'node:sqlite';
import { requireActiveAdmin } from './admin-rules.ts';
import { isPrivate } from './ip-private.ts';
import type { AccessEntry } from './parse.ts';
import { pathRegex } from './sites.ts';
import { immediate } from './tx.ts';

const DAY = 86400000;
export const UNSEEN_MS = 90 * DAY;
export const LEARN_MS = 7 * DAY;
/** the dashboard itself; a site id never starts with "_" */
export const DASHBOARD_SITE = '_dashboard';
export const LOGIN_COUNTRY_KEY = 'login_country:enabled';
const FILLED_KEY = 'login_country:filled';

export interface SiteLogin { id: string; domains: string[]; authPaths: string[]; authFail: number[] }
export interface SignIn { site: string; ts: number; ip: string; cc: string | null }

/** did this request sign someone in? `mark` = login= of the line (lib/parse.ts loginMark); null = not a sign-in */
export function signInOf(e: Pick<AccessEntry, 'method' | 'status' | 'bot'>, mark: number | null): 'ok' | 'failed' | null {
  // c, d, f: the edge's bot check answered, the application never saw the request
  if (mark === null || e.method !== 'POST' || e.bot === 'c' || e.bot === 'd' || e.bot === 'f') return null;
  if (mark === 1) return 'failed';
  // 301, 304, 307, 308 …: the address moved or the form is to be sent again elsewhere, nobody has signed in here yet
  return (e.status >= 200 && e.status < 300) || e.status === 302 || e.status === 303 ? 'ok' : null;
}

const get = (d: DatabaseSync, key: string) => (d.prepare('SELECT value FROM settings WHERE key = ?').get(key) as { value: string } | undefined)?.value ?? null;
const put = (d: DatabaseSync, key: string, value: string) =>
  d.prepare('INSERT INTO settings(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value').run(key, value);

/** on unless switched off (a new installation starts with it off, lib/setup-state.ts) */
export const loginCountryOn = (d: DatabaseSync): boolean => get(d, LOGIN_COUNTRY_KEY) !== '0';
export const needsPrefill = (d: DatabaseSync): boolean => loginCountryOn(d) && get(d, FILLED_KEY) === null;

/** the actor must still be an active admin inside the same transaction; switched off, nothing is recorded any more, so the
 *  request log is read again when it is switched back on */
export function saveLoginCountry(d: DatabaseSync, actorId: number, on: boolean): void {
  immediate(d, () => {
    requireActiveAdmin(d, actorId);
    put(d, LOGIN_COUNTRY_KEY, on ? '1' : '0');
    if (!on) d.prepare('DELETE FROM settings WHERE key = ?').run(FILLED_KEY);
  });
}

/** the country a sign-in counts for: a code, '' = own network or own address, null = unknown */
export function countryKey(s: Pick<SignIn, 'ip' | 'cc'>, own: readonly string[]): string | null {
  if (s.cc === 'LAN' || s.cc === 'VPN' || isPrivate(s.ip) || own.includes(s.ip)) return '';
  return s.cc && /^[A-Z]{2}$/.test(s.cc) ? s.cc : null;
}

/** Records one successful sign-in; true when its country is new for the site (then the row carries when and from where).
 *  Runs inside the caller's transaction or alone. `quiet`: only learn (prefill). */
export function noteSignIn(d: DatabaseSync, s: SignIn, own: readonly string[], now: number, quiet = false): boolean {
  const cc = countryKey(s, own);
  const ts = Math.min(s.ts, now);
  const start = (d.prepare('SELECT MIN(first) AS t FROM login_countries WHERE site = ?').get(s.site) as { t: number | null }).t;
  if (cc === null) {
    // nothing can be learned from it, so a learning time that is running starts again: without a country database it would
    // otherwise be over before the first country is known
    if (start !== null && ts > start && ts - start < LEARN_MS) d.prepare('UPDATE login_countries SET first = MAX(first, ?) WHERE site = ?').run(ts, s.site);
    return false;
  }
  const row = d.prepare('SELECT last FROM login_countries WHERE site = ? AND cc = ?').get(s.site, cc) as { last: number } | undefined;
  const isNew = !quiet && cc !== '' && start !== null && ts - start >= LEARN_MS && (!row || ts - row.last > UNSEEN_MS);
  d.prepare(`INSERT INTO login_countries(site, cc, first, last, alerted, ip) VALUES (?, ?, ?, ?, ?, ?)
    ON CONFLICT(site, cc) DO UPDATE SET first = MIN(first, excluded.first), last = MAX(last, excluded.last),
      alerted = COALESCE(excluded.alerted, alerted), ip = COALESCE(excluded.ip, ip)`)
    .run(s.site, cc, ts, ts, isNew ? now : null, isNew ? s.ip : null);
  return isNew;
}

/** the path nginx compares: without query string, percent-decoded; null when it cannot be decoded */
export function pathOf(uri: string): string | null {
  try { return decodeURIComponent(uri.split(/[?#]/, 1)[0]); } catch { return null; }
}

/** Learns from the request log that is already there (once, after the update and after switching on), in pieces so that the
 *  dashboard keeps answering. Its rows carry no login mark, so the site's login paths are compared here. Never raises a
 *  message. Returns the number of sign-ins found. */
export async function prefillSignIns(d: DatabaseSync, sites: readonly SiteLogin[], own: readonly string[], now: number, chunk = 20000): Promise<number> {
  const byHost = new Map<string, { id: string; re: RegExp[] }>();
  for (const s of sites) {
    if (!s.authPaths.length || !s.authFail.length) continue;
    const re = s.authPaths.map((p) => new RegExp(pathRegex(p, false), 'i'));
    for (const h of s.domains) byHost.set(h, { id: s.id, re });
  }
  const { lo, hi } = d.prepare('SELECT MIN(id) AS lo, MAX(id) AS hi FROM requests').get() as { lo: number | null; hi: number | null };
  let found = 0;
  if (lo !== null && hi !== null && byHost.size) {
    const st = d.prepare(`SELECT ts, ip, cc, method, uri, status, host, bot FROM requests
      WHERE id >= ? AND id < ? AND method = 'POST' AND status BETWEEN 200 AND 399 AND cc IS NOT NULL AND ts > ?`);
    for (let from = lo; from <= hi; from += chunk) {
      const rows = st.all(from, from + chunk, now - UNSEEN_MS) as { ts: number; ip: string; cc: string; method: string; uri: string | null; status: number; host: string | null; bot: string | null }[];
      const hits = rows.flatMap((r) => {
        const s = byHost.get((r.host ?? '').toLowerCase());
        const p = s && r.uri ? pathOf(r.uri) : null;
        return s && p !== null && s.re.some((x) => x.test(p)) && signInOf(r, 0) === 'ok' ? [{ site: s.id, ts: r.ts, ip: r.ip, cc: r.cc }] : [];
      });
      if (hits.length) immediate(d, () => { for (const h of hits) noteSignIn(d, h, own, now, true); });
      found += hits.length;
      await new Promise((r) => setImmediate(r));
    }
  }
  if (loginCountryOn(d)) put(d, FILLED_KEY, String(now));
  return found;
}

export interface KnownSite { site: string; countries: string[]; learningUntil: number | null }
/** what is known per site, for the settings card: countries of the last 90 days, and until when a site only learns */
export function knownCountries(d: DatabaseSync, now: number): KnownSite[] {
  const rows = d.prepare('SELECT site, cc, first, last FROM login_countries ORDER BY site, cc').all() as { site: string; cc: string; first: number; last: number }[];
  const out = new Map<string, KnownSite & { start: number }>();
  for (const r of rows) {
    let s = out.get(r.site);
    if (!s) out.set(r.site, s = { site: r.site, countries: [], learningUntil: null, start: r.first });
    s.start = Math.min(s.start, r.first);
    if (r.cc && now - r.last <= UNSEEN_MS) s.countries.push(r.cc);
  }
  return [...out.values()].map(({ start, ...s }) => ({ ...s, learningUntil: now - start < LEARN_MS ? start + LEARN_MS : null }));
}
