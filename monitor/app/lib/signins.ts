// Glue between the log reader, the dashboard's own sign-in and the two features that use sign-ins: "new country"
// (lib/login-country.ts) and the log forwarding (lib/forward.ts). A failure here never stops the reading or the sign-in.
import { db } from './db.ts';
import { country } from './geo.ts';
import { loginMark, type AccessEntry } from './parse.ts';
import { DASHBOARD_SITE, loginCountryOn, noteSignIn, signInOf } from './login-country.ts';
import { makeLearner, type Learner } from './login-learn.ts';
import { readForward } from './forward-store.ts';
import { monitorSettings } from './settings-store.ts';
import { readSitesFile } from './sites-view.ts';

/** Returns a function for every access line of one read; the settings and the site list are read once, and only when a line
 *  carries a login mark. Writes inside the reader's transaction. */
export function signInSink(): (line: string, e: AccessEntry, cc: string | null) => void {
  let c: { countries: boolean; forward: boolean; site: (host: string) => string | null } | null = null;
  return (line, e, cc) => {
    const mark = loginMark(line);
    const what = mark === null ? null : signInOf(e, mark);
    if (!what || !e.host) return;
    if (!c) {
      const d = db(), f = readForward(d), sites = readSitesFile();
      const ids = new Map((sites ?? []).flatMap((s) => s.domains.map((h) => [h, s.id] as const)));
      // without sites.json the site from .env is served: its host name stands for it
      c = { countries: loginCountryOn(d), forward: f.enabled && f.kinds.signins, site: (h) => ids.get(h) ?? (sites ? null : h) };
    }
    const site = c.site(e.host.toLowerCase());
    if (!site) return;
    if (c.countries && what === 'ok') learner().note({ site, ts: e.ts, ip: e.ip, cc });
    if (c.forward) db().prepare('INSERT INTO site_signins(ts, site, host, ip, cc, status, ok) VALUES (?,?,?,?,?,?,?)').run(e.ts, site, e.host, e.ip, cc, e.status, what === 'ok' ? 1 : 0);
  };
}

/** a successful sign-in to the dashboard itself */
export function noteDashboardSignIn(ip: string | null): void {
  try {
    const d = db();
    if (ip && loginCountryOn(d)) noteSignIn(d, { site: DASHBOARD_SITE, ts: Date.now(), ip, cc: country(ip) }, monitorSettings().ownAddresses, Date.now());
  } catch (e) { console.error('[sign-in] country not recorded:', e instanceof Error ? e.name : 'error'); }
}

type G = { __cordonLearner?: Learner };
const g = globalThis as G;
const learner = (): Learner => (g.__cordonLearner ??= makeLearner({ d: db, sites: readSitesFile, own: () => monitorSettings().ownAddresses, now: Date.now }));
/** learns from the stored request log when that has not happened yet (start, switch on) */
export const learnSignIns = (): void => learner().learn();
