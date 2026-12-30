// Server-side reads for the sites page, the header and the "Getting started" card. sites.json and the certificate
// folders are written by other containers: read without following links and without blocking (lib/safe-file.ts).
import crypto from 'node:crypto';
import path from 'node:path';
import { CORDON_CERTS, CORDON_CONTROL, CORDON_SITECERTS } from './paths.ts';
import { readRegularFileSync } from './safe-file.ts';
import { checkSite, type Site, type SiteCtx } from './sites.ts';
import { readGeoPolicy } from './geo-policy-store.ts';
import type { Permission } from './permissions.ts';
import type { WafEngine } from './waf-engine.ts';
import type { CertJob, SiteState } from './sites-client.ts';
import { HEALTH_MAX_AGE_MS, type Health } from './notify/rules.ts';

/** the dashboard's own host name and address (never a site domain or target) */
export function siteCtx(): SiteCtx {
  const host = (process.env.MONITOR_HOSTNAME || '').trim().toLowerCase();
  const ip = (process.env.MONITOR_IP || '').trim();
  const bind = (process.env.MONITOR_BIND || '').trim();
  return { ...(host ? { monitorHostname: host } : {}), ...(ip ? { monitorIp: ip } : {}), ...(bind ? { monitorBind: bind } : {}) };
}

/** the valid sites of sites.json (invalid ones skipped); null when there is no sites.json (env fallback serving) */
export function readSitesFile(): Site[] | null {
  return readSites(false);
}

/** like readSitesFile, but null whenever the file exists and could not be read as a site list (unreadable, not JSON, no list);
 *  no file at all is no sites. For callers that must tell "no sites" from "not read" (the notification engine forgets the
 *  state of deleted sites). */
export function readSitesFileStrict(): Site[] | null {
  return readSites(true);
}

function readSites(strict: boolean): Site[] | null {
  let raw: string;
  try { raw = readRegularFileSync(path.join(CORDON_CONTROL, 'sites.json'), 1024 * 1024); } catch (e) {
    return strict && (e as { code?: unknown }).code === 'ENOENT' ? [] : null;
  }
  let j: unknown;
  try { j = JSON.parse(raw); } catch { return strict ? null : []; }
  const list = Array.isArray(j) ? j : j && typeof j === 'object' && Array.isArray((j as { sites?: unknown }).sites) ? (j as { sites: unknown[] }).sites : null;
  if (!list) return strict ? null : [];
  const out: Site[] = [];
  for (const s of list.slice(0, 50)) { try { out.push(checkSite(s, out)); } catch { /* skipped */ } }
  return out;
}

/** the domain shown in the header: first enabled site's first domain, else CORDON_DOMAIN, else none */
export function primaryDomain(sites: Site[] | null = readSitesFile()): string | null {
  const s = sites?.find((x) => x.enabled && !x.kind);
  if (s) return s.domains[0];
  const env = (process.env.CORDON_DOMAIN || process.env.DOMAIN || '').trim().toLowerCase();
  return /^[a-z0-9.-]{1,253}$/.test(env) ? env : null;
}

export interface CertView { notBefore: number; notAfter: number; selfSigned: boolean; subject: string }
function certOf(file: string): CertView | null {
  try {
    const c = new crypto.X509Certificate(readRegularFileSync(file, 1024 * 1024));
    return { notBefore: Date.parse(c.validFrom), notAfter: Date.parse(c.validTo), selfSigned: c.issuer === c.subject, subject: c.subject.replace(/^CN=/, '') };
  } catch { return null; }
}

/** the main certificate (data/certs/fullchain.pem); null when missing or unreadable */
export const mainCert = () => certOf(path.join(CORDON_CERTS, 'fullchain.pem'));

/** a site's own certificate (data/sitecerts/<id>/fullchain.pem); null when there is none (yet) */
export function siteCert(id: string): CertView | null {
  if (!/^[a-z][a-z0-9-]{0,30}$/.test(id)) return null;
  return certOf(path.join(CORDON_SITECERTS, id, 'fullchain.pem'));
}

/** acme.sh renews a certificate about 60 days after it was issued (its default) */
export const RENEW_AFTER_MS = 60 * 86400000;
/** a 90-day certificate is renewed with about 30 days left: under 21 days left the automatic renewal has failed for
 *  more than a week (the agent's 12-hourly run only logs its errors) */
export const OVERDUE_MS = 21 * 86400000;
export type Renewal =
  | { kind: 'auto'; issued: number | null; next: number | null }
  | { kind: 'overdue'; notAfter: number; days: number }
  | { kind: 'running' } | { kind: 'failed'; at: number } | { kind: 'changed' } | { kind: 'none' };

/** renewal state of a site's own certificate (pure): null for the shared certificate or without agent state.
 *  certRenewal comes from the agent: false after a domain change until a new job has run. */
export function renewalOf(s: Site, st: SiteState | null, own: CertView | null, jobs: CertJob[], now = Date.now()): Renewal | null {
  if (s.cert !== 'own' || !st) return null;
  const last = jobs.filter((j) => j.site === s.id).sort((a, b) => Date.parse(b.started) - Date.parse(a.started))[0];
  if (last?.state === 'running') return { kind: 'running' };
  if (st.certRenewal && own && own.notAfter - now < OVERDUE_MS) {
    return { kind: 'overdue', notAfter: own.notAfter, days: Math.max(0, Math.floor((own.notAfter - now) / 86400000)) };
  }
  if (st.certRenewal) return own ? { kind: 'auto', issued: own.notBefore, next: own.notBefore + RENEW_AFTER_MS } : { kind: 'auto', issued: null, next: null };
  if (last && (last.state === 'failed' || last.state === 'timeout')) return { kind: 'failed', at: Date.parse(last.finished ?? last.started) };
  return own ? { kind: 'changed' } : { kind: 'none' };
}

export type StartStep = 'site' | 'cert' | 'siteCert' | 'waf' | 'wafUnknown' | 'countries' | 'notify';
/** the permission a step needs: the card only shows steps the person can act on */
export const START_NEED: Record<StartStep, Permission> = {
  site: 'sites', cert: 'services', siteCert: 'sites', waf: 'admin', wafUnknown: 'admin', countries: 'countries', notify: 'admin',
};

/** setup steps still open (pure): no site of its own (env fallback only), main certificate self-signed or missing,
 *  WAF only logging (DetectionOnly) or its mode unknown (never taken as "On"), no country filter saved, no notification
 *  channel switched on (only when that is known: notifyReady false).
 *  siteCerts (installations set up with the assistant, which requests a certificate per site): instead of the main
 *  certificate the ones the enabled sites use count – true = every one is there and not self-signed */
export function setupSteps(x: { sites: Site[] | null; cert: CertView | null; engine: WafEngine; countries: boolean; notifyReady?: boolean; siteCerts?: boolean }): StartStep[] {
  const steps: StartStep[] = [];
  if (!x.sites?.some((s) => !s.kind)) steps.push('site');
  if (x.siteCerts === false) steps.push('siteCert');
  else if (x.siteCerts === undefined && (!x.cert || x.cert.selfSigned)) steps.push('cert');
  if (x.engine === 'DetectionOnly') steps.push('waf');
  else if (x.engine === null) steps.push('wafUnknown');
  if (!x.countries) steps.push('countries');
  if (x.notifyReady === false) steps.push('notify');
  return steps;
}

/** only the steps this person may do */
export const stepsFor = (steps: StartStep[], perms: ReadonlySet<Permission>) => steps.filter((s) => perms.has(START_NEED[s]));

/** open steps from the files (sites.json, main certificate, geo.policy), the engine in effect (lib/waf-engine.ts) and
 *  whether a notification channel is switched on (read by the caller from the database; undefined = not checked) */
export function openSetupSteps(engine: WafEngine, notifyReady?: boolean, assisted = false): StartStep[] {
  const sites = readSitesFile();
  return setupSteps({ sites, cert: mainCert(), engine, countries: readGeoPolicy() !== null, notifyReady, ...(assisted ? { siteCerts: siteCertsReady(sites) } : {}) });
}
/** does every enabled site have a certificate browsers accept? (no site: nothing is missing yet) */
export const siteCertsReady = (sites: Site[] | null): boolean => (sites ?? []).filter((s) => s.enabled).every((s) => {
  const c = s.cert === 'own' ? siteCert(s.id) : mainCert();
  return !!c && !c.selfSigned;
});

// ── target health (v0.13.0): the agent probes every enabled site once a minute and writes control/health.json ──

export interface SiteHealth { state: 'up' | 'down' | 'unknown'; ms: number | null; since: number | null }
const UNKNOWN: SiteHealth = { state: 'unknown', ms: null, since: null };

/** health.json of the agent (not followed through a link); null when missing or unreadable */
export function readHealth(): Health | null {
  try {
    const j = JSON.parse(readRegularFileSync(path.join(CORDON_CONTROL, 'health.json'), 1024 * 1024)) as unknown;
    return j && typeof j === 'object' && !Array.isArray(j) ? j as Health : null;
  } catch { return null; }
}

const fresh = (iso: unknown, now: number) => {
  const ms = typeof iso === 'string' ? Date.parse(iso) : NaN;
  return Number.isFinite(ms) && ms <= now + 60000 && now - ms <= HEALTH_MAX_AGE_MS;
};

/** one site's health (pure). null = not checked yet (no file, or no entry for the site). A file or entry older than
 *  5 minutes (the same limit as the notification rules) or one that cannot be read is `unknown` – never the old state. */
export function siteHealth(h: Health | null, id: string, now: number): SiteHealth | null {
  if (!h) return null;
  if (h.version !== 1 || !h.sites || typeof h.sites !== 'object' || !fresh(h.written, now)) return UNKNOWN;
  const e = Object.hasOwn(h.sites, id) ? h.sites[id] : undefined;
  if (!e || typeof e !== 'object') return null;
  if (!fresh(e.checked, now) || (e.state !== 'up' && e.state !== 'down' && e.state !== 'unknown')) return UNKNOWN;
  const since = typeof e.since === 'string' ? Date.parse(e.since) : NaN;
  return { state: e.state, ms: e.state === 'up' && typeof e.ms === 'number' && Number.isFinite(e.ms) ? Math.round(e.ms) : null, since: Number.isFinite(since) ? since : null };
}

/** health (none for a disabled site: it is not probed) and whole days left on the certificate in use (negative = expired) */
export function cardHealth(s: Site, h: Health | null, certNotAfter: number | null, now: number): { health: SiteHealth | null; certDaysLeft: number | null } {
  return { health: s.enabled ? siteHealth(h, s.id, now) : null, certDaysLeft: certNotAfter === null ? null : Math.floor((certNotAfter - now) / 86400000) };
}
