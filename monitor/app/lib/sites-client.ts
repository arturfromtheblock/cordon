// Typed calls to the control agent for sites, certificates, API ingest and stack settings, with one error mapping for
// all of them: agent 401/403 (token mismatch – a setup problem) → 502, no answer in time → 504, not reachable → 502,
// rule violation → 400 with the field, anything else → the agent's neutral text. Writes run one at a time (serial),
// like the allowlist. Pure apart from the injected agent function – tested in test/sites-run.test.ts.
import type { TKey, Vars } from './i18n/index.ts';
import type { Site, StackKey } from './sites.ts';
import { siteMessage } from './site-messages.ts';
import type { DnsReport } from './dns-providers.ts';
import { loginCodeText } from './app-login.ts';

export type AgentAnswer<T = Record<string, unknown>> = { ok: boolean; status: number; data: T & { error?: string; field?: string; site?: string } };
export type AgentFn = (method: 'GET' | 'POST', path: string, body?: unknown, timeoutMs?: number) => Promise<AgentAnswer<Record<string, unknown>>>;
type Tr = (key: TKey, vars?: Vars) => string;

export interface IngestFilesState { serverCrt: boolean; serverKey: boolean; caCrt: boolean; caCrl: boolean }
export interface SiteState {
  rendered: boolean; ownCert: boolean;
  /** acme.sh renews the site's own certificate (issued by a job for exactly the current domains) */
  certRenewal?: boolean;
  /** notAfter: expiry (ISO) of the installed ingest server certificate, null/absent when none is installed */
  ingest: null | { files: IngestFilesState; token: boolean; active: boolean; notAfter?: string | null };
}
export interface SitesReport {
  managed: boolean; sites: Site[]; state: Record<string, SiteState>;
  error: null | { field: string; message: string; site: string | null };
  /** the agent's last automatic apply error – raw agent text; never sent to the browser as it is (publicSitesReport) */
  sync: string | null;
  /** the four legacy ingest files (INGEST_DOMAIN host) are on the server, so they can be adopted */
  legacyIngest?: boolean;
  /** the legacy ingest host nginx serves while no site has its own (INGEST_DOMAIN from .env); null/absent = not in use */
  legacyHost?: { hostname: string; upstream: string | null } | null;
  /** the site from .env (DOMAIN, UPSTREAM) nginx serves while none is managed; only with managed = false, since v1.2.3 */
  fallback?: FallbackSite | null;
}
export interface FallbackSite { domains: string[]; upstream: string | null }
/** the site setup.sh was given, as long as no saved one replaces it. An older agent does not tell: then the dashboard's own
 *  value of DOMAIN counts, without the target */
export function fallbackSite(r: Pick<SitesReport, 'managed' | 'fallback'>, envDomain: string | null): FallbackSite | null {
  if (r.managed) return null;
  return r.fallback !== undefined ? r.fallback : envDomain ? { domains: [envDomain], upstream: null } : null;
}
export interface CertJob {
  id: string; site: string; domains: string[]; staging: boolean; state: 'running' | 'ok' | 'failed' | 'timeout';
  started: string; finished: string | null; by: string | null; error: string | null; log: string;
}
/** a certificate job for the browser: time already formatted on the server, error translated */
export interface JobView {
  id: string; site: string; domains: string[]; staging: boolean; state: CertJob['state'];
  when: string; error: string | null; log: string;
}

/** jobs → views (ago: the server's relative time formatter, f.ago) */
export function jobViews(jobs: CertJob[], t: Tr, ago: (ms: number) => string): JobView[] {
  return jobs.map((j) => ({
    id: j.id, site: j.site, domains: j.domains, staging: j.staging, state: j.state,
    when: ago(Date.parse(j.finished ?? j.started)), error: j.error ? siteMessage(j.error, t) : null, log: j.log,
  }));
}

let lastSync: string | null = null;
/** the report as the browser may see it: the raw sync error (may hold container paths) becomes the translated
 *  generic text; the full text goes to the server log once per distinct message */
export function publicSitesReport(r: SitesReport, t: Tr, log: (line: string) => void = (l) => console.warn(l)): SitesReport {
  if (r.sync && r.sync !== lastSync) log(`sites: last automatic apply failed – ${String(r.sync).slice(0, 500)}`);
  lastSync = r.sync ?? null;
  return { ...r, sync: r.sync ? t('sites.syncError') : null };
}
export type StackValue = string | null | { set: boolean };
/** sharedNetwork: the dashboard is on nginx's macvlan network – its interface, subnet and gateway follow the edge's; hosted: rented server without a LAN
 *  (published ports instead of LAN addresses, see stackKeyFits) */
export interface StackReport { current: Record<StackKey, StackValue>; pending: Partial<Record<StackKey, StackValue>>; sharedNetwork?: boolean; hosted?: boolean }
export interface AcmeReport { email: string | null; alias: string | null; defaults: { email: string | null; alias: string | null }; dns?: DnsReport }

/** paths of the agent API the monitor uses, with their time limits (a certificate job only starts – it runs on) */
export const AGENT = {
  sites: { path: '/sites', ms: 20000 },
  save: { path: '/sites/save', ms: 120000 },
  delete: { path: '/sites/delete', ms: 120000 },
  cert: { path: '/sites/cert', ms: 30000 },
  certJobs: { path: '/sites/cert-jobs', ms: 15000 },
  ingestFiles: { path: '/sites/ingest-files', ms: 120000 },
  ingestToken: { path: '/sites/ingest-token', ms: 120000 },
  ingestAdopt: { path: '/sites/ingest-adopt', ms: 120000 },
  acme: { path: '/acme', ms: 20000 },
  localNets: { path: '/local-nets', ms: 60000 },
  dns: { path: '/acme/dns', ms: 60000 },
  dnsRemove: { path: '/acme/dns/remove', ms: 60000 },
  logsPolicy: { path: '/logs/policy', ms: 20000 },
  logsRotate: { path: '/logs/rotate', ms: 90000 },
  logsPurge: { path: '/logs/purge', ms: 90000 },
  stack: { path: '/stack', ms: 30000 },
  stackDiscard: { path: '/stack/discard', ms: 20000 },
} as const;

export type Failure = { status: number; json: { ok: false; error: string; field?: string; site?: string } };
export type Outcome<T> = { ok: true; data: T } | ({ ok: false } & Failure);

/** an agent answer → data, or the status and text for the browser */
export function mapAnswer<T>(r: AgentAnswer<Record<string, unknown>>, t: Tr): Outcome<T> {
  if (r.ok && r.data.ok !== false) return { ok: true, data: r.data as unknown as T };
  const fail = (status: number, error: string, extra: { field?: string; site?: string } = {}): Outcome<T> => ({ ok: false, status, json: { ok: false, error, ...extra } });
  // demo mode (lib/demo-agent.ts): nothing is changed
  if ((r.data as { demo?: unknown }).demo === true) return fail(403, t('demo.blocked'));
  if (r.status === 503) {
    // agent not reachable or no answer in time (lib/control.ts) – a write may still be applying
    if (/CONTROL_TOKEN missing/.test(r.data.error ?? '')) return fail(503, t('sites.err.notSetUp'));
    return /timeout|aborted/i.test(r.data.error ?? '') ? fail(504, t('sites.err.timeout')) : fail(502, t('sites.err.unreachable'));
  }
  if (r.status === 401 || r.status === 403) return fail(502, t('sites.err.agentRefused'));
  const text = loginCodeText((r.data as { code?: unknown }).code, t) ?? siteMessage(r.data.error, t);
  if ((r.status === 400 || r.status === 409 || r.status === 422) && typeof r.data.field === 'string') {
    const extra: { field: string; site?: string } = { field: r.data.field.slice(0, 60) };
    if (typeof r.data.site === 'string') extra.site = r.data.site.slice(0, 40);
    return fail(r.status, text, extra);
  }
  if (r.status === 413) return fail(413, t('sites.err.tooLarge'));
  if (r.status >= 400 && r.status < 500) return fail(r.status, text);
  return fail(502, r.data.error ? text : t('sites.err.agentFailed'));
}

export async function call<T>(agent: AgentFn, method: 'GET' | 'POST', ep: { path: string; ms: number }, body: unknown, t: Tr): Promise<Outcome<T>> {
  return mapAnswer<T>(await agent(method, ep.path, body, ep.ms), t);
}

let chain: Promise<unknown> = Promise.resolve();
/** one write at a time per process: read → check → write sequences cannot overtake each other */
export function serial<T>(fn: () => Promise<T>): Promise<T> {
  const run = chain.then(fn, fn);
  chain = run.catch(() => undefined);
  return run;
}
