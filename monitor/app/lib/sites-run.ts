// The POST logic of /api/sites and /api/system as functions with injected dependencies (testable without Next or a
// session; the routes do the session, Origin, permission and stillAllowed checks first). Order in every action:
// shape and rules checked here (the agent checks everything again) → password step-up → permission as it is now
// (site actions: stillHas; system actions: requireActiveAdmin) → agent call, one write at a time. Pure apart from the
// injected functions – tested in test/sites-run.test.ts.
import type { TKey, Vars } from './i18n/index.ts';
import { isIngestToken, isStackKey, normHost, validateSite, validateStack, type Site, type StackKey, type WafException } from './sites.ts';
import { stackKeyFits } from './stack-mode.ts';
import { AGENT, call, serial, type AgentFn, type Failure, type SitesReport, type StackReport } from './sites-client.ts';
import { checkIngestFiles, newIngestToken, PemError, PEM_FIELDS, WARN_DAYS } from './ingest-pem.ts';
import { siteMessage } from './site-messages.ts';
import { emailOk } from './email.ts';
import { uncoveredSites } from './site-login.ts';
import { LOGIN_AGENT, parseLogin } from './app-login.ts';
import { checkDnsAccess, isDnsId } from './dns-providers.ts';
import { checkMonitorUpdate, MonitorSettingsError, type MonitorField } from './monitor-settings.ts';
import { checkLogPolicy, LOG_LIMITS } from './logs.ts';
import { checkLocalNets, LocalNetsError, MAX_LOCAL_NETS, NET_NAME_MAX, netsDiff, type LocalNet, type LocalNetsReport } from './local-nets.ts';

type Tr = (key: TKey, vars?: Vars) => string;
export interface Result { status: number; json: Record<string, unknown> }
export interface Actor { id: number; email: string }
export interface RunDeps {
  agent: AgentFn;
  passwordOk: (userId: number, password: string) => boolean;
  audit: (actor: string, action: string, target: string | null, reason: string | null, ok: boolean, detail?: string | null) => void;
  t: Tr;
  /** the dashboard's own host name/address: never a site domain or target (the agent checks with its own values too) */
  ctx?: { monitorHostname?: string; monitorIp?: string; monitorBind?: string };
  /** the clock (tests) */
  now?: () => Date;
}
export interface SitesDeps extends RunDeps {
  /** true while the person is active and holds "sites" – read fresh inside the queue, right before each agent write
   *  (the route's checks ran before the action waited behind others) */
  stillHas: (userId: number) => boolean;
  /** only /api/access (admins) may add, change or remove the dashboard's own domain */
  dashboard?: boolean;
}
export interface SystemDeps extends RunDeps {
  /** throws when the person is no longer an active admin (lib/admin-rules.ts) */
  requireActiveAdmin: (userId: number) => void;
  /** writes the live monitor settings inside a transaction that checks the admin again; true = something changed */
  saveMonitor: (userId: number, update: Partial<Record<MonitorField, string | null>>) => boolean;
}

export const SITE_ACTIONS = ['save', 'check', 'delete', 'cert', 'wafException', 'ingestFiles', 'ingestToken', 'ingestAdopt'] as const;
export const SYSTEM_ACTIONS = ['stack', 'stackDiscard', 'acme', 'dns', 'dnsRemove', 'monitor', 'logs', 'logsRotate', 'logsPurge', 'localNets'] as const;
const ID_RE = /^[a-z][a-z0-9-]{0,30}$/;

const bad = (error: string, field?: string, status = 400): Result => ({ status, json: { ok: false, error, ...(field ? { field } : {}) } });
const failed = (f: Failure): Result => ({ status: f.status, json: f.json });

/** password step-up, then the permission as it is now (inside the queue): null = go on, else the refusal */
function gate(u: Actor, b: Record<string, unknown>, label: string, target: string | null, d: SitesDeps): Result | null {
  const refused = stepUp(u, b, label, target, d);
  if (refused) return refused;
  if (d.stillHas(u.id)) return null;
  d.audit(u.email, label, target, null, false, 'not_allowed');
  return bad(d.t('err.api.notAllowed'), undefined, 403);
}

function stepUp(u: Actor, b: Record<string, unknown>, label: string, target: string | null, d: RunDeps): Result | null {
  const pw = typeof b.password === 'string' && b.password.length <= 200 ? b.password : null;
  if (pw !== null && d.passwordOk(u.id, pw)) return null;
  d.audit(u.email, label, target, null, false, 'password');
  return bad(d.t('err.api.wrongPassword'), undefined, 403);
}

/** a site from the browser without the fields only the agent sets (date, author, token marker) */
function cleanSite(raw: unknown): unknown {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return raw;
  const s = { ...(raw as Record<string, unknown>) };
  delete s.updated; delete s.updatedBy;
  if (s.ingest && typeof s.ingest === 'object' && !Array.isArray(s.ingest)) {
    const i = { ...(s.ingest as Record<string, unknown>) };
    delete i.tokenSet;
    s.ingest = i;
  }
  return s;
}

/** the login rules across the whole list: a protected site needs an enabled login address for each domain, and a login
 *  address stays while a site needs it. Only what this change would break counts. null = fine */
function loginBroken(before: Site[], after: Site[], self: string): { own: string | null; sites: string[] } | null {
  const was = new Set(uncoveredSites(before).map((x) => x.site));
  const now = uncoveredSites(after);
  const own = now.find((x) => x.site === self)?.host ?? null;
  const sites = now.filter((x) => x.site !== self && !was.has(x.site)).map((x) => x.site);
  return own || sites.length ? { own, sites } : null;
}
const siteNames = (list: Site[], ids: string[]) => ids.map((x) => list.find((s) => s.id === x)?.domains[0] ?? x).join(', ');

/** what the agent gets of a login address or the dashboard's own: without the fields only an application has */
function wire(s: Site): Partial<Site> {
  if (!s.kind) return s;
  const { upstream: _u, methods: _m, hiddenPaths: _h, healthPath: _p, special: _s, ingest: _i, botCheck: _b, login: _l, ...rest } = s;
  return rest;
}

export function runSitesAction(b: Record<string, unknown>, u: Actor, d: SitesDeps): Promise<Result> {
  const action = typeof b.action === 'string' ? b.action : '';
  if (!(SITE_ACTIONS as readonly string[]).includes(action)) return Promise.resolve(bad(d.t('err.api.unknownAction')));
  return serial(() => sitesAction(action as (typeof SITE_ACTIONS)[number], b, u, d));
}

async function sitesAction(action: (typeof SITE_ACTIONS)[number], b: Record<string, unknown>, u: Actor, d: SitesDeps): Promise<Result> {
  const { t } = d;
  const by = u.email;
  const id = typeof b.id === 'string' && ID_RE.test(b.id) ? b.id : null;

  if (action === 'save' || action === 'check') {
    if (b.isNew !== true && b.isNew !== false) return bad(t('siteErr.setting'), 'isNew');
    const site = cleanSite(b.site);
    const sid = site && typeof site === 'object' ? (site as { id?: unknown }).id : undefined;
    const list = await call<SitesReport>(d.agent, 'GET', AGENT.sites, undefined, t);
    if (!list.ok) return failed(list);
    const exists = list.data.sites.some((s) => s.id === sid);
    if (b.isNew && exists) return bad(t('siteErr.idTaken'), 'id');
    if (!b.isNew && !exists) return bad(t('siteErr.unknownSite'), 'id', 404);
    const cur = list.data.sites.find((s) => s.id === sid);
    if (!d.dashboard && (cur?.kind === 'dashboard' || (site as { kind?: unknown } | null)?.kind === 'dashboard')) return bad(t('siteErr.dashElsewhere'), undefined, 403);
    const others: Site[] = list.data.sites.filter((s) => s.id !== sid);
    const v = validateSite(site, others, d.ctx ?? {});
    if (!v.ok) return bad(siteMessage(v.message, t), v.field);
    if (cur && cur.kind !== v.site.kind) return bad(t('siteErr.setting'), 'kind');
    const broken = loginBroken(list.data.sites, [...others, v.site], v.site.id);
    if (broken?.own) return bad(t('siteErr.loginUncovered', { host: broken.own }), 'login', 422);
    if (broken) return bad(t('siteErr.loginNeeded', { sites: siteNames(list.data.sites, broken.sites) }), v.site.enabled ? 'domains' : 'enabled', 422);
    // newly protected: only while the sign-in service is there and stays (an agent that does not know it would drop the
    // setting and leave the site open)
    if (v.site.login && !cur?.login) {
      const l = await call<unknown>(d.agent, 'GET', LOGIN_AGENT.state, undefined, t);
      if (!l.ok && l.status !== 404) return failed(l);
      const st = l.ok ? parseLogin(l.data) : null;
      if (!st?.on || !st.wanted) return bad(t('siteErr.loginOff'), 'login', 409);
    }
    // "check" (the wizard's "Next"): the same rules as saving, nothing written, no password – it changes nothing.
    // The agent checks again on the real save.
    if (action === 'check') return d.stillHas(u.id) ? { status: 200, json: { ok: true } } : bad(t('err.api.notAllowed'), undefined, 403);
    const label = b.isNew ? 'Site added' : 'Site changed';
    const refused = gate(u, b, label, v.site.id, d);
    if (refused) return refused;
    const r = await call<{ changed: boolean; site: Site; state: unknown }>(d.agent, 'POST', AGENT.save, { site: wire(v.site), isNew: b.isNew, by }, t);
    d.audit(by, label, v.site.id, null, r.ok, r.ok ? (r.data.changed ? v.site.domains.join(' ') : 'unchanged') : r.json.error);
    return r.ok ? { status: 200, json: { ok: true, changed: r.data.changed, site: r.data.site, state: r.data.state } } : failed(r);
  }

  if (!id) return bad(t('siteErr.id'), 'id');

  if (action === 'delete') {
    // a login address that sites still need stays (the agent refuses it too)
    const list = await call<SitesReport>(d.agent, 'GET', AGENT.sites, undefined, t);
    if (!d.dashboard) {
      if (!list.ok) return failed(list);
      if (list.data.sites.find((s) => s.id === id)?.kind === 'dashboard') return bad(t('siteErr.dashElsewhere'), undefined, 403);
    }
    const broken = list.ok ? loginBroken(list.data.sites, list.data.sites.filter((s) => s.id !== id), id) : null;
    if (list.ok && broken) return bad(t('siteErr.loginNeeded', { sites: siteNames(list.data.sites, broken.sites) }), undefined, 409);
    const refused = gate(u, b, 'Site deleted', id, d);
    if (refused) return refused;
    const r = await call<{ deleted: boolean }>(d.agent, 'POST', AGENT.delete, { id, by }, t);
    d.audit(by, 'Site deleted', id, null, r.ok, r.ok ? null : r.json.error);
    return r.ok ? { status: 200, json: { ok: true, deleted: r.data.deleted } } : failed(r);
  }

  if (action === 'cert') {
    if (b.staging !== undefined && typeof b.staging !== 'boolean') return bad(t('siteErr.setting'), 'staging');
    const staging = b.staging === true;
    const label = staging ? 'Certificate requested (staging)' : 'Certificate requested';
    const refused = gate(u, b, label, id, d);
    if (refused) return refused;
    const r = await call<{ job: unknown }>(d.agent, 'POST', AGENT.cert, { id, staging, by }, t);
    d.audit(by, label, id, null, r.ok, r.ok ? null : r.json.error);
    return r.ok ? { status: 200, json: { ok: true, job: r.data.job } } : failed(r);
  }

  if (action === 'wafException') {
    // one false positive taken out from the firewall page: the site as it is saved plus one exception. The rules are
    // those of every site change (validateSite: rule, path, target, duplicates, at most 30) and the agent checks again.
    const str = (v: unknown, max: number) => (typeof v === 'string' && v.length <= max ? v : null);
    const rule = str(b.rule, 10), path = str(b.path, 200);
    if (rule === null || path === null) return bad(t('siteErr.wafException'), 'wafExceptions');
    if (b.target !== undefined && b.target !== null && str(b.target, 120) === null) return bad(t('siteErr.wafExceptionTarget'), 'wafExceptions');
    const list = await call<SitesReport>(d.agent, 'GET', AGENT.sites, undefined, t);
    if (!list.ok) return failed(list);
    const cur = list.data.sites.find((s) => s.id === id);
    if (!cur) return bad(t('siteErr.unknownSite'), 'id', 404);
    if (!d.dashboard && cur.kind === 'dashboard') return bad(t('siteErr.dashElsewhere'), undefined, 403);
    if (cur.waf === 'off') return bad(t('siteErr.wafExceptionOff'), 'wafExceptions');
    // the rule's message is for display only: one line, control characters and overlong text dropped rather than refused
    const msg = typeof b.msg === 'string' ? b.msg.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, ' ').trim().slice(0, 200) || null : null;
    const added: WafException = { rule, path, target: (b.target as string | null | undefined) ?? null, msg, by, at: (d.now ?? (() => new Date()))().toISOString() };
    const next = cleanSite({ ...cur, wafExceptions: [...(cur.wafExceptions ?? []), added] });
    const v = validateSite(next, list.data.sites.filter((s) => s.id !== id), d.ctx ?? {});
    if (!v.ok) return bad(siteMessage(v.message, t), v.field);
    const detail = `${rule} ${path}${added.target ? ` ${added.target}` : ''}`;
    const refused = gate(u, b, 'WAF exception added', id, d);
    if (refused) return refused;
    const r = await call<{ changed: boolean; site: Site; state: unknown }>(d.agent, 'POST', AGENT.save, { site: wire(v.site), isNew: false, by }, t);
    d.audit(by, 'WAF exception added', id, null, r.ok, r.ok ? detail : r.json.error);
    return r.ok ? { status: 200, json: { ok: true, changed: r.data.changed } } : failed(r);
  }

  if (action === 'ingestFiles') {
    const input = Object.fromEntries(PEM_FIELDS.map((k) => [k, b[k]]));
    let files, daysLeft: number | null;
    try { ({ files, serverDaysLeft: daysLeft } = checkIngestFiles(input)); } catch (e) {
      if (e instanceof PemError) return bad(t(e.key), e.field);
      throw e;
    }
    const names = Object.keys(files).join(' ');
    const refused = gate(u, b, 'Ingest files uploaded', id, d);
    if (refused) return refused;
    const r = await call<{ changed: boolean; state: unknown }>(d.agent, 'POST', AGENT.ingestFiles, { id, ...files, by }, t);
    d.audit(by, 'Ingest files uploaded', id, null, r.ok, r.ok ? names : r.json.error);
    if (!r.ok) return failed(r);
    // accepted, but about to run out: say so (an expired certificate is refused in checkIngestFiles)
    const warning = daysLeft !== null && daysLeft < WARN_DAYS ? t('ingest.warnExpiring', { n: daysLeft }) : null;
    return { status: 200, json: { ok: true, changed: r.data.changed, state: r.data.state, ...(warning ? { warning } : {}) } };
  }

  if (action === 'ingestToken') {
    // "generate": made here and shown once in the answer (the monitor keeps no copy); "paste": the person's own token
    let token: string;
    if (b.mode === 'generate') token = newIngestToken();
    else if (b.mode === 'paste' && isIngestToken(b.token)) token = b.token;
    else return bad(t('siteErr.token'), 'token');
    const refused = gate(u, b, 'Ingest token set', id, d);
    if (refused) return refused;
    const r = await call<{ changed: boolean; state: unknown }>(d.agent, 'POST', AGENT.ingestToken, { id, token, by }, t);
    d.audit(by, 'Ingest token set', id, null, r.ok, r.ok ? (b.mode === 'generate' ? 'generated' : 'pasted') : r.json.error);
    if (!r.ok) return failed(r);
    return { status: 200, json: { ok: true, changed: r.data.changed, state: r.data.state, ...(b.mode === 'generate' ? { token } : {}) } };
  }

  // ingestAdopt
  const refused = gate(u, b, 'Ingest files adopted', id, d);
  if (refused) return refused;
  const r = await call<{ changed: boolean; state: unknown }>(d.agent, 'POST', AGENT.ingestAdopt, { id, by }, t);
  d.audit(by, 'Ingest files adopted', id, null, r.ok, r.ok ? null : r.json.error);
  return r.ok ? { status: 200, json: { ok: true, changed: r.data.changed, state: r.data.state } } : failed(r);
}

// ── System (admin) ────────────────────────────────────────────

export function runSystemAction(b: Record<string, unknown>, u: Actor, d: SystemDeps): Promise<Result> {
  const action = typeof b.action === 'string' ? b.action : '';
  if (!(SYSTEM_ACTIONS as readonly string[]).includes(action)) return Promise.resolve(bad(d.t('err.api.unknownAction')));
  return serial(() => systemAction(action as (typeof SYSTEM_ACTIONS)[number], b, u, d));
}

/** stack values from the browser: known keys, string (or null = drop the pending value), at most 30 */
function stackInput(v: unknown): { ok: true; values: Record<string, string | null> } | { ok: false; field: string } {
  if (!v || typeof v !== 'object' || Array.isArray(v)) return { ok: false, field: 'stack' };
  const e = Object.entries(v as Record<string, unknown>);
  if (!e.length || e.length > 30) return { ok: false, field: 'stack' };
  for (const [k, x] of e) {
    if (!isStackKey(k)) return { ok: false, field: k.replace(/[^A-Z0-9_]/g, '').slice(0, 40) || 'stack' };
    if (x !== null && (typeof x !== 'string' || x.length > 1500)) return { ok: false, field: k };
  }
  return { ok: true, values: v as Record<string, string | null> };
}

const plainCurrent = (r: StackReport) => Object.fromEntries(
  Object.entries({ ...r.current, ...r.pending }).filter(([, v]) => typeof v === 'string')) as Record<string, string>;

async function systemAction(action: (typeof SYSTEM_ACTIONS)[number], b: Record<string, unknown>, u: Actor, d: SystemDeps): Promise<Result> {
  const { t } = d;
  const by = u.email;
  const admin = (): Result | null => {
    try { d.requireActiveAdmin(u.id); return null; } catch { return bad(t('err.api.notAllowed'), undefined, 403); }
  };

  if (action === 'monitor') {
    let update;
    try { update = checkMonitorUpdate(b.values); } catch (e) {
      if (e instanceof MonitorSettingsError) return bad(t(e.field === 'vpnPrefixes' ? 'sys.err.vpn' : e.field === 'homeCountry' ? 'sys.err.home' : e.field === 'ownAddresses' ? 'sys.err.own' : 'sys.err.days'), e.field);
      throw e;
    }
    if (!Object.keys(update).length) return bad(t('siteErr.nothing'), 'monitor');
    const refused = stepUp(u, b, 'Monitor settings changed', null, d);
    if (refused) return refused;
    let changed: boolean;
    try { changed = d.saveMonitor(u.id, update); } catch {
      d.audit(by, 'Monitor settings changed', null, null, false, 'not_admin');
      return bad(t('err.api.notAllowed'), undefined, 403);
    }
    d.audit(by, 'Monitor settings changed', null, null, true, Object.keys(update).join(' '));
    return { status: 200, json: { ok: true, changed } };
  }

  if (action === 'acme') {
    const out: { email?: string | null; alias?: string | null } = {};
    for (const k of ['email', 'alias'] as const) {
      const v = b[k];
      if (v === undefined) continue;
      if (v === null || v === '') { out[k] = null; continue; }
      if (k === 'email' && !emailOk(v)) return bad(t('siteErr.email'), 'email');
      if (k === 'alias' && (typeof v !== 'string' || normHost(v) !== v)) return bad(t('siteErr.alias'), 'alias');
      out[k] = v as string;
    }
    if (!Object.keys(out).length) return bad(t('siteErr.nothing'), 'acme');
    const refused = stepUp(u, b, 'Certificate settings changed', null, d) ?? admin();
    if (refused) return refused;
    const r = await call<Record<string, unknown>>(d.agent, 'POST', AGENT.acme, { ...out, by }, t);
    d.audit(by, 'Certificate settings changed', null, null, r.ok, r.ok ? Object.keys(out).join(' ') : r.json.error);
    return r.ok ? { status: 200, json: { ok: true } } : failed(r);
  }

  if (action === 'dns' || action === 'dnsRemove') {
    const provider = b.provider;
    if (!isDnsId(provider) || (action === 'dnsRemove' && provider === 'desec')) return bad(t('dns.err.provider'), 'provider');
    const out: { provider: string; alias?: string | null; access?: Record<string, string> } = { provider };
    if (action === 'dns' && provider !== 'desec') {
      if (b.alias !== undefined) {
        if (b.alias && (typeof b.alias !== 'string' || normHost(b.alias) !== b.alias)) return bad(t('siteErr.alias'), 'alias');
        out.alias = (b.alias as string) || null;
      }
      if (b.access !== undefined) {
        const c = checkDnsAccess(provider, b.access);
        if (!c.ok) return bad(t(`dns.err.${c.error}`), c.field);
        out.access = c.access;
      }
    }
    // names only: neither the action log nor an error holds a value of the access
    const label = action === 'dns' ? 'DNS provider for certificates saved' : 'DNS provider access removed';
    const refused = stepUp(u, b, label, provider, d) ?? admin();
    if (refused) return refused;
    const r = await call<Record<string, unknown>>(d.agent, 'POST', action === 'dns' ? AGENT.dns : AGENT.dnsRemove, { ...out, by }, t);
    d.audit(by, label, provider, null, r.ok, r.ok ? [...(out.alias !== undefined ? ['alias'] : []), ...Object.keys(out.access ?? {})].join(' ') || null : r.json.error);
    return r.ok ? { status: 200, json: { ok: true } } : failed(r);
  }

  if (action === 'logs') {
    const c = checkLogPolicy(b.policy);
    if (!c.ok) {
      const lim = c.field === 'logs' ? null : LOG_LIMITS[c.field];
      return bad(lim ? t(c.field === 'maxMB' ? 'logs.err.maxMB' : 'logs.err.keep', { min: lim[0], max: lim[1] }) : t('siteErr.nothing'), c.field);
    }
    const refused = stepUp(u, b, 'Log rotation changed', null, d) ?? admin();
    if (refused) return refused;
    const r = await call<Record<string, unknown>>(d.agent, 'POST', AGENT.logsPolicy, { policy: c.policy, by }, t);
    d.audit(by, 'Log rotation changed', null, null, r.ok, r.ok ? `${c.policy.maxMB} MB, ${c.policy.keep}` : r.json.error);
    return r.ok ? { status: 200, json: { ok: true } } : failed(r);
  }

  if (action === 'logsRotate' || action === 'logsPurge') {
    const label = action === 'logsRotate' ? 'Logs rotated' : 'Old log copies deleted';
    const refused = stepUp(u, b, label, null, d) ?? admin();
    if (refused) return refused;
    const r = await call<{ files?: unknown }>(d.agent, 'POST', action === 'logsRotate' ? AGENT.logsRotate : AGENT.logsPurge, { by }, t);
    const files = r.ok && Array.isArray(r.data.files) ? r.data.files.filter((x): x is string => typeof x === 'string').slice(0, 200) : [];
    d.audit(by, label, null, null, r.ok, r.ok ? (files.join(', ').slice(0, 500) || null) : r.json.error);
    return r.ok ? { status: 200, json: { ok: true, files } } : failed(r);
  }

  if (action === 'localNets') {
    // null = back to what counts without a list
    let nets: LocalNet[] | null = null;
    if (b.reset !== true) {
      try { nets = checkLocalNets(b.nets); } catch (e) {
        if (!(e instanceof LocalNetsError)) throw e;
        return bad(e.problem === 'name' ? t('nets.err.name', { n: NET_NAME_MAX }) : e.problem === 'count' ? t('nets.err.count', { n: MAX_LOCAL_NETS }) : t(`nets.err.${e.problem}`), e.field);
      }
    }
    const label = nets ? 'Local networks saved' : 'Local networks reset';
    const refused = stepUp(u, b, label, null, d) ?? admin();
    if (refused) return refused;
    // what changed, for the action log; an answer that fails says so when it writes
    const was = nets ? await call<LocalNetsReport>(d.agent, 'GET', AGENT.localNets, undefined, t) : null;
    const r = await call<{ changed: boolean }>(d.agent, 'POST', AGENT.localNets, nets ? { nets, by } : { reset: true, by }, t);
    // the default is what .env says: VPN prefixes saved by an earlier version have no field any more to change them
    if (!nets && r.ok) { try { d.saveMonitor(u.id, { vpnPrefixes: null }); } catch { /* the list is gone all the same */ } }
    const detail = nets ? netsDiff(was?.ok && Array.isArray(was.data.nets) ? was.data.nets : [], nets) || null : null;
    d.audit(by, label, null, null, r.ok, r.ok ? detail : r.json.error);
    return r.ok ? { status: 200, json: { ok: true, changed: r.data.changed } } : failed(r);
  }

  if (action === 'stackDiscard') {
    const refused = stepUp(u, b, 'Pending stack settings discarded', null, d) ?? admin();
    if (refused) return refused;
    const r = await call<{ changed: boolean }>(d.agent, 'POST', AGENT.stackDiscard, { by }, t);
    d.audit(by, 'Pending stack settings discarded', null, null, r.ok, r.ok ? null : r.json.error);
    return r.ok ? { status: 200, json: { ok: true, changed: r.data.changed } } : failed(r);
  }

  // stack
  const input = stackInput(b.values);
  if (!input.ok) return bad(t(input.field === 'stack' ? 'siteErr.nothing' : 'sysErr.value'), input.field);
  const vals = input.values;
  const set = Object.fromEntries(Object.entries(vals).filter(([, v]) => v !== null)) as Record<string, string>;
  if (Object.keys(set).length) {
    const cur = await call<StackReport>(d.agent, 'GET', AGENT.stack, undefined, t);
    if (!cur.ok) return failed(cur);
    const other = (Object.keys(set) as StackKey[]).find((k) => !stackKeyFits(k, !!cur.data.hosted));
    if (other) return bad(t('sysErr.otherMode'), other);
    const v = validateStack(set, plainCurrent(cur.data));
    if (!v.ok) return bad(siteMessage(v.message, t), v.field);
    // shared macvlan network: the dashboard's interface, subnet and gateway follow the edge (the agent checks too)
    if (cur.data.sharedNetwork) {
      const merged = { ...plainCurrent(cur.data), ...set };
      for (const p of ['PARENT', 'SUBNET', 'GATEWAY'] as const) {
        const k = `MONITOR_${p}`;
        if (Object.hasOwn(set, k) && set[k] !== merged[`LAN_${p}`]) return bad(t('sysErr.sharedNet'), k);
      }
    }
  }
  const keys = Object.keys(vals).join(' ');
  const refused = stepUp(u, b, 'Stack settings saved', keys, d) ?? admin();
  if (refused) return refused;
  const r = await call<{ changed: boolean; pending: unknown }>(d.agent, 'POST', AGENT.stack, { values: vals, by }, t);
  // keys only – values (and the deSEC token) never go into the audit log
  d.audit(by, 'Stack settings saved', keys, null, r.ok, r.ok ? null : r.json.error);
  return r.ok ? { status: 200, json: { ok: true, changed: r.data.changed, pending: r.data.pending } } : failed(r);
}
