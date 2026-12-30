// What Settings › Backup › "Export and import settings" covers, one entry per area. A new setting belongs here:
//  - a new field of something listed below (a site, the ban rules, a notification channel …) comes along by itself;
//  - a new setting: add it to `read`, `write` (and `check`) of the area it belongs to, or add an area to SECTIONS;
//  - a password, token or key: never in `read`. Name it in `left`, so the import says what to enter by hand, and give its
//    value in `secrets` (for the encrypted file only); `write` gets the ones this server does not have yet;
//  - not a setting (state, a cache) or left out on purpose: NOT_EXPORTED, with the reason.
// test/transfer.test.ts fails for a key of the settings table or a POST route of the control agent that is in neither.
//
// `read` gives the settings as they are in the file; the same form is compared and merged on import. `write` gets what
// changed and goes through the same functions as the pages where there is one (rules, permission, action log); the agent
// checks everything again. Nothing is ever deleted by an import. Everything from outside comes in through `X` (tests).
import type { DatabaseSync } from 'node:sqlite';
import type { TKey, Vars } from './i18n/index.ts';
import { AdminRuleError } from './admin-rules.ts';
import { runAccess } from './access-run.ts';
import { cleanEntries, normalizeCidr, validateEntry, validateList, type AllowEntry } from './allowlist.ts';
import { checkLoginSettings, LOGIN_AGENT, parseLogin } from './app-login.ts';
import { bpMessage } from './ban-path-messages.ts';
import { BanPathError, checkBanPath, checkBanPaths, type BanPathRule, type BanPathSet } from './ban-paths.ts';
import { BP_AGENT, readBanPaths } from './ban-paths-run.ts';
import { parseNet } from './cidr.ts';
import { checkDetect, DetectError } from './detect.ts';
import type { DetectSet, Tripwire } from './detect-limits.ts';
import { detectMessage } from './detect-messages.ts';
import { DT_AGENT, readDetect } from './detect-run.ts';
import { DNS_PROVIDERS, isDnsId } from './dns-providers.ts';
import { emailOk } from './email.ts';
import { checkConfig, type FailoverConfig } from './failover.ts';
import { failoverToken, hasFailoverToken, readFailoverConfig, saveFailover } from './failover-store.ts';
import { checkForward, type ForwardConfig } from './forward.ts';
import { readForward } from './forward-store.ts';
import { checkFront, FRONT_DEFAULT, FrontError, frontMessage, type FrontSet } from './front.ts';
import { readFront, runFrontSave } from './front-run.ts';
import { validateGeoPolicy, type GeoPolicy } from './geo-policy.ts';
import { readInviteSettings, saveInviteSettings, smtpForSending } from './invite-settings.ts';
import { checkLocalNets, LocalNetsError, MAX_LOCAL_NETS, NET_NAME_MAX, toNet, type LocalNet, type LocalNetsReport } from './local-nets.ts';
import { loginCountryOn, saveLoginCountry } from './login-country.ts';
import { checkLogPolicy, LOG_LIMITS, type LogPolicy } from './logs.ts';
import type { Delivery, SmtpSettings } from './mail.ts';
import { KeyedError, tm } from './messages.ts';
import { checkMonitorUpdate, MONITOR_KEYS, MonitorSettingsError, readMonitorSettingsFrom, type MonitorField, type MonitorSettings } from './monitor-settings.ts';
import { channelSecret, checkChannel, MAX_CHANNELS, readConfig, saveConfig, type Channel, type Thresholds } from './notify/config.ts';
import { setPasskeyRule } from './passkey-rule.ts';
import { roleNameProblem, rolePermissionsProblem, type Permission } from './permissions.ts';
import { PolicyError, validatePolicy, type BanPolicy } from './policy.ts';
import { checkProtect, ProtectError, protectMessage } from './protect.ts';
import { PROTECT_DEFAULT, type ProtectSet } from './protect-limits.ts';
import { readProtect, runProtectOp } from './protect-run.ts';
import { createRole, listRoles, RoleError, updateRole } from './roles.ts';
import { siteMessage } from './site-messages.ts';
import { AGENT, call, type AcmeReport, type AgentFn, type SitesReport, type StackReport } from './sites-client.ts';
import { isStackKey, normHost, STACK_KEYS, validateSite, validateStack, type Site, type SiteCtx, type StackKey } from './sites.ts';
import { runSitesAction, runSystemAction, type Actor, type Result, type SitesDeps, type SystemDeps } from './sites-run.ts';
import { stackKeyFits } from './stack-mode.ts';
import { parseStepUpSkip, STEPUP_AREAS, STEPUP_KEY, stepUpSkipFrom, type StepUpArea } from './stepup.ts';
import { checkUrl } from './threat-download.ts';
import { INTERVALS } from './threat-presets.ts';
import { isObj, same, secretUrl, type Left, type ListRules, type Obj, type Secret } from './transfer.ts';
import { uaMessage } from './ua-messages.ts';
import { checkUaRule, checkUaRules, UaRuleError, type UaRule, type UaRuleSet } from './ua-rules.ts';
import { readUaRules, UA_AGENT } from './ua-rules-run.ts';
import type { UpdateStatus } from './updates.ts';
import { saveVulnCheck, vulnCheckOn } from './vulns-store.ts';
import { parseWafAuto } from './waf-auto.ts';

/** what the control agent holds and gives out only after a release on the server (POST /secrets/read) */
export interface Vault { dns: { provider: string; access: Record<string, string> | null }; desecToken: string | null; ingest: Record<string, { token: string; files: Record<string, string> }> }
/** what the sections need from the running dashboard (lib/transfer-server.ts) */
export interface X {
  agent: AgentFn; d: DatabaseSync; u: Actor;
  /** null: not released, or an agent from before this function */
  vault: () => Promise<Vault | null>;
  t: (key: TKey, vars?: Vars) => string;
  now: () => Date;
  audit: SitesDeps['audit'];
  /** still an active admin – read fresh right before every write */
  stillAdmin: (userId: number) => boolean;
  requireActiveAdmin: (userId: number) => void;
  siteCtx: SiteCtx;
  saveMonitor: SystemDeps['saveMonitor'];
  saveStepUp: (skip: StepUpArea[]) => void;
  banPolicy: () => BanPolicy;
  /** the country filter that counts now; null = not known */
  geo: () => GeoPolicy | null;
  /** ban paths a site needs, each with the reason as a sentence */
  neededPaths: (paths: readonly string[]) => Promise<ReadonlyMap<string, string>>;
  passkeys: { available: boolean; viaPasskey: boolean };
  /** the app sign-in action (lib/app-login-run.ts), without the password */
  appLogin: (b: Obj) => Promise<Result>;
  saveForward: (c: ForwardConfig) => void;
  /** after a change: the text of a problem, or null */
  after: { threat: () => Promise<string | null>; mail: () => Promise<string | null>; failover: () => void; signIns: () => void; updates: () => void };
}

/** a sentence for the person; ends a section (from read, check, write) or skips one entry (from accept) */
export class Stop extends Error {}

type Accept = (list: string, item: unknown, before: unknown, sofar: unknown[]) => unknown;
export interface Section<T = Obj> {
  id: string;
  label: TKey;
  /** belongs to this one server (addresses, its line): not ticked by itself on import */
  own?: true;
  /** what still has to be done on the server after a change */
  then?: TKey;
  /** the action log gets the number of changes only: the names are secret */
  quiet?: true;
  /** `write` replaces a whole list at the agent: one at a time with the pages that change it (the others queue themselves) */
  queue?: true;
  /** keys of the settings table and POST routes of the agent it covers (test/transfer.test.ts) */
  keys?: readonly string[];
  routes?: readonly string[];
  /** lists that are merged entry by entry; every other list is one value and is replaced */
  lists?: ListRules;
  read: (x: X) => Promise<T>;
  /** what is set here and not in the file */
  left?: (x: X) => Promise<Left[]>;
  /** the values of what `left` names, as far as they can be read */
  secrets?: (x: X, vault: Vault | null) => Promise<Secret[]>;
  /** checks one entry of a list; may read what it needs first */
  accept?: (x: X, file: T, cur: T) => Promise<Accept> | Accept;
  /** checks the merged settings as a whole and brings them into the usual form */
  check?: (next: T, cur: T, x: X) => T | Promise<T>;
  /** stores what changed; returns the problems, each as a sentence */
  write: (next: T, cur: T, x: X, fill: readonly Secret[]) => Promise<string[]>;
}
/** keeps the type inside one section, the registry holds them all */
const section = <T extends object>(s: Section<T>): Section => s as unknown as Section;

/** any error of the checks as a sentence in the person's language; null = unexpected */
export function reasonOf(e: unknown, t: X['t']): string | null {
  if (e instanceof Stop || e instanceof PolicyError) return e.message;
  if (e instanceof KeyedError) return t(e.key, e.vars);
  if (e instanceof RoleError) return tm(t, e.text);
  if (e instanceof AdminRuleError) return t('err.api.notAllowed');
  if (e instanceof UaRuleError) return uaMessage(e.message, t);
  if (e instanceof BanPathError) return bpMessage(e.message, t);
  if (e instanceof DetectError) return detectMessage(e.message, t);
  if (e instanceof ProtectError) return protectMessage(e.message, t);
  if (e instanceof FrontError) return frontMessage(e.message, t);
  if (e instanceof LocalNetsError) return e.problem === 'name' ? t('nets.err.name', { n: NET_NAME_MAX }) : e.problem === 'count' ? t('nets.err.count', { n: MAX_LOCAL_NETS }) : t(`nets.err.${e.problem}`);
  if (e instanceof MonitorSettingsError) return t(e.field === 'vpnPrefixes' ? 'sys.err.vpn' : e.field === 'homeCountry' ? 'sys.err.home' : e.field === 'ownAddresses' ? 'sys.err.own' : 'sys.err.days');
  return null;
}

// ── helpers ──
const lower = (field: string) => (v: unknown) => (isObj(v) && typeof v[field] === 'string' ? (v[field] as string).toLowerCase() : '');
const text = (field: string) => (v: unknown) => (isObj(v) && typeof v[field] === 'string' ? v[field] as string : '');
const iso = (x: X) => x.now().toISOString().replace(/\.\d{3}Z$/, 'Z');
const invalid = (x: X) => new Stop(x.t('tr.err.value'));
const bool = (v: unknown, x: X): boolean => { if (typeof v !== 'boolean') throw invalid(x); return v; };

async function ask<T>(x: X, ep: { path: string; ms: number }): Promise<T> {
  const r = await call<T>(x.agent, 'GET', ep, undefined, x.t);
  // 404: an agent from before this setting
  if (!r.ok) throw new Stop(r.status === 404 ? x.t('tr.err.old') : r.json.error);
  return r.data;
}
async function post(x: X, path: string, body: Obj, ms = 120000): Promise<string[]> {
  const r = await call(x.agent, 'POST', { path, ms }, body, x.t);
  return r.ok ? [] : [r.json.error];
}
/** an answer of the functions behind the pages → problems */
const problems = (r: Result): string[] => (r.status === 200 ? [] : [String(r.json.error ?? '')]);
function there<T extends object>(v: T | 'unavailable' | 'broken', x: X): T {
  if (typeof v === 'string') throw new Stop(x.t('tr.err.unreadable'));
  return v;
}
const runDeps = (x: X): SitesDeps & SystemDeps => ({
  // the password was asked for the import as a whole (lib/transfer-run.ts)
  agent: x.agent, passwordOk: () => true, audit: x.audit, t: x.t, ctx: x.siteCtx, now: x.now, stillHas: x.stillAdmin,
  requireActiveAdmin: x.requireActiveAdmin, saveMonitor: x.saveMonitor,
});
const opDeps = (x: X) => ({ agent: x.agent, passwordOk: () => true, audit: x.audit, now: x.now, stillHas: x.stillAdmin, t: x.t });
const system = async (x: X, b: Obj) => problems(await runSystemAction({ ...b, password: '' }, x.u, runDeps(x)));
const dbGet = (x: X) => (key: string) => (x.d.prepare('SELECT value FROM settings WHERE key = ?').get(key) as { value: string } | undefined)?.value ?? null;

/** who added a rule and when: not in the file; what stays keeps it, what is new or changed gets the person who imports */
function signed<R extends { by: string | null; at: string | null }>(next: Omit<R, 'by' | 'at'>[], raw: readonly R[], key: (r: unknown) => string, x: X): R[] {
  return next.map((n) => {
    const old = raw.find((r) => key(r) === key(n));
    const { by, at, ...rest } = old ?? { by: null, at: null };
    return { ...n, ...(old && same(rest, n) ? { by, at } : { by: x.u.email, at: iso(x) }) } as R;
  });
}
const unsigned = <R extends { by: string | null; at: string | null }>({ by: _b, at: _a, ...r }: R): Omit<R, 'by' | 'at'> => r;

// ── sites ──
/** a site as in the file: without dates, names of people and what the agent only reports */
function siteOut(s: Site): Obj {
  const { updated: _u, updatedBy: _b, ...r } = s;
  const ingest = r.ingest ? (({ tokenSet: _t, ...i }) => i)(r.ingest) : null;
  return { ...r, ingest, wafExceptions: (r.wafExceptions ?? []).map((e) => ({ ...e, by: null, at: null })) };
}
/** sites with every field filled in: one saved by an older version lacks the newer ones and would look different in every file */
function sitesOut(all: Site[], dashboard: boolean, x: X): Obj[] {
  return all.filter((s) => (s.kind === 'dashboard') === dashboard).map((s) => {
    const v = validateSite(s, all.filter((o) => o !== s), x.siteCtx);
    return siteOut(v.ok ? v.site : s);
  }).sort((a, b) => siteOrder(a) - siteOrder(b));
}
function checkSiteItem(item: unknown, others: unknown[], x: X): Obj {
  const v = validateSite(item, others as Site[], x.siteCtx);
  if (!v.ok) throw new Stop(siteMessage(v.message, x.t));
  return siteOut(v.site);
}
async function saveSite(site: Obj, before: Site | undefined, x: X): Promise<string[]> {
  const wafExceptions = (site.wafExceptions as Site['wafExceptions']).map((e) => {
    const old = before?.wafExceptions?.find((o) => o.rule === e.rule && o.path === e.path && o.target === e.target);
    return old ?? { ...e, by: x.u.email, at: iso(x) };
  });
  const b = { action: 'save', site: { ...site, wafExceptions }, isNew: !before, password: '' };
  return problems(site.kind === 'dashboard' ? await runAccess(b, x.u, runDeps(x)) : await runSitesAction(b, x.u, runDeps(x)));
}
const siteLeft = (r: SitesReport, which: (s: Site) => boolean): Left[] => r.sites.filter(which).flatMap((s) => {
  const st = r.state?.[s.id], name = s.domains[0] ?? s.id;
  return [...(s.cert === 'own' && st?.ownCert ? [{ kind: 'siteCert' as const, id: s.id, name }] : []), ...(s.ingest && st?.ingest?.token ? [{ kind: 'ingest' as const, id: s.id, name }] : [])];
});
/** login addresses first: a protected site needs one */
const siteOrder = (s: Obj) => (s.kind === 'login' ? 0 : s.login ? 2 : 1);

const siteSecrets = async (x: X, vault: Vault | null, which: (s: Site) => boolean): Promise<Secret[]> => (vault ? siteLeft(await ask<SitesReport>(x, AGENT.sites), which)
  .flatMap((l) => (l.kind === 'ingest' && Object.hasOwn(vault.ingest, l.id) ? [{ ...l, value: vault.ingest[l.id] as unknown as Obj }] : [])) : []);
/** certificate files and token of a webhook receiver, through the same checks as on the page of the site */
async function fillIngest(f: Secret, x: X): Promise<string[]> {
  const run = async (b: Obj) => problems(await runSitesAction({ ...b, id: f.id, password: '' }, x.u, runDeps(x)));
  const files = isObj(f.value.files) ? f.value.files : {};
  return [...(Object.keys(files).length ? await run({ ...files, action: 'ingestFiles' }) : []), ...await run({ action: 'ingestToken', mode: 'paste', token: f.value.token })].map((e) => `${f.name}: ${e}`);
}

const provider = (id: string) => (isDnsId(id) ? DNS_PROVIDERS[id].name : id);
/** values of the stack that may be in the file: no secrets, nothing that has a page of its own */
const stackKeys = (hosted: boolean) => (Object.keys(STACK_KEYS) as StackKey[]).filter((k) => !STACK_KEYS[k].secret && k !== 'COMPOSE_PROFILES' && stackKeyFits(k, hosted));

type AllowOut = Pick<AllowEntry, 'cidr' | 'note' | 'expires' | 'f2b' | 'rate' | 'bans' | 'geo' | 'waf'>;
const allowOut = ({ cidr, note, expires, f2b, rate, bans, geo, waf }: AllowEntry): AllowOut => ({ cidr, note, expires, f2b, rate, bans, geo, waf });

/** a channel as in the file and as the checks give it back: without the marks for stored secrets */
function channelOut(c: Channel): Obj {
  const { webhook: w, ntfy: n, ...r } = c;
  return { ...r, ...(w ? { webhook: { url: w.url, headerName: w.headerName } } : {}), ...(n ? { ntfy: { url: n.url, topic: n.topic } } : {}) };
}
/** a stored secret belongs to its destination (lib/notify/config.ts, lib/invite-settings.ts): with another one it is another secret */
const placeOf = (...parts: unknown[]) => parts.map((p) => p ?? '').join(' ').slice(0, 200);
const channelAt = (c: { id?: unknown; webhook?: unknown; ntfy?: unknown }) => { const at = (isObj(c.webhook) ? c.webhook : isObj(c.ntfy) ? c.ntfy : {}) as Obj; return placeOf(c.id, at.headerName, at.topic, at.url); };
const smtpAt = (s: Omit<SmtpSettings, 'hasPassword'>) => placeOf(s.host, s.port, s.security, s.user);
interface ThreatRow { id: number; name: string; url: string; interval_h: number; enabled: number }
const threatRows = (x: X) => x.d.prepare('SELECT id, name, url, interval_h, enabled FROM threat_lists ORDER BY name').all() as unknown as ThreatRow[];
function threatList(l: Obj, x: X): { name: string; url: string; hours: number; enabled: boolean } {
  const { name, url, hours, enabled } = l;
  if (typeof name !== 'string' || !name.trim() || name.length > 80) throw new Stop(x.t('err.threat.name'));
  if (!INTERVALS.includes(hours as number)) throw new Stop(x.t('err.threat.interval'));
  return { name: name.trim(), url: checkUrl(typeof url === 'string' ? url : '').href, hours: hours as number, enabled: bool(enabled, x) };
}
const plainLines = (s: string | null) => (s ?? '').split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
const putSetting = (x: X, key: string, value: string) =>
  x.d.prepare('INSERT INTO settings(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value').run(key, value);

type SmtpOut = Omit<SmtpSettings, 'hasPassword'>;
interface RoleOut { name: string; permissions: Permission[]; passkeyOnly: boolean }

/** in the order in which they are imported: what others build on comes first */
export const SECTIONS: readonly Section[] = [
  section<{ values: Record<string, string> }>({
    id: 'stack', label: 'tr.s.stack', own: true, then: 'tr.then.apply', routes: ['/stack'],
    read: async (x) => {
      const r = await ask<StackReport>(x, AGENT.stack);
      const all: Partial<Record<StackKey, unknown>> = { ...r.current, ...r.pending };
      return { values: Object.fromEntries(stackKeys(!!r.hosted).map((k) => [k, typeof all[k] === 'string' ? all[k] as string : ''])) };
    },
    check: (next, cur, x) => {
      const set = changed(next.values, cur.values);
      // empty = nothing set there, not "remove it here"
      for (const [k, v] of Object.entries(set)) if (v === '' && isStackKey(k) && !STACK_KEYS[k].empty) { delete set[k]; next.values[k] = cur.values[k]; }
      if (!Object.keys(set).length) return next;
      const v = validateStack(set, cur.values);
      if (!v.ok) throw new Stop(`${v.field}: ${siteMessage(v.message, x.t)}`);
      return next;
    },
    write: (next, cur, x) => system(x, { action: 'stack', values: changed(next.values, cur.values) }),
  }),
  section<{ email: string | null; alias: string | null; provider: string; zone: string | null }>({
    id: 'certs', label: 'tr.s.certs', routes: ['/acme', '/acme/dns'],
    read: async (x) => {
      const a = await ask<AcmeReport>(x, AGENT.acme);
      const dns = a.dns ?? { provider: 'desec', alias: null };
      return { email: a.email, alias: a.alias, provider: dns.provider, zone: dns.provider === 'desec' ? null : dns.alias };
    },
    left: async (x) => {
      const [a, s] = await Promise.all([ask<AcmeReport>(x, AGENT.acme), ask<StackReport>(x, AGENT.stack)]);
      const token = { ...s.current, ...s.pending }.DESEC_TOKEN;
      return [...Object.entries(a.dns?.access ?? {}).filter(([, v]) => v?.set.length).map(([id]) => ({ kind: 'dnsAccess' as const, id, name: provider(id) })),
        ...(isObj(token) && token.set === true ? [{ kind: 'desecToken' as const, id: 'desec', name: 'deSEC' }] : [])];
    },
    secrets: async (_x, v) => [
      ...(v?.dns.access ? [{ kind: 'dnsAccess' as const, id: v.dns.provider, name: provider(v.dns.provider), value: v.dns.access }] : []),
      ...(v?.desecToken ? [{ kind: 'desecToken' as const, id: 'desec', name: 'deSEC', value: { token: v.desecToken } }] : [])],
    check: (n, _cur, x) => {
      if (n.email !== null && !emailOk(n.email)) throw new Stop(x.t('siteErr.email'));
      for (const v of [n.alias, n.zone]) if (v !== null && normHost(v) !== v) throw new Stop(x.t('siteErr.alias'));
      if (!isDnsId(n.provider)) throw new Stop(x.t('dns.err.provider'));
      return n.provider === 'desec' ? { ...n, zone: null } : n;
    },
    write: async (n, c, x, fill) => {
      const out: string[] = [];
      const token = fill.find((f) => f.kind === 'desecToken'), access = fill.find((f) => f.kind === 'dnsAccess' && f.id === n.provider)?.value;
      if (token) out.push(...await system(x, { action: 'stack', values: { DESEC_TOKEN: token.value.token } }));
      const { email, alias } = changed(n, c);
      if (email !== undefined || alias !== undefined) out.push(...await system(x, { action: 'acme', email, alias }));
      if (n.provider === c.provider && n.zone === c.zone && !access) return out;
      // without its access in the file the provider can only change once that was entered here
      if (n.provider !== 'desec' && !access && !(await ask<AcmeReport>(x, AGENT.acme)).dns?.access[n.provider as 'ionos']?.set.length) return [...out, x.t('tr.err.dnsFirst', { name: provider(n.provider) })];
      return [...out, ...await system(x, { action: 'dns', provider: n.provider, ...(n.provider === 'desec' ? {} : { alias: n.zone, ...(access ? { access } : {}) }) })];
    },
  }),
  section<Pick<MonitorSettings, MonitorField>>({
    id: 'monitor', label: 'tr.s.monitor', own: true, keys: Object.values(MONITOR_KEYS),
    read: async (x) => { const { stored: _s, ...r } = readMonitorSettingsFrom(dbGet(x)); return r; },
    check: (n) => { checkMonitorUpdate(n); return n; },
    write: (n, c, x) => system(x, { action: 'monitor', values: changed(n, c) }),
  }),
  section<{ nets: LocalNet[] | null }>({
    id: 'localNets', label: 'tr.s.localNets', own: true, routes: ['/local-nets'],
    lists: { nets: { key: (v) => (isObj(v) && typeof v.net === 'string' ? toNet(v.net)?.text ?? v.net : ''), name: text('net') } },
    read: async (x) => { const r = await ask<LocalNetsReport>(x, AGENT.localNets); return { nets: r.saved && !r.damaged ? r.nets : null }; },
    accept: () => (_l, item) => checkLocalNets([item])[0],
    check: (n) => (n.nets?.length ? { nets: checkLocalNets(n.nets) } : { nets: null }),
    write: (n, _c, x) => system(x, { action: 'localNets', nets: n.nets }),
  }),
  section<LogPolicy>({
    id: 'logs', label: 'tr.s.logs', routes: ['/logs/policy'],
    read: async (x) => (await ask<{ policy: LogPolicy }>(x, { path: '/logs', ms: 20000 })).policy,
    check: (n, _c, x) => {
      const r = checkLogPolicy(n);
      if (r.ok) return r.policy;
      const k = r.field === 'logs' ? 'maxMB' : r.field;
      throw new Stop(x.t(`logs.err.${k}`, { min: LOG_LIMITS[k][0], max: LOG_LIMITS[k][1] }));
    },
    write: (n, _c, x) => system(x, { action: 'logs', policy: n }),
  }),
  section<{ sites: Obj[] }>({
    id: 'sites', label: 'tr.s.sites', routes: ['/sites/save'],
    lists: { sites: { key: text('id'), name: (v) => (isObj(v) && Array.isArray(v.domains) && typeof v.domains[0] === 'string' ? v.domains[0] : text('id')(v)) } },
    read: async (x) => ({ sites: sitesOut((await ask<SitesReport>(x, AGENT.sites)).sites, false, x) }),
    left: async (x) => siteLeft(await ask<SitesReport>(x, AGENT.sites), (s) => s.kind !== 'dashboard'),
    secrets: (x, v) => siteSecrets(x, v, (s) => s.kind !== 'dashboard'),
    accept: async (x) => {
      const own = (await ask<SitesReport>(x, AGENT.sites)).sites.filter((s) => s.kind === 'dashboard');
      return (_l, item, before, sofar) => {
        if (isObj(item) && item.kind === 'dashboard') throw new Stop(x.t('siteErr.dashElsewhere'));
        if (isObj(before) && isObj(item) && before.kind !== item.kind) throw new Stop(x.t('tr.err.siteKind'));
        return checkSiteItem(item, [...own, ...sofar.filter((s) => s !== before)], x);
      };
    },
    write: async (n, c, x, fill) => {
      const raw = (await ask<SitesReport>(x, AGENT.sites)).sites;
      const out: string[] = [];
      for (const s of n.sites.filter((s) => !c.sites.some((o) => same(o, s))).sort((a, b) => siteOrder(a) - siteOrder(b))) {
        out.push(...(await saveSite(s, raw.find((r) => r.id === s.id), x)).map((e) => `${(s.domains as string[])[0] ?? s.id}: ${e}`));
      }
      if (fill.length) {
        const now = (await ask<SitesReport>(x, AGENT.sites)).sites;
        for (const f of fill) if (now.some((s) => s.id === f.id && s.ingest)) out.push(...await fillIngest(f, x));
      }
      return out;
    },
  }),
  section<{ site: Obj | null }>({
    id: 'access', label: 'tr.s.access', own: true,
    read: async (x) => ({ site: sitesOut((await ask<SitesReport>(x, AGENT.sites)).sites, true, x)[0] ?? null }),
    left: async (x) => siteLeft(await ask<SitesReport>(x, AGENT.sites), (s) => s.kind === 'dashboard'),
    check: async (n, c, x) => {
      if (!isObj(n.site)) return { site: c.site };
      if (n.site.kind !== 'dashboard') throw invalid(x);
      const others = (await ask<SitesReport>(x, AGENT.sites)).sites.filter((s) => s.kind !== 'dashboard');
      return { site: checkSiteItem({ ...n.site, id: c.site?.id ?? n.site.id }, others, x) };
    },
    write: async (n, _c, x) => (n.site ? saveSite(n.site, (await ask<SitesReport>(x, AGENT.sites)).sites.find((s) => s.kind === 'dashboard'), x) : []),
  }),
  section<{ on: boolean; expirationH: number; inactivityH: number }>({
    id: 'appLogin', label: 'tr.s.appLogin', then: 'tr.then.apply', routes: ['/login/on', '/login/settings'],
    read: async (x) => {
      const r = parseLogin(await ask<unknown>(x, LOGIN_AGENT.state));
      if (!r) throw new Stop(x.t('tr.err.unreadable'));
      return { on: r.wanted, expirationH: r.settings.expirationH, inactivityH: r.settings.inactivityH };
    },
    left: async (x) => { const n = parseLogin(await ask<unknown>(x, LOGIN_AGENT.state))?.people.length ?? 0; return n ? [{ kind: 'people', id: 'people', name: String(n) }] : []; },
    check: (n, _c, x) => {
      const r = checkLoginSettings({ ...n });
      if (!r.ok) throw new Stop(x.t(r.field === 'expirationH' ? 'appLogin.err.expiration' : 'appLogin.err.inactivity'));
      return { on: bool(n.on, x), ...r.settings };
    },
    write: async (n, c, x) => [
      ...(n.expirationH !== c.expirationH || n.inactivityH !== c.inactivityH ? problems(await x.appLogin({ action: 'settings', expirationH: n.expirationH, inactivityH: n.inactivityH })) : []),
      ...(n.on !== c.on ? problems(await x.appLogin({ action: 'on', on: n.on })) : []),
    ],
  }),
  section<FrontSet>({
    id: 'front', label: 'tr.s.front', own: true, routes: ['/front'],
    read: async (x) => { const v = await readFront(x.agent); return v === 'broken' ? { ...FRONT_DEFAULT } : there(v, x).set; },
    check: (n) => checkFront(n),
    write: async (n, _c, x) => problems(await runFrontSave({ ...n, password: '' }, x.u, opDeps(x))),
  }),
  section<{ entries: AllowOut[] }>({
    id: 'allowlist', label: 'tr.s.allowlist', queue: true, routes: ['/allowlist'],
    lists: { entries: { key: (v) => { const c = text('cidr')(v); try { return normalizeCidr(c); } catch { return c; } }, name: text('cidr') } },
    read: async (x) => {
      const l = cleanEntries(await ask<unknown>(x, { path: '/allowlist', ms: 15000 }), x.now());
      if (!l) throw new Stop(x.t('tr.err.unreadable'));
      return { entries: l.map(allowOut) };
    },
    accept: (x) => (_l, item) => {
      if (!isObj(item)) throw invalid(x);
      const e = { ...validateEntry({ ...item, expiresIn: 'never' }, x.now(), x.u.email), expires: (item.expires ?? null) as string | null };
      if (e.expires !== null && !(Date.parse(e.expires) > x.now().getTime())) throw new Stop(x.t('tr.err.expired'));
      return allowOut(validateList([e], x.now())[0]);
    },
    write: async (n, _c, x) => {
      const raw = cleanEntries(await ask<unknown>(x, { path: '/allowlist', ms: 15000 }), x.now()) ?? [];
      const entries = validateList(n.entries.map((e) => {
        const old = raw.find((r) => r.cidr === e.cidr);
        return old && same(allowOut(old), e) ? old : { ...e, created: x.now().toISOString(), createdBy: x.u.email };
      }), x.now());
      return post(x, '/allowlist', { by: x.u.email, reason: null, entries }, 180000);
    },
  }),
  section<BanPolicy>({
    id: 'banRules', label: 'tr.s.banRules', queue: true, routes: ['/f2b/policy'],
    read: async (x) => structuredClone(x.banPolicy()),
    check: (n, _c, x) => validatePolicy(n, x.t),
    write: (n, _c, x) => post(x, '/f2b/policy', { by: x.u.email, policy: n }, 90000),
  }),
  section<{ filter: GeoPolicy | null }>({
    id: 'countries', label: 'tr.s.countries', queue: true, routes: ['/geo/policy'],
    read: async (x) => ({ filter: x.geo() }),
    check: (n, c) => ({ filter: n.filter === null ? c.filter : validateGeoPolicy(n.filter) }),
    write: async (n, _c, x) => (n.filter ? post(x, '/geo/policy', { by: x.u.email, policy: n.filter }) : []),
  }),
  section<{ rules: Omit<BanPathRule, 'by' | 'at'>[] }>({
    id: 'banPaths', label: 'tr.s.banPaths', queue: true, routes: ['/ban-paths'],
    lists: { rules: { key: lower('path'), name: text('path') } },
    read: async (x) => ({ rules: there(await readBanPaths(x.agent), x).rules.map(unsigned) }),
    // the same question as "Add rule": does one of the sites here need the path?
    accept: async (x, file, cur) => {
      const has = new Set(cur.rules.map((r) => r.path.toLowerCase()));
      const fresh = (Array.isArray(file.rules) ? file.rules : []).map(text('path')).filter((p) => p && !has.has(p.toLowerCase()) && valid(() => checkBanPath({ path: p })));
      const needed = fresh.length ? await x.neededPaths(fresh) : new Map<string, string>();
      return (_l, item) => {
        const r = unsigned(checkBanPath({ ...(item as Obj), by: null, at: null }));
        const why = needed.get(r.path);
        if (why) throw new Stop(why);
        return r;
      };
    },
    check: (n) => { checkBanPaths(n); return n; },
    write: async (n, _c, x) => {
      const raw: BanPathSet = there(await readBanPaths(x.agent), x);
      return post(x, BP_AGENT.path, { rules: signed<BanPathRule>(n.rules, raw.rules, lower('path'), x), by: x.u.email });
    },
  }),
  section<{ blockEmpty: boolean; rules: Omit<UaRule, 'by' | 'at'>[] }>({
    id: 'uaRules', label: 'tr.s.uaRules', queue: true, routes: ['/ua-rules'],
    lists: { rules: { key: lower('text'), name: text('text') } },
    read: async (x) => { const s = there(await readUaRules(x.agent), x); return { blockEmpty: s.blockEmpty, rules: s.rules.map(unsigned) }; },
    accept: () => (_l, item) => unsigned(checkUaRule({ ...(item as Obj), by: null, at: null })),
    check: (n) => { checkUaRules(n); return n; },
    write: async (n, _c, x) => {
      const raw: UaRuleSet = there(await readUaRules(x.agent), x);
      return post(x, UA_AGENT.rules.path, { blockEmpty: n.blockEmpty, rules: signed<UaRule>(n.rules, raw.rules, lower('text'), x), by: x.u.email });
    },
  }),
  section<Omit<DetectSet, 'tripwires'> & { tripwires: Omit<Tripwire, 'by' | 'at'>[] }>({
    id: 'detection', label: 'tr.s.detection', queue: true, quiet: true, routes: ['/detect'],
    lists: { decoyNames: { key: (v) => String(v).toLowerCase(), name: String }, tripwires: { key: lower('name'), name: text('name') } },
    read: async (x) => { const { set } = there(await readDetect(x.agent), x); return { ...set, tripwires: set.tripwires.map(unsigned) }; },
    check: (n) => { checkDetect(n); return n; },
    write: async (n, _c, x) => {
      const raw = there(await readDetect(x.agent), x).set;
      return post(x, DT_AGENT.path, { ...n, tripwires: signed<Tripwire>(n.tripwires, raw.tripwires, lower('name'), x), updated: iso(x), updatedBy: x.u.email });
    },
  }),
  section<ProtectSet>({
    id: 'protection', label: 'tr.s.protection', routes: ['/protect'],
    read: async (x) => { const v = await readProtect(x.agent, x.now().getTime()); return v === 'broken' ? { ...PROTECT_DEFAULT } : there(v, x).set; },
    check: (n) => checkProtect(n),
    write: async (n, _c, x) => problems(await runProtectOp({ ...n, op: 'set', password: '' }, x.u, opDeps(x))),
  }),
  section<{ lists: { name: string; url: string; hours: number; enabled: boolean }[]; exceptions: string[] }>({
    id: 'threatLists', label: 'tr.s.threatLists', keys: ['threat_exceptions'],
    lists: { lists: { key: text('url'), name: text('name') }, exceptions: { key: String } },
    read: async (x) => ({
      lists: threatRows(x).filter((l) => !secretUrl(l.url)).map((l) => ({ name: l.name, url: l.url, hours: l.interval_h, enabled: l.enabled === 1 })),
      exceptions: plainLines(dbGet(x)('threat_exceptions')),
    }),
    left: async (x) => threatRows(x).filter((l) => secretUrl(l.url)).map((l) => ({ kind: 'list', id: l.name, name: l.name })),
    secrets: async (x) => threatRows(x).filter((l) => secretUrl(l.url)).map((l) => ({ kind: 'list', id: l.name, name: l.name, value: { name: l.name, url: l.url, hours: l.interval_h, enabled: l.enabled === 1 } })),
    accept: (x) => (list, item) => {
      if (list === 'exceptions') {
        if (typeof item !== 'string' || (!item.startsWith('#') && !parseNet(item.replace(/#.*$/, '').trim()))) throw new Stop(x.t('err.threat.notNet', { line: String(item).slice(0, 60) }));
        return item;
      }
      return threatList(item as Obj, x);
    },
    check: (n) => { if (n.exceptions.length > 500) throw new KeyedError('err.threat.maxExceptions', { max: 500 }); return n; },
    // new lists are downloaded by the timer within a minute (lib/threat.ts)
    write: async (n, _c, x, fill) => {
      const rows = threatRows(x);
      for (const l of [...n.lists, ...fill.map((f) => threatList(f.value, x))]) {
        const row = rows.find((r) => r.url === l.url);
        if (!row) x.d.prepare('INSERT INTO threat_lists(name, url, interval_h, enabled, created_at) VALUES (?,?,?,?,?)').run(l.name, l.url, l.hours, l.enabled ? 1 : 0, x.now().getTime());
        else x.d.prepare('UPDATE threat_lists SET name = ?, interval_h = ?, enabled = ? WHERE id = ?').run(l.name, l.hours, l.enabled ? 1 : 0, row.id);
      }
      putSetting(x, 'threat_exceptions', n.exceptions.join('\n'));
      const e = await x.after.threat();
      return e ? [e] : [];
    },
  }),
  section<{ delivery: Delivery; smtp: SmtpOut | null }>({
    id: 'mail', label: 'tr.s.mail', keys: ['smtp', 'invite_delivery'],
    read: async () => { const s = readInviteSettings(); return { delivery: s.delivery, smtp: s.smtp ? (({ hasPassword: _p, ...r }) => r)(s.smtp) : null }; },
    left: async () => { const s = readInviteSettings().smtp; return s?.hasPassword ? [{ kind: 'mailPassword', id: smtpAt(s), name: s.host }] : []; },
    secrets: async () => { const s = smtpForSending()?.smtp; return s?.pass ? [{ kind: 'mailPassword', id: smtpAt(s), name: s.host, value: { password: s.pass } }] : []; },
    check: (n, c, x) => {
      if (n.delivery !== 'link' && n.delivery !== 'link_mail') throw new Stop(x.t('err.smtp.delivery'));
      if (n.smtp !== null && (!isObj(n.smtp) || [n.smtp.host, n.smtp.user, n.smtp.from].some((v) => typeof v !== 'string' || v.length > 254))) throw new Stop(x.t('err.smtp.settings'));
      const { host, port, security, user, from } = n.smtp ?? c.smtp ?? {} as SmtpOut;
      return { delivery: n.delivery, smtp: n.smtp || c.smtp ? { host, port, security, user, from } : null };
    },
    write: async (n, _c, x, fill) => {
      const out: string[] = [];
      // a password belongs to the server it was entered for
      const password = fill.find((f) => n.smtp && f.id === smtpAt(n.smtp))?.value.password;
      const smtp = n.smtp ? { ...n.smtp, ...(typeof password === 'string' ? { password } : {}) } : undefined;
      try { saveInviteSettings({ delivery: n.delivery, smtp }); } catch (e) {
        // the password belongs to the server it was entered for and is not in the file: until then links are passed on by hand
        if (!(e instanceof KeyedError) || e.key !== 'err.smtp.passwordMissing') throw e;
        saveInviteSettings({ delivery: 'link', smtp });
        out.push(x.t('tr.err.mailLater'));
      }
      const w = await x.after.mail();
      return w ? [...out, w] : out;
    },
  }),
  section<{ channels: Obj[]; thresholds: Thresholds }>({
    id: 'notifications', label: 'tr.s.notifications', keys: ['notify_channels', 'notify_thresholds'],
    lists: { channels: { key: text('id'), name: text('name') } },
    read: async (x) => { const c = readConfig(dbGet(x)); return { channels: c.channels.filter((c) => !c.webhook || !secretUrl(c.webhook.url)).map(channelOut), thresholds: c.thresholds }; },
    left: async (x) => readConfig(dbGet(x)).channels.flatMap((c): Left[] => (c.webhook && secretUrl(c.webhook.url) ? [{ kind: 'channel', id: c.id, name: c.name }]
      : c.webhook?.hasSecret || c.ntfy?.hasToken ? [{ kind: 'channelSecret', id: channelAt(c), name: c.name }] : [])),
    secrets: async (x) => readConfig(dbGet(x)).channels.flatMap((c): Secret[] => {
      const secret = channelSecret(c.id, dbGet(x)), whole = !!c.webhook && secretUrl(c.webhook.url);
      return whole || secret !== null ? [{ kind: whole ? 'channel' : 'channelSecret', id: whole ? c.id : channelAt(c), name: c.name, value: { ...(whole ? { channel: channelOut(c) } : {}), ...(secret === null ? {} : { secret }) } }] : [];
    }),
    accept: (x) => (_l, item, before, sofar) => {
      if (isObj(before) && isObj(item) && before.kind !== item.kind) throw new Stop(x.t('err.notify.kindChange'));
      if (!before && sofar.length >= MAX_CHANNELS) throw new Stop(x.t('err.notify.tooMany', { max: MAX_CHANNELS }));
      const i = item as Obj;
      // a secret in a file somebody edited is not taken: it would be shown nowhere
      return checkChannel({ ...i, ...(isObj(i.webhook) ? { webhook: { ...i.webhook, secret: undefined } } : {}), ...(isObj(i.ntfy) ? { ntfy: { ...i.ntfy, token: undefined } } : {}) });
    },
    write: async (n, _c, x, fill) => {
      const cur = readConfig(dbGet(x)).channels, whole = fill.flatMap((f) => (isObj(f.value.channel) ? [f.value.channel] : []));
      // a channel whose address stays keeps its stored secret (lib/notify/config.ts)
      const file = [...whole, ...n.channels.filter((m) => !whole.some((w) => w.id === m.id))];
      const channels = [...cur.map((c) => file.find((m) => m.id === c.id) ?? c), ...file.filter((m) => !cur.some((c) => c.id === m.id))].map((c) => {
        const secret = fill.find((f) => f.id === (f.kind === 'channel' ? c.id : channelAt(c)))?.value.secret;
        return secret === undefined ? c : { ...c, ...(isObj(c.webhook) ? { webhook: { ...c.webhook, secret } } : {}), ...(isObj(c.ntfy) ? { ntfy: { ...c.ntfy, token: secret } } : {}) };
      });
      saveConfig(x.d, x.u.id, { channels, thresholds: n.thresholds });
      return [];
    },
  }),
  section<{ newCountry: boolean; vulnerabilities: boolean }>({
    id: 'checks', label: 'tr.s.checks', keys: ['login_country:enabled', 'vulns:enabled'],
    read: async (x) => ({ newCountry: loginCountryOn(x.d), vulnerabilities: vulnCheckOn(x.d) }),
    check: (n, _c, x) => ({ newCountry: bool(n.newCountry, x), vulnerabilities: bool(n.vulnerabilities, x) }),
    write: async (n, c, x) => {
      if (n.newCountry !== c.newCountry) { saveLoginCountry(x.d, x.u.id, n.newCountry); if (n.newCountry) x.after.signIns(); }
      if (n.vulnerabilities !== c.vulnerabilities) saveVulnCheck(x.d, x.u.id, n.vulnerabilities);
      return [];
    },
  }),
  section<FailoverConfig>({
    id: 'failover', label: 'tr.s.failover', own: true, keys: ['failover:config'],
    read: async (x) => ({ ...readFailoverConfig(x.d) }),
    left: async (x) => (hasFailoverToken(x.d) ? [{ kind: 'failoverToken', id: 'desec', name: 'deSEC' }] : []),
    secrets: async (x) => { const token = failoverToken(x.d); return typeof token === 'string' ? [{ kind: 'failoverToken', id: 'desec', name: 'deSEC', value: { token } }] : []; },
    check: (n, _c, x) => {
      const r = checkConfig({ ...n, enabled: bool(n.enabled, x), token: undefined }, true);
      if ('problem' in r) throw new Stop(x.t(`err.failover.${r.problem}` as TKey));
      return r.config;
    },
    write: async (n, _c, x, fill) => {
      const r = checkConfig({ ...n, token: fill[0]?.value.token }, true);
      if ('problem' in r) throw new Stop(x.t(`err.failover.${r.problem}` as TKey));
      // without the token it cannot work: stored, and switched on by hand once the token was entered
      const wait = n.enabled && !hasFailoverToken(x.d) && r.token === undefined;
      saveFailover(x.d, x.u.id, wait ? { ...n, enabled: false } : n, r.token);
      if (n.enabled && !wait) x.after.failover();
      return wait ? [x.t('tr.err.failoverLater')] : [];
    },
  }),
  section<ForwardConfig>({
    id: 'forward', label: 'tr.s.forward', keys: ['forward:config'],
    read: async (x) => ({ ...readForward(x.d) }),
    check: (n, _c, x) => {
      const r = checkForward(n);
      if ('problem' in r) throw new Stop(x.t(`err.forward.${r.problem}`));
      return r.config;
    },
    write: async (n, _c, x) => { x.saveForward(n); return []; },
  }),
  section<{ autoCheck: boolean; firewall: { enabled: boolean; hour: number } }>({
    id: 'updates', label: 'tr.s.updates', routes: ['/update/auto-check', '/update/waf-auto'],
    read: async (x) => {
      const s = await ask<UpdateStatus>(x, { path: '/update/status', ms: 15000 }), w = parseWafAuto(s.waf);
      if (!w || typeof s.autoCheck !== 'boolean') throw new Stop(x.t('tr.err.old'));
      return { autoCheck: s.autoCheck, firewall: { enabled: w.enabled, hour: w.hour } };
    },
    check: (n, _c, x) => {
      const w = parseWafAuto(n.firewall);
      if (!w) throw new Stop(x.t('err.waf.invalid'));
      return { autoCheck: bool(n.autoCheck, x), firewall: { enabled: w.enabled, hour: w.hour } };
    },
    write: async (n, c, x) => {
      const out = [...(n.autoCheck !== c.autoCheck ? await post(x, '/update/auto-check', { enabled: n.autoCheck, by: x.u.email }, 20000) : []),
        ...(same(n.firewall, c.firewall) ? [] : await post(x, '/update/waf-auto', { ...n.firewall, by: x.u.email }, 20000))];
      x.after.updates();
      return out;
    },
  }),
  section<{ admin: { passkeyOnly: boolean }; roles: RoleOut[] }>({
    id: 'roles', label: 'tr.s.roles',
    lists: { roles: { key: lower('name'), name: text('name') } },
    read: async (x) => {
      const l = listRoles(x.d);
      return { admin: { passkeyOnly: l.some((r) => r.builtin && r.passkeyOnly) }, roles: l.filter((r) => !r.builtin).map(({ name, permissions, passkeyOnly }) => ({ name, permissions, passkeyOnly })) };
    },
    accept: (x) => {
      const fixed = new Set(listRoles(x.d).filter((r) => r.builtin).map((r) => r.name.toLowerCase()));
      return (_l, item) => {
        const r = item as Obj, p = roleNameProblem(r.name) ?? rolePermissionsProblem(r.permissions, false);
        if (p) throw new Stop(tm(x.t, p));
        const name = (r.name as string).trim();
        if (fixed.has(name.toLowerCase())) throw new Stop(x.t('err.role.exists'));
        return { name, permissions: r.permissions, passkeyOnly: bool(r.passkeyOnly, x) };
      };
    },
    check: (n, _c, x) => { bool(n.admin?.passkeyOnly, x); return n; },
    write: async (n, c, x) => {
      const out: string[] = [], rows = listRoles(x.d);
      const attempt = (name: string, fn: () => void) => { try { fn(); } catch (e) { const r = reasonOf(e, x.t); if (r === null) throw e; out.push(`${name}: ${r}`); } };
      const rule = (id: number, on: boolean) => setPasskeyRule(x.d, x.u.id, id, { on, ...x.passkeys });
      for (const r of n.roles) {
        const was = c.roles.find((o) => o.name.toLowerCase() === r.name.toLowerCase());
        if (was && same(was, r)) continue;
        attempt(r.name, () => {
          let id = rows.find((o) => o.name.toLowerCase() === r.name.toLowerCase())?.id;
          if (id === undefined) id = createRole(x.d, x.u.id, r.name, r.permissions);
          else if (!same({ ...was, passkeyOnly: 0 }, { ...r, passkeyOnly: 0 })) updateRole(x.d, x.u.id, id, r.name, r.permissions);
          if ((was?.passkeyOnly ?? false) !== r.passkeyOnly) rule(id, r.passkeyOnly);
        });
      }
      const admin = rows.find((r) => r.builtin);
      if (admin && n.admin.passkeyOnly !== c.admin.passkeyOnly) attempt(admin.name, () => rule(admin.id, n.admin.passkeyOnly));
      return out;
    },
  }),
  section<{ ask: Record<StepUpArea, boolean> }>({
    id: 'stepup', label: 'tr.s.stepup', keys: [STEPUP_KEY],
    read: async (x) => { const skip = parseStepUpSkip(dbGet(x)(STEPUP_KEY)); return { ask: Object.fromEntries(STEPUP_AREAS.map((a) => [a, !skip.includes(a)])) as Record<StepUpArea, boolean> }; },
    check: (n, _c, x) => { if (!stepUpSkipFrom(n.ask)) throw new Stop(x.t('err.stepup.invalid')); return n; },
    write: async (n, _c, x) => { x.saveStepUp(stepUpSkipFrom(n.ask)!); return []; },
  }),
];

function valid(fn: () => unknown): boolean { try { fn(); return true; } catch { return false; } }
/** the fields of `next` that differ from `cur` */
function changed<T extends object>(next: T, cur: T): Partial<T> {
  return Object.fromEntries(Object.entries(next).filter(([k, v]) => !same(v, (cur as Obj)[k]))) as Partial<T>;
}

/** left out on purpose, with the reason: keys of the settings table and POST routes of the control agent */
export const NOT_EXPORTED: Readonly<Record<string, string>> = {
  // settings table
  'failover:token': 'secret (in the encrypted file only)',
  'failover:state': 'state', 'forward:state': 'state', threat_state: 'state', threat_sha: 'state', 'vulns:state': 'state', 'vulns:kev': 'downloaded', 'vulns:changed': 'state',
  'login_country:filled': 'state', 'hook_senders:cursor': 'state', notify_last_tick: 'state', 'applogin:mail': 'state', waf_block_level: 'copy of a stack setting',
  'setup:state': 'first steps of this installation', 'setup:step': 'first steps of this installation', 'demo:bans': 'demo only',
};
export const NOT_EXPORTED_ROUTES: Readonly<Record<string, string>> = {
  '/acme/dns/remove': 'removes a secret', '/stack/discard': 'action', '/logs/rotate': 'action', '/logs/purge': 'action',
  '/sites/delete': 'action', '/sites/cert': 'action', '/sites/ingest-files': 'keys (in the encrypted file only)', '/sites/ingest-token': 'secret (in the encrypted file only)', '/secrets/read': 'gives the secrets for the encrypted file', '/sites/ingest-adopt': 'action', '/software/lock': 'reads only',
  '/devices/add': 'device certificates belong to the CA of this server', '/devices/remove': 'device certificates belong to the CA of this server',
  '/update/check': 'action', '/update/pull': 'action', '/update/install': 'action', '/backup/setup': 'keys of the backup', '/backup/discard': 'keys of the backup',
  '/backup/target': 'has to be approved on the server', '/backup/run': 'action', '/mode': 'state', '/nginx/test': 'action', '/nginx/reload': 'action', '/cert/renew': 'action',
  '/threat/apply': 'action', '/protect/attack': 'state', '/front/ranges': 'downloaded', '/botcheck/reset': 'action', '/ban': 'action', '/unban': 'action',
  '/login/mail': 'secret', '/login/person': 'people with passwords and passkeys', '/login/person/delete': 'people', '/login/person/reset': 'people',
};
