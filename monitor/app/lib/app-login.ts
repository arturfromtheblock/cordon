// Sign-in in front of apps (Settings › App sign-in): what the control agent reports about the sign-in service, the rules
// for people and durations, and the texts for the agent's error codes. The people here are not the users of the
// dashboard. Pure and without imports of node modules, so the browser can load it. The agent checks everything again.
import type { TKey, Vars } from './i18n/index.ts';
import { isUnder } from './site-login.ts';

export interface LoginPerson {
  id: string; user: string; name: string; email: string; sites: string[]; disabled: boolean; by: string | null; at: string | null;
  passwordSet: boolean;
  /** null: not known (the service does not run) */
  passkeys: number | null;
}
export interface LoginSettings { expirationH: number; inactivityH: number }
export interface LoginReport {
  /** in effect on the host */
  on: boolean;
  /** as chosen in the dashboard; differs from `on` until sudo ./setup.sh --apply has run */
  wanted: boolean;
  running: boolean; healthy: boolean | null; version: string | null; settings: LoginSettings;
  /** the agent holds SMTP settings */
  mail: boolean;
  addresses: { site: string; host: string; covers: string; enabled: boolean }[];
  protected: { site: string; name: string; hosts: string[] }[];
  people: LoginPerson[]; problems: string[];
}

/** agent paths with their time limits (switching and deleting may wait for nginx or the service) */
export const LOGIN_AGENT = {
  state: { path: '/login', ms: 20000 },
  on: { path: '/login/on', ms: 60000 },
  settings: { path: '/login/settings', ms: 60000 },
  mail: { path: '/login/mail', ms: 60000 },
  person: { path: '/login/person', ms: 60000 },
  delete: { path: '/login/person/delete', ms: 60000 },
  reset: { path: '/login/person/reset', ms: 60000 },
} as const;

export const LOGIN_DEFAULTS: Readonly<LoginSettings> = { expirationH: 24, inactivityH: 12 };
export const MAX_EXPIRATION_H = 720;
export const MAX_PEOPLE = 200;
export const MAX_NAME = 80;
export const USER_RE = /^[a-z0-9][a-z0-9._-]{1,31}$/;
export const PERSON_ID_RE = /^[A-Za-z0-9_-]{1,64}$/;
const SITE_ID_RE = /^[a-z][a-z0-9-]{0,30}$/;

const isObj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v);
const text = (v: unknown, max = 260): string => (typeof v === 'string' ? v.slice(0, max) : '');
const list = (v: unknown): unknown[] => (Array.isArray(v) ? v : []);
const strings = (v: unknown, max = 260): string[] => list(v).filter((x): x is string => typeof x === 'string').map((x) => x.slice(0, max));
const hours = (v: unknown, d: number) => (Number.isInteger(v) && (v as number) >= 1 && (v as number) <= MAX_EXPIRATION_H ? v as number : d);

/** the agent's answer to GET /login → known fields only; null when it is none (an agent before v1.2.3) */
export function parseLogin(raw: unknown): LoginReport | null {
  if (!isObj(raw) || typeof raw.on !== 'boolean' || !Array.isArray(raw.people)) return null;
  const s = isObj(raw.settings) ? raw.settings : {};
  return {
    on: raw.on, wanted: typeof raw.wanted === 'boolean' ? raw.wanted : raw.on, running: raw.running === true,
    healthy: typeof raw.healthy === 'boolean' ? raw.healthy : null, version: text(raw.version, 40) || null,
    settings: { expirationH: hours(s.expirationH, LOGIN_DEFAULTS.expirationH), inactivityH: hours(s.inactivityH, LOGIN_DEFAULTS.inactivityH) },
    mail: raw.mail === true,
    addresses: list(raw.addresses).filter(isObj).map((a) => ({ site: text(a.site), host: text(a.host), covers: text(a.covers), enabled: a.enabled === true })),
    protected: list(raw.protected).filter(isObj).map((p) => ({ site: text(p.site), name: text(p.name), hosts: strings(p.hosts) })),
    people: raw.people.filter(isObj).map((p) => ({
      id: text(p.id, 64), user: text(p.user, 64), name: text(p.name), email: text(p.email), sites: strings(p.sites, 40), disabled: p.disabled === true,
      by: text(p.by) || null, at: text(p.at, 40) || null, passwordSet: p.passwordSet === true,
      passkeys: Number.isInteger(p.passkeys) && (p.passkeys as number) >= 0 ? p.passkeys as number : null,
    })),
    problems: strings(raw.problems, 300),
  };
}

export type LoginState = 'off' | 'pendingOn' | 'pendingOff' | 'running' | 'unhealthy' | 'stopped';
export function loginState(r: Pick<LoginReport, 'on' | 'wanted' | 'running' | 'healthy'>): LoginState {
  if (r.on !== r.wanted) return r.wanted ? 'pendingOn' : 'pendingOff';
  if (!r.on) return 'off';
  return !r.running ? 'stopped' : r.healthy === false ? 'unhealthy' : 'running';
}

// ── input ──

export interface PersonInput { id?: string; user: string; name: string; email: string; sites: string[]; disabled: boolean }
export type PersonProblem = 'id' | 'user' | 'name' | 'email' | 'sites' | 'taken' | 'emailTaken' | 'count';
export type PersonResult = { ok: true; person: PersonInput } | { ok: false; field: string; problem: PersonProblem };
const BAD_CHARS = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u;

/** a person from the browser → clean copy. known: the application sites; emailOk: lib/email.ts (it needs node:net) */
export function checkPerson(v: unknown, people: readonly LoginPerson[], known: readonly string[], emailOk: (v: unknown) => boolean): PersonResult {
  const bad = (field: string, problem: PersonProblem = field as PersonProblem): PersonResult => ({ ok: false, field, problem });
  if (!isObj(v)) return bad('user');
  let was: LoginPerson | undefined;
  if (v.id !== undefined) {
    was = typeof v.id === 'string' && PERSON_ID_RE.test(v.id) ? people.find((p) => p.id === v.id) : undefined;
    if (!was) return bad('id');
  } else if (people.length >= MAX_PEOPLE) return bad('user', 'count');
  const others = people.filter((p) => p !== was);
  const user = typeof v.user === 'string' ? v.user.trim() : '';
  // the service keeps password and passkeys under the user name: it stays as it is
  if (!USER_RE.test(user) || (was && was.user !== user)) return bad('user');
  if (others.some((p) => p.user === user)) return bad('user', 'taken');
  const name = typeof v.name === 'string' ? v.name.trim() : '';
  if (!name || name.length > MAX_NAME || BAD_CHARS.test(name)) return bad('name');
  const email = typeof v.email === 'string' ? v.email.trim() : '';
  if (!emailOk(email)) return bad('email');
  if (others.some((p) => p.email.toLowerCase() === email.toLowerCase())) return bad('email', 'emailTaken');
  if (!Array.isArray(v.sites) || v.sites.length > 50) return bad('sites');
  // a site deleted meanwhile drops out by itself; an unknown one is refused
  const gone = new Set((was?.sites ?? []).filter((s) => !known.includes(s)));
  const sites = [...new Set(v.sites)].filter((s) => !gone.has(s as string));
  if (sites.some((s) => typeof s !== 'string' || !SITE_ID_RE.test(s) || !known.includes(s))) return bad('sites');
  if (typeof v.disabled !== 'boolean') return bad('user');
  return { ok: true, person: { ...(was ? { id: was.id } : {}), user, name, email, sites: sites as string[], disabled: v.disabled } };
}

export function checkLoginSettings(v: Record<string, unknown>): { ok: true; settings: LoginSettings } | { ok: false; field: keyof LoginSettings } {
  const within = (x: unknown, hi: number): x is number => Number.isInteger(x) && (x as number) >= 1 && (x as number) <= hi;
  if (!within(v.expirationH, MAX_EXPIRATION_H)) return { ok: false, field: 'expirationH' };
  if (!within(v.inactivityH, v.expirationH)) return { ok: false, field: 'inactivityH' };
  return { ok: true, settings: { expirationH: v.expirationH, inactivityH: v.inactivityH } };
}

/** the login addresses a person needs: those that cover one of their sites, else the first enabled one */
export function hostsFor(sites: readonly string[], r: Pick<LoginReport, 'addresses' | 'protected'>): string[] {
  const on = r.addresses.filter((a) => a.enabled);
  const hosts = r.protected.filter((p) => sites.includes(p.site)).flatMap((p) => p.hosts);
  const need = on.filter((a) => hosts.some((h) => isUnder(h, a.covers)));
  return (need.length ? need : on.slice(0, 1)).map((a) => a.host);
}
/** where a person sets the password: the service sends the link by e-mail from there */
export const firstLink = (host: string) => `https://${host}/reset-password/step1`;

// ── error codes of the agent ──

const CODES: Record<string, TKey> = {
  mail_missing: 'appLogin.err.mail', mail_needed: 'appLogin.err.mail', mail_password: 'appLogin.err.mail', bad_mail: 'appLogin.err.badMail',
  address_missing: 'appLogin.err.address', in_use: 'appLogin.offBlocked', bad_value: 'siteErr.setting',
  bad_expiration: 'appLogin.err.expiration', bad_inactivity: 'appLogin.err.inactivity',
  unknown_person: 'appLogin.err.id', too_many: 'appLogin.err.count', bad_user: 'appLogin.err.user', user_fixed: 'appLogin.err.userFixed', user_taken: 'appLogin.err.taken',
  bad_name: 'appLogin.err.name', bad_email: 'appLogin.err.email', email_taken: 'appLogin.err.emailTaken', bad_sites: 'appLogin.err.sites',
  login_off: 'siteErr.loginOff', address_in_use: 'siteErr.loginInUse', not_covered: 'siteErr.loginNotCovered', address_overlap: 'siteErr.loginOverlap',
  folder: 'appLogin.err.folder', damaged: 'appLogin.err.damaged', users_busy: 'appLogin.err.usersBusy', config_refused: 'appLogin.err.configRefused',
  not_started: 'appLogin.err.notStarted', passkeys: 'appLogin.err.passkeys', docker: 'appLogin.err.docker', sites_unreadable: 'appLogin.err.sitesUnreadable',
  protected_without_service: 'appLogin.err.withoutService', stopped: 'appLogin.stopped', unhealthy: 'appLogin.unhealthy', other: 'appLogin.err.other',
};
/** the text for an error code of the sign-in endpoints; null = no known code (the message is shown instead) */
export function loginCodeText(code: unknown, t: (key: TKey, vars?: Vars) => string): string | null {
  return typeof code === 'string' && Object.hasOwn(CODES, code) ? t(CODES[code], { n: code === 'too_many' ? MAX_PEOPLE : MAX_NAME }) : null;
}
