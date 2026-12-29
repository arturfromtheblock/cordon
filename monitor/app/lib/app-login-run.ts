// The POST logic of /api/app-login with injected dependencies (testable without Next or a session; the route does the
// session, Origin and permission checks first). Order in every action: shape and rules checked here (the agent checks
// everything again) → password step-up → still an active admin → agent call, one write at a time → mail. Pure apart from
// the injected functions – tested in test/app-login-run.test.ts with a fake agent.
import type { TKey, Vars } from './i18n/index.ts';
import type { MailResult, MailSettings } from './mail.ts';
import { appLoginMail } from './mail.ts';
import { isLocale, makeT, type Locale } from './i18n/index.ts';
import { AGENT, call, serial, type AgentFn, type Failure, type SitesReport } from './sites-client.ts';
import { checkLoginSettings, checkPerson, firstLink, hostsFor, LOGIN_AGENT, loginState, MAX_NAME, MAX_PEOPLE, parseLogin, PERSON_ID_RE, type LoginPerson, type LoginReport } from './app-login.ts';
import { emailOk } from './email.ts';
import type { Actor, Result } from './sites-run.ts';

export interface LoginDeps {
  agent: AgentFn;
  /** people: always the password; switching and durations: the area "system" (Settings › System › Password prompt) */
  passwordOk: (userId: number, password: string) => boolean;
  systemPasswordOk: (userId: number, password: string) => boolean;
  audit: (actor: string, action: string, target: string | null, reason: string | null, ok: boolean, detail?: string | null) => void;
  t: (key: TKey, vars?: Vars) => string;
  locale: Locale;
  /** throws when the person is no longer an active admin (lib/admin-rules.ts) */
  requireActiveAdmin: (userId: number) => void;
  /** the SMTP settings of the dashboard with the opened password; null = not usable */
  smtp: () => MailSettings;
  send: (s: MailSettings, to: string, m: { subject: string; text: string }) => Promise<MailResult>;
  mailError: (r: Extract<MailResult, { ok: false }>) => string;
  /** what the dashboard knows about the agent's copy of the mail settings (null: the service does not use them) */
  mark: (state: 'ok' | 'pending' | null) => void;
}

export const LOGIN_ACTIONS = ['on', 'settings', 'mail', 'person', 'delete', 'reset', 'invite'] as const;
type Action = (typeof LOGIN_ACTIONS)[number];
const LABEL: Record<Action, string> = {
  on: 'App sign-in switched on', settings: 'App sign-in durations changed', mail: 'App sign-in mail settings handed over', person: 'App sign-in person changed',
  delete: 'App sign-in person deleted', reset: 'App sign-in person reset', invite: 'App sign-in invitation sent',
};

const bad = (error: string, field?: string, status = 400): Result => ({ status, json: { ok: false, error, ...(field ? { field } : {}) } });
const failed = (f: Failure): Result => ({ status: f.status, json: f.json });
const done = (extra: Record<string, unknown> = {}): Result => ({ status: 200, json: { ok: true, ...extra } });

/** the SMTP settings in the agent's form; null when they cannot be used (none, no MONITOR_SECRET, password missing) */
export function smtpForAgent(m: MailSettings): { host: string; port: number; security: 'tls' | 'starttls'; user: string; pass: string; from: string } | null {
  if (!m || (m.smtp.user && !m.smtp.pass)) return null;
  const { host, port, security, user, from, pass } = m.smtp;
  return { host, port, security, user, pass: pass ?? '', from };
}

export function runAppLogin(b: Record<string, unknown>, u: Actor, d: LoginDeps): Promise<Result> {
  const action = LOGIN_ACTIONS.find((a) => a === b.action);
  if (!action) return Promise.resolve(bad(d.t('err.api.unknownAction')));
  return serial(() => run(action, b, u, d));
}

async function run(action: Action, b: Record<string, unknown>, u: Actor, d: LoginDeps): Promise<Result> {
  const { t } = d;
  const by = u.email;
  /** password, then the admin check as it is now: null = go on */
  const gate = (label: string, target: string | null): Result | null => {
    const pw = typeof b.password === 'string' && b.password.length <= 200 ? b.password : null;
    const ok = action === 'on' || action === 'settings' || action === 'mail' ? d.systemPasswordOk : d.passwordOk;
    if (pw === null || !ok(u.id, pw)) { d.audit(by, label, target, null, false, 'password'); return bad(t('err.api.wrongPassword'), undefined, 403); }
    try { d.requireActiveAdmin(u.id); return null; } catch { d.audit(by, label, target, null, false, 'not_admin'); return bad(t('err.api.notAllowed'), undefined, 403); }
  };

  const st = await readLogin(d.agent, t);
  if ('status' in st) return failed(st);

  if (action === 'on') {
    if (typeof b.on !== 'boolean') return bad(t('siteErr.setting'), 'on');
    const label = b.on ? LABEL.on : 'App sign-in switched off';
    const smtp = b.on ? smtpForAgent(d.smtp()) : null;
    if (b.on && !smtp) return bad(t('appLogin.err.mail'), 'on', 409);
    if (b.on && !st.addresses.some((a) => a.enabled)) return bad(t('appLogin.err.address'), 'on', 409);
    if (!b.on && st.protected.length) return bad(t('appLogin.err.inUse', { sites: st.protected.map((p) => p.hosts[0] ?? p.name).join(', ') }), 'on', 409);
    const refused = gate(label, null);
    if (refused) return refused;
    if (smtp) {
      const m = await call(d.agent, 'POST', LOGIN_AGENT.mail, { smtp, by }, t);
      if (!m.ok) { d.audit(by, label, null, null, false, m.json.error); return failed(m); }
    }
    const r = await call(d.agent, 'POST', LOGIN_AGENT.on, { on: b.on, by }, t);
    d.audit(by, label, null, null, r.ok, r.ok ? null : r.json.error);
    if (!r.ok) return failed(r);
    d.mark(b.on ? 'ok' : null);
    return done();
  }

  if (action === 'settings') {
    const c = checkLoginSettings(b);
    if (!c.ok) return bad(t(c.field === 'expirationH' ? 'appLogin.err.expiration' : 'appLogin.err.inactivity'), c.field);
    const refused = gate(LABEL.settings, null);
    if (refused) return refused;
    const r = await call(d.agent, 'POST', LOGIN_AGENT.settings, { ...c.settings, by }, t);
    d.audit(by, LABEL.settings, null, null, r.ok, r.ok ? `${c.settings.expirationH} h, ${c.settings.inactivityH} h` : r.json.error);
    return r.ok ? done() : failed(r);
  }

  if (action === 'mail') {
    const smtp = smtpForAgent(d.smtp());
    if (!smtp) return bad(t('appLogin.err.mail'), undefined, 409);
    const refused = gate(LABEL.mail, null);
    if (refused) return refused;
    const r = await call(d.agent, 'POST', LOGIN_AGENT.mail, { smtp, by }, t);
    d.audit(by, LABEL.mail, null, null, r.ok, r.ok ? null : r.json.error);
    if (!r.ok) return failed(r);
    d.mark('ok');
    return done();
  }

  const lang: Locale = isLocale(b.lang) ? b.lang : d.locale;

  if (action === 'person') {
    const sites = await call<SitesReport>(d.agent, 'GET', AGENT.sites, undefined, t);
    if (!sites.ok) return failed(sites);
    const c = checkPerson(b.person, st.people, sites.data.sites.filter((s) => s.kind !== 'login').map((s) => s.id), emailOk);
    if (!c.ok) return bad(t(`appLogin.err.${c.problem}`, { n: c.problem === 'count' ? MAX_PEOPLE : MAX_NAME }), c.field, c.problem === 'id' ? 404 : 400);
    const p = c.person;
    const label = p.id ? LABEL.person : 'App sign-in person added';
    const refused = gate(label, p.user);
    if (refused) return refused;
    const r = await call<{ id?: unknown }>(d.agent, 'POST', LOGIN_AGENT.person, { ...p, by }, t);
    d.audit(by, label, p.user, null, r.ok, r.ok ? [p.disabled ? 'disabled' : '', p.sites.join(' ')].filter(Boolean).join('; ') || null : r.json.error);
    if (!r.ok) return failed(r);
    const id = typeof r.data.id === 'string' ? r.data.id : p.id;
    return done({ id, ...(p.id || p.disabled ? {} : await mailPerson('invite', p, st, lang, by, d)) });
  }

  const person = typeof b.id === 'string' && PERSON_ID_RE.test(b.id) ? st.people.find((p) => p.id === b.id) : undefined;
  if (!person) return bad(t('appLogin.err.id'), 'id', 404);
  const refused = gate(LABEL[action], person.user);
  if (refused) return refused;

  if (action === 'invite') {
    if (person.disabled) return bad(t('appLogin.err.disabled'), 'id', 409);
    const m = await mailPerson('invite', person, st, lang, by, d);
    d.audit(by, LABEL.invite, person.user, null, m.mailed, m.mailed ? null : 'mail');
    return done({ ...m });
  }
  const r = await call(d.agent, 'POST', action === 'delete' ? LOGIN_AGENT.delete : LOGIN_AGENT.reset, { id: person.id, by }, t);
  d.audit(by, LABEL[action], person.user, null, r.ok, r.ok ? null : r.json.error);
  if (!r.ok) return failed(r);
  return done(action === 'reset' && !person.disabled ? { ...await mailPerson('reset', person, st, lang, by, d) } : {});
}

/** the agent's report, or the failure for the browser (404: an agent that does not know the sign-in yet) */
async function readLogin(agent: AgentFn, t: LoginDeps['t']): Promise<LoginReport | Failure> {
  const r = await call<unknown>(agent, 'GET', LOGIN_AGENT.state, undefined, t);
  const old: Failure = { status: 409, json: { ok: false, error: t('appLogin.unavailable') } };
  if (!r.ok) return r.status === 404 ? old : { status: r.status, json: r.json };
  return parseLogin(r.data) ?? old;
}

export interface Mailed { mailed: boolean; mailError?: string; link: string | null; user: string }
/** the mail with the first steps. It is sent only while the service answers – the page it names would not open. The link
 *  comes back in any case, to be passed on by hand. */
async function mailPerson(kind: 'invite' | 'reset', p: Pick<LoginPerson, 'user' | 'email' | 'sites'>, st: LoginReport, lang: Locale, by: string, d: LoginDeps): Promise<Mailed> {
  const hosts = hostsFor(p.sites, st);
  const link = hosts.length ? firstLink(hosts[0]) : null;
  const out = { link, user: p.user };
  if (!link || loginState(st) !== 'running') return { ...out, mailed: false, mailError: d.t('appLogin.err.notRunning') };
  const apps = st.protected.filter((x) => p.sites.includes(x.site)).flatMap((x) => x.hosts.slice(0, 1));
  const r = await d.send(d.smtp(), p.email, appLoginMail(kind, { by, user: p.user, link, hosts, apps }, makeT(lang).t));
  return r.ok ? { ...out, mailed: true } : { ...out, mailed: false, mailError: d.mailError(r) };
}

/** after the mail settings of the dashboard changed: hand them on while the service is switched on. known: what `mark`
 *  stored last. Returns false when the agent did not take them (shown as a warning, "mail" sends them again). */
export function passMail(d: Pick<LoginDeps, 'agent' | 't' | 'smtp' | 'mark' | 'audit'>, known: string | null, by: string): Promise<boolean> {
  return serial(async () => {
    const st = await readLogin(d.agent, d.t);
    if ('status' in st ? known === null : !st.wanted && !st.on) return true;
    const smtp = smtpForAgent(d.smtp());
    const r = smtp && !('status' in st) ? await call(d.agent, 'POST', LOGIN_AGENT.mail, { smtp, by }, d.t) : null;
    d.audit(by, LABEL.mail, null, null, !!r?.ok, r?.ok ? null : r?.json.error ?? 'not handed over');
    d.mark(r?.ok ? 'ok' : 'pending');
    return !!r?.ok;
  });
}
