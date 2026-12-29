// The app sign-in with the real database, mail and agent (rules: lib/app-login.ts, actions: lib/app-login-run.ts): the
// dependencies of the route, the view of the settings page, and handing the mail settings on.
import { audit } from './audit';
import { agent } from './control';
import { db, setting, setSetting } from './db';
import { passwordOk } from './auth';
import { passwordFor } from './stepup-store';
import { requireActiveAdmin } from './admin-rules';
import { smtpForSending } from './invite-settings';
import { sendMail } from './mail';
import { mailErrorText } from './user-routes';
import { getT } from './i18n/server';
import type { T } from './i18n';
import { AGENT, call, type AcmeReport, type SitesReport, type StackReport } from './sites-client';
import { certReady, tokenInEffect } from './dns-providers';
import { LOGIN_AGENT, parseLogin } from './app-login';
import { passMail, smtpForAgent, type LoginDeps } from './app-login-run';
import { appLoginView, type AppLoginView } from './app-login-view';

const MAIL_KEY = 'applogin:mail';
const mark: LoginDeps['mark'] = (s) => setSetting(MAIL_KEY, s);

export async function appLoginDeps(): Promise<LoginDeps> {
  const { t, locale } = await getT();
  return {
    agent, passwordOk, systemPasswordOk: passwordFor('system'), audit, t, locale, mark, smtp: smtpForSending,
    requireActiveAdmin: (id) => requireActiveAdmin(db(), id),
    send: (s, to, m) => sendMail(s, to, m), mailError: (r) => mailErrorText(t, r.category),
  };
}

/** after Settings › Invitations saved a mail server: null, or the warning that the sign-in service did not get it */
export async function passMailSettings(by: string): Promise<string | null> {
  const d = await appLoginDeps();
  return await passMail(d, setting(MAIL_KEY) ?? null, by).catch(() => false) ? null : d.t('appLogin.err.mailNotPassed');
}

/** everything components/AppLogin.tsx shows (admins only – the caller checks) */
export async function loadAppLogin(T: T): Promise<AppLoginView> {
  const [login, sites, acme, stack] = await Promise.all([
    call<unknown>(agent, 'GET', LOGIN_AGENT.state, undefined, T.t),
    call<SitesReport>(agent, 'GET', AGENT.sites, undefined, T.t),
    call<AcmeReport>(agent, 'GET', AGENT.acme, undefined, T.t),
    call<StackReport>(agent, 'GET', AGENT.stack, undefined, T.t),
  ]);
  const error = !login.ok && login.status !== 404 ? login.json.error : !sites.ok ? sites.json.error : null;
  return appLoginView({
    report: login.ok ? parseLogin(login.data) : null, error, sites: sites.ok ? sites.data.sites : [],
    mailReady: smtpForAgent(smtpForSending()) !== null, mailPending: setting(MAIL_KEY) === 'pending', acmeReady: acme.ok ? certReady(acme.data, tokenInEffect(stack.ok ? stack.data : null)) : null,
  }, T);
}
