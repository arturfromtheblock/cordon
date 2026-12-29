// What the settings page shows of the app sign-in (pure): times and texts are made here, on the server.
import type { T } from './i18n/index.ts';
import type { Site } from './sites.ts';
import { siteMessage } from './site-messages.ts';
import { LOGIN_DEFAULTS, loginCodeText, loginState, type LoginPerson, type LoginReport, type LoginSettings, type LoginState } from './app-login.ts';
import { loginAddresses } from './site-login.ts';

export interface AppLoginView {
  /** false: the agent does not know the app sign-in or is not reachable (error then says why) */
  available: boolean; error: string | null;
  state: LoginState; wanted: boolean; version: string | null; settings: LoginSettings;
  /** the dashboard can send mail with a complete SMTP setup */
  mailReady: boolean;
  /** the service still has the earlier mail settings */
  mailPending: boolean;
  acmeReady: boolean | null;
  addresses: { site: Site; host: string; covers: string; enabled: boolean }[];
  /** ids of all sites: a new login address gets a free one */
  ids: string[];
  apps: { id: string; host: string; protected: boolean }[];
  people: (Omit<LoginPerson, 'by' | 'at'> & { changed: string | null })[];
  problems: string[];
}

/** problems the card already names with its state, its steps or the note about the mail settings */
const shown = (p: string, r: LoginReport) => p === 'stopped' || p === 'unhealthy' || p === 'mail_missing' || (p === 'address_missing' && !r.on) || (p === 'protected_without_service' && !r.wanted);

export function appLoginView(x: { report: LoginReport | null; error: string | null; sites: Site[]; mailReady: boolean; mailPending: boolean; acmeReady: boolean | null }, { t, f }: T): AppLoginView {
  const r = x.report;
  const byId = new Map(x.sites.map((s) => [s.id, s]));
  return {
    available: r !== null && x.error === null, error: x.error,
    state: r ? loginState(r) : 'off', wanted: r?.wanted ?? false, version: r?.version ?? null, settings: r?.settings ?? { ...LOGIN_DEFAULTS },
    mailReady: x.mailReady, mailPending: !!r?.wanted && (x.mailPending || !r.mail), acmeReady: x.acmeReady,
    addresses: loginAddresses(x.sites).map((a) => ({ site: byId.get(a.site)!, host: a.host, covers: a.covers, enabled: a.enabled })),
    ids: x.sites.map((s) => s.id),
    apps: x.sites.filter((s) => s.kind !== 'login').map((s) => ({ id: s.id, host: s.domains[0], protected: !!s.login })),
    people: (r?.people ?? []).map(({ by, at, ...p }) => {
      const ms = at ? Date.parse(at) : NaN;
      return { ...p, changed: Number.isFinite(ms) ? t('sites.updated', { when: f.ago(ms), by: by ?? '–' }) : null };
    }).sort((a, b) => a.name.localeCompare(b.name)),
    problems: (r?.problems ?? []).filter((p) => !shown(p, r!)).map((p) => loginCodeText(p, t) ?? siteMessage(p, t)),
  };
}
