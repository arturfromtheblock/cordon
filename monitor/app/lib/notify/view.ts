// What Settings › Notifications shows, formatted on the server (times and relative times never in a client render):
// the result of each delivery, the last delivery of each channel and the "site or detail" text of a row. Pure apart from
// the formatters of `T` (lib/format.ts reads the clock for relative times).
import type { T, TKey } from '../i18n/index.ts';
import { EVENTS, type EventKey } from './config.ts';
import type { LastDelivery, RecentRow } from './recent.ts';
import { DASHBOARD_CERT, MAIN_CERT } from './rules.ts';
import { countryName } from '../country.ts';
import { DASHBOARD_SITE } from '../login-country.ts';
import { newCountryParts } from './login-rule.ts';
import { SELF_APP } from '../vulns.ts';

export type Tone = 'ok' | 'bad' | 'warn' | 'neutral' | 'info';
export interface RecentView { id: number; time: string; event: string; detail: string; channel: string; tone: Tone; result: string }
export interface LastView { tone: 'ok' | 'bad' | 'warn' | 'unknown'; text: string; when: string; failing: boolean }

const camel = (s: string) => s.replace(/_([a-z])/g, (_, c: string) => c.toUpperCase());
/** the label of an event of the list (the events plus the test message and the quiet-hours summary) */
export function eventLabel(event: string, t: T['t']): string {
  if (event === 'test' || event === 'digest' || (EVENTS as readonly string[]).includes(event)) return t(`nset.ev.${camel(event)}` as TKey);
  return event;
}

const REASONS = ['blocked', 'connection', 'tls', 'timeout', 'rejected', 'not_configured'] as const;
/** a failure category as a word; anything else (never expected) as "error" */
export const reasonText = (error: string | null, t: T['t']): string =>
  (REASONS as readonly string[]).includes(error ?? '') ? t(`nset.reason.${camel(error!)}` as TKey) : t('nset.reason.other');

/** the result column of one row: sent, held for the digest, in the digest, retry, waiting, failed */
export function resultView(r: Pick<RecentRow, 'status' | 'error' | 'next_try'>, { t, f }: T): { tone: Tone; text: string } {
  switch (r.status) {
    case 'sent': return { tone: 'ok', text: t('nset.res.sent') };
    case 'digested': return { tone: 'neutral', text: t('nset.res.digested') };
    case 'held': return { tone: 'neutral', text: t('nset.res.held') };
    case 'failed': return { tone: 'bad', text: t('nset.res.failed', { reason: reasonText(r.error, t) }) };
    default: return r.error && r.next_try !== null
      ? { tone: 'warn', text: t('nset.res.retry', { when: f.until(r.next_try) }) }
      : { tone: 'info', text: t('nset.res.pending') };
  }
}

export interface DetailCtx {
  /** first domain of a site id, or null when the id is not a site (any more) */
  site: (id: string) => string | null;
  /** mode and person of a mode change by its audit id; the person only when the viewer may see it */
  mode: (id: string) => { mode: string | null; actor: string | null } | null;
}
const MODES = new Set(['normal', 'lockdown', 'maintenance', 'off']);

/** the "site or detail" column: site domain, certificate, container, kind of spike, mode, version – never a message text */
export function detailText(r: Pick<RecentRow, 'event' | 'subject'>, t: T['t'], ctx: DetailCtx): string {
  const s = r.subject;
  const ev = r.event as EventKey | 'test' | 'digest';
  switch (ev) {
    case 'target_down': case 'cert_expiring': case 'cert_renew_failed':
      if (ev !== 'target_down' && s === MAIN_CERT) return t('notify.cert.main');
      if (ev !== 'target_down' && s === DASHBOARD_CERT) return t('nset.detail.dashboardCert');
      return s ? ctx.site(s) ?? s : '–';
    case 'service_down': return s ?? '–';
    case 'attack_spike': return s === 'waf_blocks' ? t('nset.detail.wafBlocks') : s === 'new_bans' ? t('nset.detail.newBans') : '–';
    case 'mode_changed': {
      const m = s ? ctx.mode(s) : null;
      if (!m) return '–';
      const mode = m.mode && MODES.has(m.mode) ? t(`mode.${m.mode as 'normal'}`) : '–';
      return m.actor ? t('nset.detail.modeBy', { mode, actor: m.actor }) : mode;
    }
    case 'update_available':
      if (s?.startsWith('images:')) return t('nset.detail.images');
      return s ? t('nset.detail.version', { version: s.replace(/^v/, '') }) : '–';
    case 'login_failures': return t('nset.detail.dashboard');
    case 'secrets_exported': return t('tr.title');
    case 'attack_mode': return t('nset.detail.allSites');
    case 'dns_failover': return t('nset.detail.dnsRecord');
    case 'backup_overdue': return t('nset.detail.backup');
    case 'waf_update_failed': return t('nset.detail.waf');
    case 'tripwire_hit': return s ?? '–';
    case 'app_vulnerability': return s === SELF_APP ? t('vuln.self') : s ? ctx.site(s) ?? s : '–';
    case 'login_new_country': {
      const p = newCountryParts(s);
      if (!p) return '–';
      const what = 'cc' in p ? countryName(p.cc, t('login.locale') === 'de' ? 'de' : 'en') : t('login.countries', { n: p.count });
      return `${p.site === DASHBOARD_SITE ? t('nset.detail.dashboard') : ctx.site(p.site) ?? p.site} · ${what}`;
    }
    case 'hook_new_sender': case 'hook_refused': return s ? ctx.site(s) ?? s : '–';
    case 'forward_failed': return t('fwd.title');
    default: return '–';
  }
}

/** the rows of "Recent notifications" with their times formatted for this person */
export function recentView(rows: readonly RecentRow[], T: T, ctx: DetailCtx): RecentView[] {
  return rows.map((r) => {
    const res = resultView(r, T);
    return { id: r.id, time: T.f.when(r.ts), event: eventLabel(r.event, T.t), detail: detailText(r, T.t, ctx), channel: r.channel_name, tone: res.tone, result: res.text };
  });
}

/** the "last delivery" column of a channel; failing = the last delivery failed or is failing and waits for its next try */
export function lastView(l: LastDelivery | undefined, { t, f }: T): LastView {
  if (!l) return { tone: 'unknown', text: t('nset.last.none'), when: '', failing: false };
  const when = f.ago(l.ts);
  if (l.status === 'sent') return { tone: 'ok', text: t('nset.last.sent'), when, failing: false };
  if (l.status === 'failed') return { tone: 'bad', text: t('nset.last.failed', { reason: reasonText(l.error, t) }), when, failing: true };
  if (l.error) {
    return { tone: 'bad', text: t('nset.last.failed', { reason: reasonText(l.error, t) }),
      when: l.nextTry !== null ? t('nset.last.nextTry', { when, next: f.until(l.nextTry) }) : when, failing: true };
  }
  return { tone: 'warn', text: t('nset.last.waiting'), when, failing: false };
}
