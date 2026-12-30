// Notification texts: turns a transition into { subject, text, json, priority } in the channel's language.
// Content rules: only whitelisted data fields per event get in (site name or id, counts, days left, version, image names,
// mode, actor, reason, tripwire name and its note, status code, container name, package names with versions, times as ISO UTC; for a sign-in from a new country also its address and country; for a webhook path the path as entered in Cordon and the sender's address). No other addresses, no tokens, request content or query
// strings: anything not listed in `facts()` is dropped. The only free text is the reason of a mode change (a person typed
// it): control characters are removed and it is cut to 200 characters.
// Pure: the time comes from the caller, the version from APP_VERSION (the same variable /api/health reports).
import { wafFailKey, wafKeepsKey } from '../waf-auto.ts';
import type { T } from '../i18n/index.ts';
import type { TKey } from '../i18n/en.ts';
import { URGENT, type EventKey, type Finding } from './config.ts';
import type { Transition } from './state.ts';
import { DASHBOARD_CERT, MAIN_CERT } from './rules.ts';
import { SELF_APP } from '../vulns.ts';
import net from 'node:net';
import { countryName } from '../country.ts';
import { DASHBOARD_SITE } from '../login-country.ts';
import { REFUSED_WHY } from '../hook-senders.ts';
import { packageLines } from './vuln-rule.ts';

export type Translate = T['t'];
export interface Message { subject: string; text: string; json: MessageJson; priority: 'default' | 'high' }
export interface MessageJson { event: string; state: 'raised' | 'recovered' | 'reminder'; site: string | null; title: string; text: string; time: string; version: string }

const REASON_MAX = 200, NAME_MAX = 100, DIGEST_MAX = 50, COUNTRY_LINES = 20, SENDER_LINES = 20;
const CONTROL = /[\p{Cc}\p{Zl}\p{Zp}]/gu;

/** one line of plain text: control characters become spaces, runs of blanks collapse, cut to `max` characters */
function line(v: unknown, max: number): string {
  return String(v ?? '').replace(CONTROL, ' ').replace(/\s+/g, ' ').trim().slice(0, max);
}
const num = (v: unknown): number => (typeof v === 'number' && Number.isFinite(v) ? Math.max(0, Math.trunc(v)) : 0);
const iso = (ms: number): string => new Date(ms).toISOString();
const isoSecond = (ms: unknown): string => (typeof ms === 'number' && Number.isFinite(ms) ? iso(ms).replace(/\.\d+Z$/, 'Z') : '');
const version = (): string => line(process.env.APP_VERSION || 'dev', 40);
const key = (k: string) => k as TKey;

interface Facts { site: string | null; vars: Record<string, string | number> }

/** the whitelisted facts of a finding: `site` for the webhook (null when not site related), `vars` for the texts */
function facts(t: Translate, f: Finding): Facts {
  const d = f.data;
  const subject = line(f.subject, NAME_MAX);
  const lang = t(key('login.locale')) === 'de' ? 'de' : 'en';
  const ipOf = (v: unknown) => (typeof v === 'string' && net.isIP(v) ? v : '-');
  switch (f.event) {
    case 'target_down': {
      const name = line(d.name, NAME_MAX) || subject;
      return { site: subject || null, vars: { site: name, fails: num(d.fails), since: isoSecond(d.since), status: num(d.status) } };
    }
    case 'cert_expiring':
    case 'cert_renew_failed': {
      // the fixed certificates (rules.ts MAIN_CERT, DASHBOARD_CERT) are not sites; a site id never starts with "_"
      const fixed = f.event === 'cert_expiring' && (f.subject === MAIN_CERT || f.subject === DASHBOARD_CERT);
      const label = f.subject === MAIN_CERT ? t(key('notify.cert.main')) : t(key('nset.detail.dashboardCert'));
      return { site: fixed ? null : subject || null, vars: { site: fixed ? label : subject, n: num(d.days) } };
    }
    case 'service_down':
      return { site: null, vars: { service: subject, seconds: num(d.seconds) } };
    case 'attack_spike':
      return { site: null, vars: { count: num(d.count), minutes: num(d.minutes) } };
    case 'mode_changed':
      return { site: null, vars: { mode: line(d.mode, 30), actor: line(d.actor, NAME_MAX), reason: line(d.reason, REASON_MAX) } };
    case 'secrets_exported':
      return { site: null, vars: { actor: line(d.actor, NAME_MAX), time: isoSecond(d.at) } };
    case 'update_available':
      return { site: null, vars: { version: line(d.version, 40), images: line(d.images, 200).split(',').map((s) => s.trim()).filter(Boolean).join(', ') } };
    case 'login_failures':
      return { site: null, vars: { count: num(d.count), minutes: num(d.minutes) } };
    case 'waf_update_failed':
      return { site: null, vars: { reason: t(wafFailKey(d.code)), then: t(wafKeepsKey(d.code)) } };
    case 'app_vulnerability': {
      const self = f.subject === SELF_APP;
      return { site: self ? null : subject || null, vars: { site: self ? t(key('vuln.self')) : line(d.name, NAME_MAX) || subject, sites: line(d.names, 400) || line(d.name, NAME_MAX) || subject, n: num(d.count), list: packageLines(t, d.packages) } };
    }
    case 'tripwire_hit': {
      const site = line(d.site, NAME_MAX);
      return { site: site || null, vars: { name: line(d.name, NAME_MAX), note: line(d.note, REASON_MAX), site } };
    }
    case 'login_new_country': {
      const own = d.id === DASHBOARD_SITE;
      const name = own ? t(key('login.dashboard')) : line(d.site, NAME_MAX), site = own ? null : line(d.id, NAME_MAX) || null;
      if (typeof d.list === 'string') return { site, vars: { site: name, n: num(d.flood === 1 ? d.total : d.count), total: num(d.total), list: countryLines(t, d.list, (cc) => countryName(cc, lang), ipOf) } };
      return { site, vars: { site: name, country: countryName(line(d.cc, 2), lang), ip: ipOf(d.ip), time: isoSecond(d.at) } };
    }
    case 'hook_new_sender': {
      const before = line(d.known, 400).split(',').filter((ip) => net.isIP(ip)).join(', ');
      return { site: subject || null, vars: { site: line(d.site, NAME_MAX) || subject, n: num(d.count), list: senderLines(t, d.list, (cc) => countryName(cc, lang)),
        known: before ? t(key('notify.hookNewSender.known'), { list: before }) : t(key('notify.hookNewSender.none')) } };
    }
    case 'hook_refused': {
      const why = (REFUSED_WHY as readonly unknown[]).includes(d.why) ? String(d.why) : 'other';
      return { site: subject || null, vars: { site: line(d.site, NAME_MAX) || subject, n: num(d.count), path: pathName(d.path), ip: ipOf(d.ip), time: isoSecond(d.at),
        why: t(key(`notify.hookRefused.why.${why}`)) } };
    }
    case 'attack_mode':
    case 'forward_failed':
    case 'dns_failover':
    case 'backup_overdue':
      return { site: null, vars: {} };
  }
}

/** a webhook path as entered in Cordon (letters, digits and . _ ~ - * /), anything else is left out */
const pathName = (v: unknown): string => (typeof v === 'string' && /^\/[A-Za-z0-9._~*/-]{0,199}$/.test(v) ? v : '-');

/** the new senders of a webhook message, one line each */
function senderLines(t: Translate, raw: unknown, name: (cc: string) => string): string {
  let list: unknown;
  try { list = JSON.parse(String(raw)); } catch { return ''; }
  const ok = (Array.isArray(list) ? list as { ip?: unknown; cc?: unknown; path?: unknown; at?: unknown }[] : []).filter((x) => typeof x?.ip === 'string' && net.isIP(x.ip));
  const lines = ok.slice(0, SENDER_LINES).map((x) => t(key('notify.hookNewSender.line'), { ip: x.ip as string, path: pathName(x.path), time: isoSecond(x.at),
    country: typeof x.cc === 'string' && /^[A-Z]{2}$/.test(x.cc) ? name(x.cc) : t(key('notify.hookNewSender.noCountry')) }));
  if (ok.length > SENDER_LINES) lines.push(t(key('notify.hookNewSender.more'), { n: ok.length - SENDER_LINES }));
  return lines.join('\n');
}

/** the list of a message about several new countries, one line each; anything that is not a country, an address or a time is left out */
function countryLines(t: Translate, raw: string, name: (cc: string) => string, ip: (v: unknown) => string): string {
  let list: unknown;
  try { list = JSON.parse(raw); } catch { return ''; }
  const ok = (Array.isArray(list) ? list as { cc?: unknown; ip?: unknown; at?: unknown }[] : []).filter((x) => typeof x?.cc === 'string' && /^[A-Z]{2}$/.test(x.cc));
  const lines = ok.slice(0, COUNTRY_LINES).map((x) => t(key('notify.loginNewCountry.line'), { country: name(x.cc as string), ip: ip(x.ip), time: isoSecond(x.at) }));
  const rest = ok.slice(COUNTRY_LINES);
  if (rest.length) lines.push(t(key('notify.loginNewCountry.more'), { n: rest.length, list: rest.map((x) => name(x.cc as string)).join(', ') }));
  return lines.join('\n');
}

const camel = (s: string) => s.replace(/_(\w)/g, (_, c: string) => c.toUpperCase());

/** the i18n keys of subject and text for one transition (event names in camelCase: key segments are letters only) */
function keysFor(event: EventKey, kind: Transition['kind'], f: Finding): { subject: string; text: string } {
  const p = `notify.${camel(event)}`;
  const d = f.data;
  switch (event) {
    case 'cert_expiring':
      if (kind === 'recovered') return { subject: `${p}.recovered.subject`, text: `${p}.recovered.text` };
      return { subject: kind === 'reminder' ? `${p}.reminder.subject` : `${p}.raised.subject`, text: d.expired === 1 ? `${p}.expired.text` : `${p}.raised.text` };
    case 'service_down':
      if (kind === 'recovered') return { subject: `${p}.recovered.subject`, text: `${p}.recovered.text` };
      return { subject: `${p}.raised.subject`, text: d.unhealthy === 1 ? `${p}.unhealthy.text` : `${p}.raised.text` };
    case 'attack_spike':
      return { subject: `${p}.raised.subject`, text: `${p}.${f.subject === 'new_bans' ? 'newBans' : 'wafBlocks'}.text` };
    case 'attack_mode':
      if (kind === 'recovered') return { subject: `${p}.recovered.subject`, text: `${p}.recovered.text` };
      return { subject: `${p}.raised.subject`, text: `${p}.${d.auto === 1 ? 'auto' : 'raised'}.text` };
    case 'update_available':
      return { subject: `${p}.raised.subject`, text: f.subject?.startsWith('images:') ? `${p}.images.text` : `${p}.raised.text` };
    case 'tripwire_hit':
      return { subject: `${p}.raised.subject`, text: `${p}.${d.name ? 'raised' : 'unnamed'}.text` };
    case 'app_vulnerability':
      return { subject: d.exploited === 1 ? `${p}.exploited.subject` : `${p}.raised.subject`, text: `${p}.${f.subject === SELF_APP ? 'self' : 'raised'}.text` };
    case 'login_new_country':
      if (typeof d.list !== 'string') return { subject: `${p}.raised.subject`, text: `${p}.raised.text` };
      return { subject: `${p}.many.subject`, text: `${p}.${d.flood === 1 ? 'flood' : 'many'}.text` };
    default:
      return { subject: `${p}.${kind === 'recovered' ? 'recovered' : 'raised'}.subject`, text: `${p}.${kind === 'recovered' ? 'recovered' : 'raised'}.text` };
  }
}

export function buildMessage(t: Translate, tr: Transition, now: number): Message {
  const f = tr.finding;
  const { site, vars } = facts(t, f);
  const k = keysFor(f.event, tr.kind, f);
  const subject = line(t(key(k.subject), vars), 200);
  let text = t(key(k.text), vars);
  if (f.event === 'target_down' && tr.kind === 'raised' && vars.status) text += ' ' + t(key('notify.detail.status'), { status: vars.status });
  if (f.event === 'mode_changed' && vars.reason) text += ' ' + t(key('notify.detail.reason'), { reason: vars.reason });
  if (f.event === 'tripwire_hit' && vars.site) text += ' ' + t(key('notify.detail.site'), { site: vars.site });
  if (f.event === 'tripwire_hit' && vars.note) text += ' ' + t(key('notify.detail.placed'), { note: vars.note });
  const json: MessageJson = { event: f.event, state: tr.kind, site, title: subject, text, time: iso(now), version: version() };
  return { subject, text, json, priority: tr.kind === 'raised' && (URGENT.has(f.event) || f.event === 'app_vulnerability' && f.data.exploited === 1) ? 'high' : 'default' };
}

export function testMessage(t: Translate, now: number): Message {
  const subject = t(key('notify.test.subject')), text = t(key('notify.test.text'));
  return { subject, text, json: { event: 'test', state: 'raised', site: null, title: subject, text, time: iso(now), version: version() }, priority: 'default' };
}

/** one message for the messages a channel held back during its quiet hours: `title` is the held subject, `time` ISO UTC */
export function digestMessage(t: Translate, items: readonly { title: string; time: string }[], now: number): Message {
  const shown = items.slice(0, DIGEST_MAX);
  const lines = [t(key('notify.digest.intro')), ...shown.map((i) => t(key('notify.digest.line'), { time: line(i.time, 30), title: line(i.title, 200) }))];
  if (items.length > shown.length) lines.push(t(key('notify.digest.more'), { count: items.length - shown.length }));
  const subject = t(key('notify.digest.subject'), { count: items.length }), text = lines.join('\n');
  return { subject, text, json: { event: 'digest', state: 'raised', site: null, title: subject, text, time: iso(now), version: version() }, priority: 'default' };
}
