// Why a request shows up in the live events and the error lists – the text after the status code. Pure, only type
// imports – tested in test/req-reason.test.ts (lib/queries.ts cannot be loaded in node --test).
import type { T } from './i18n/index.ts';

export type ReasonInput = { status: number; method: string | null; uri: string | null; geo: number | null; ban: number | null; mode: number | null; uar: number | null; bot: string | null };

export function reqReason(e: ReasonInput, t: T['t']): string {
  if (e.status === 400 && !e.method) {
    // TLS without a server name fails in the handshake, before nginx reaches the ban check – the line still carries
    // ban= (looked up from the address when the line is written), so a banned scanner is named as such
    if (e.ban === 1) return `${t('evt.bannedIp')} · ${t('evt.tlsNoSni')}`;
    if (e.ban === 2) return `${t('evt.threatList')} · ${t('evt.tlsNoSni')}`;
    return t('evt.tlsNoSni');
  }
  if (e.status === 429) return t('evt.rateLimit');
  // the bot check's own answers: refused without a check page (no page view), forged solution
  if (e.bot === 'd') return t('evt.botRefused');
  if (e.bot === 'f') return t('evt.botForged');
  if (e.status === 444) {
    // uar=1 is only logged when nothing else (ban, country, mode) refused the request
    if (e.uar === 1) return t('evt.userAgent');
    if (e.ban === 1) return t('evt.bannedIp');
    if (e.ban === 2) return t('evt.threatList');
    if (e.geo === 0) return t('evt.countryBlocked');
    if (e.mode === 444) return t('evt.lockdown');
    return t('evt.probe');
  }
  if (e.status >= 500) return t('evt.serverError');
  return '';
}

export function reqMessage(e: ReasonInput, t: T['t']): string {
  const path = e.uri ? `${e.method ?? ''} ${e.uri}`.trim() : '';
  const why = reqReason(e, t);
  if (e.status === 400 && !e.method) return why;
  return why ? `${why} · ${path}` : path;
}
