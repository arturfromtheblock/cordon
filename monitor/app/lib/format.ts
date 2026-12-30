// Formatting: 24-hour clock, container time zone. makeFormat builds the formatters for one language (lib/i18n gives
// them out as `f`); the plain exports below are the English ones and stay for existing callers.
import { en, type TKey } from './i18n/en.ts';

const TZ = process.env.TZ || 'Europe/Berlin';

export type IntlLocale = 'en-GB' | 'de-DE';
/** translate one key with {placeholders} – lib/i18n passes its own; the default uses the English texts */
export type Words = (key: TKey, vars?: Record<string, string | number>) => string;
const enWords: Words = (key, vars) => (en[key] as string).replace(/\{(\w+)\}/g, (m, k: string) => (vars && k in vars ? String(vars[k]) : m));

export interface Format {
  n(v: number | null | undefined): string;
  time(ms: number): string;
  hm(ms: number): string;
  day(ms: number): string;
  /** day with the year */
  date(ms: number): string;
  full(ms: number): string;
  /** today → time only, otherwise date + time */
  when(ms: number): string;
  /** "in 8 min", "16 Oct, 14:31" */
  until(ms: number | null): string;
  ago(ms: number | null): string;
  duration(fromMs: number | null): string;
  bytes(b: number | null): string;
  /** "45 min left", "23 h left", "6 days left" – how long until `ms` (an expiry); null = never */
  remaining(ms: number | null, now?: number): string;
}

export function makeFormat(locale: IntlLocale, w: Words = enWords): Format {
  const nf = new Intl.NumberFormat(locale);
  const nf1 = new Intl.NumberFormat(locale, { minimumFractionDigits: 1, maximumFractionDigits: 1 });
  const time = new Intl.DateTimeFormat(locale, { timeZone: TZ, hour: '2-digit', minute: '2-digit', second: '2-digit', hourCycle: 'h23' });
  const hm = new Intl.DateTimeFormat(locale, { timeZone: TZ, hour: '2-digit', minute: '2-digit', hourCycle: 'h23' });
  const dayHm = new Intl.DateTimeFormat(locale, { timeZone: TZ, day: '2-digit', month: 'short', hour: '2-digit', minute: '2-digit', hourCycle: 'h23' });
  const day = new Intl.DateTimeFormat(locale, { timeZone: TZ, day: '2-digit', month: 'short' });
  const date = new Intl.DateTimeFormat(locale, { timeZone: TZ, day: '2-digit', month: 'short', year: 'numeric' });
  const full = new Intl.DateTimeFormat(locale, { timeZone: TZ, day: '2-digit', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit', hourCycle: 'h23' });
  return {
    n: (v) => (v === null || v === undefined ? '–' : nf.format(v)),
    time: (ms) => time.format(ms),
    hm: (ms) => hm.format(ms),
    day: (ms) => day.format(ms),
    date: (ms) => date.format(ms),
    full: (ms) => full.format(ms),
    when(ms) {
      const today = day.format(Date.now()) === day.format(ms);
      return today ? time.format(ms) : dayHm.format(ms);
    },
    until(ms) {
      if (ms === null) return '—';
      const d = ms - Date.now();
      if (d <= 0) return w('fmt.expired');
      if (d < 3600000) return w('fmt.inMin', { n: Math.max(1, Math.round(d / 60000)) });
      if (d < 6 * 3600000) return w('fmt.inH', { n: Math.round(d / 3600000) });
      return dayHm.format(ms);
    },
    ago(ms) {
      if (!ms) return '–';
      const d = Date.now() - ms;
      if (d < 60000) return w('fmt.justNow');
      if (d < 3600000) return w('fmt.minAgo', { n: Math.round(d / 60000) });
      if (d < 86400000) return w('fmt.hAgo', { n: Math.round(d / 3600000) });
      const days = Math.floor(d / 86400000);
      return days === 1 ? w('fmt.dayAgo') : w('fmt.daysAgo', { n: days });
    },
    duration(fromMs) {
      if (!fromMs) return '–';
      const s = Math.max(0, Math.floor((Date.now() - fromMs) / 1000));
      const dd = Math.floor(s / 86400), hh = Math.floor((s % 86400) / 3600), mm = Math.floor((s % 3600) / 60);
      if (dd) return dd === 1 ? w('fmt.durDay', { h: hh }) : w('fmt.durDays', { d: dd, h: hh });
      if (hh) return w('fmt.durHours', { h: hh, m: mm });
      return w('fmt.durMin', { m: mm });
    },
    bytes(b) {
      if (b === null || b === undefined) return '–';
      if (b < 1024 * 1024) return `${Math.round(b / 1024)} KB`;
      if (b < 1024 ** 3) return `${Math.round(b / 1024 / 1024)} MB`;
      return `${nf1.format(b / 1024 ** 3)} GB`;
    },
    remaining(ms, now = Date.now()) {
      if (ms === null) return w('fmt.neverExpires');
      const d = ms - now;
      if (d <= 0) return w('fmt.expired');
      if (d < 3600000) return w('fmt.minLeft', { n: Math.max(1, Math.round(d / 60000)) });
      if (d <= 86400000) return w('fmt.hLeft', { n: Math.round(d / 3600000) });
      const days = Math.floor(d / 86400000);
      return days === 1 ? w('fmt.dayLeft') : w('fmt.daysLeft', { n: days });
    },
  };
}

// English formatters for existing callers (en-GB)
const EN = makeFormat('en-GB');
export const n = EN.n;
export const fTime = EN.time;
export const fHm = EN.hm;
export const fDay = EN.day;
export const fFull = EN.full;
export const fWhen = EN.when;
export const fUntil = EN.until;
export const fAgo = EN.ago;
export const fDuration = EN.duration;
export const fBytes = EN.bytes;
export const fRemaining = EN.remaining;
export const pct = (v: number, max: number) => (max > 0 ? Math.max(0, Math.min(100, Math.round((v / max) * 1000) / 10)) : 0);
