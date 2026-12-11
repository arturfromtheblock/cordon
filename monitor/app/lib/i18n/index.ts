// Languages of the dashboard (English, German). Pure – usable on the server, in client components and in node tests
// (test/i18n.test.ts). Conventions for every page, component and route:
//  - Keys: flat, dotted <area>.<thing> in camelCase ('bans.unbanConfirm', 'settings.tab.people'); each area is one block
//    in en.ts AND de.ts (de.ts is Record<TKey, string>, a missing key fails the typecheck). Placeholders are {name}
//    and must be the same set in both languages (test); a placeholder without a value stays visible as {name}.
//  - Server components, pages, layouts: const { t, f, locale } = await getT() from '@/lib/i18n/server' (React cache:
//    one lookup per request). Client components: const { t, f, locale } = useT() from '@/lib/i18n/client'.
//  - API route handlers: getT() works there too – it reads the session cookie (own setting first, then
//    Accept-Language), so error messages come out in the person's language.
//  - Plurals: `<key>.one` is the singular variant of `<key>`. t(key, vars) uses it when it exists and vars.n is 1 (the
//    number 1 or the text '1' that f.n(1) gives in both languages), otherwise `<key>`. So always pass the count as `n`
//    (n: f.n(count) is fine). A `.one` key must exist in en.ts and de.ts, may use fewer placeholders than its base key
//    (typically without {n}) but no others (test). Older pairs (map.banOne/map.banMany, fw.addressOne/...) pick by hand.
//  - Numbers and dates: f.n, f.bytes, f.time, f.hm, f.day, f.full, f.when, f.until, f.ago, f.duration, f.remaining
//    (en → en-GB, de → de-DE, 24 h). Never call f.day/when/until/full/ago (or anything relative to Date.now) in a
//    client render path – format on the server and pass strings (lib/session-view.ts is the pattern), otherwise
//    server and browser can disagree (hydration error #418). f.n in the browser is fine.
//  - Enum labels in lib files: give them a key (t(`mode.${m}`) type-checks against TKey) or a labelKey field (lib/nav.ts).
//  - Country names: countryName(cc, locale) from lib/country.ts, always with the locale passed explicitly (never
//    .map(countryName)). The names are fixed at build time in scripts/country-names.mjs and generated into
//    lib/iso-countries.ts (build-countries.mjs) and lib/world-map.json (`name` + `de`, build-world-map.mjs) – no Intl
//    lookup at runtime.
//  - German copy: neutral (no du/Sie: "Speichern", "Abmelden", "Eigenes Konto"), short enough for 390 px.
import { en, type TKey } from './en.ts';
import { de } from './de.ts';
import { makeFormat, type Format } from '../format.ts';

export type { TKey };
export const LOCALES = ['en', 'de'] as const;
export type Locale = (typeof LOCALES)[number];
export const DEFAULT_LOCALE: Locale = 'en';
export const isLocale = (v: unknown): v is Locale => typeof v === 'string' && (LOCALES as readonly string[]).includes(v);

/** Settings key of one person's language (removed with the person, lib/users-admin.ts) */
export const localeKey = (userId: number) => `locale:${Math.trunc(userId)}`;

export type Vars = Record<string, string | number>;
export interface T {
  locale: Locale;
  /** the text of `key` with {placeholders} filled; a placeholder without a value stays visible as {name} */
  t(key: TKey, vars?: Vars): string;
  /** numbers and dates for this language (en-GB / de-DE, 24 h) */
  f: Format;
}

const DICTS: Record<Locale, Record<TKey, string>> = { en, de };
const INTL = { en: 'en-GB', de: 'de-DE' } as const;

export function interpolate(text: string, vars?: Vars): string {
  if (!vars) return text;
  return text.replace(/\{(\w+)\}/g, (m, k: string) => (Object.hasOwn(vars, k) ? String(vars[k]) : m));
}

const cache = new Map<Locale, T>();
export function makeT(locale: Locale): T {
  const hit = cache.get(locale);
  if (hit) return hit;
  const dict = DICTS[locale] ?? en;
  const t = (key: TKey, vars?: Vars) => {
    const n = vars?.n;
    const one = (n === 1 || n === '1') ? (`${key}.one` as TKey) : null;
    const k = one && one in en ? one : key;
    return interpolate(dict[k] ?? en[k] ?? k, vars);
  };
  const made: T = { locale, t, f: makeFormat(INTL[locale], t) };
  cache.set(locale, made);
  return made;
}

/** the {placeholder} names in a text, sorted – for the parity test */
export function placeholders(text: string): string[] {
  return [...new Set([...text.matchAll(/\{(\w+)\}/g)].map((m) => m[1]))].sort();
}

/** Accept-Language → 'de' when German is preferred over English (higher q, or listed first at the same q), else 'en'.
 *  Other languages are ignored; a malformed header gives 'en'. */
export function localeFromAcceptLanguage(header: string | null | undefined): Locale {
  if (!header || header.length > 1000) return DEFAULT_LOCALE;
  const best: Partial<Record<Locale, { q: number; at: number }>> = {};
  header.split(',').slice(0, 50).forEach((part, at) => {
    const [tag, ...params] = part.trim().split(';');
    const lang = tag.trim().toLowerCase().split('-')[0];
    if (!isLocale(lang)) return;
    let q = 1;
    for (const p of params) {
      if (!/^\s*q\s*=/i.test(p)) continue;
      const m = /^\s*q\s*=\s*([01](?:\.\d{0,3})?)\s*$/i.exec(p);
      q = m ? Number(m[1]) : NaN; // a malformed weight drops the entry
    }
    if (!(q > 0) || q > 1) return;
    const cur = best[lang];
    if (!cur || q > cur.q) best[lang] = { q, at };
  });
  const d = best.de, e = best.en;
  if (!d) return 'en';
  if (!e) return 'de';
  return d.q > e.q || (d.q === e.q && d.at < e.at) ? 'de' : 'en';
}
