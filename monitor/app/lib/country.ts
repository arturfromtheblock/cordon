import { COUNTRY_NAMES } from './iso-countries.ts';
import { makeT, type Locale } from './i18n/index.ts';

/** Country name in English (default) or German, from the table generated at build time (lib/iso-countries.ts) –
 *  no Intl lookup, so a client component renders the same text as the server. Unknown codes are shown as they are. */
export function countryName(cc: string | null | undefined, locale: Locale = 'en'): string {
  if (!cc) return makeT(locale).t('country.unknown');
  if (cc === 'LAN') return makeT(locale).t('country.lan');
  if (cc === 'VPN') return 'VPN';
  const names = COUNTRY_NAMES[cc.toUpperCase()];
  if (!names) return cc;
  return locale === 'de' ? names[1] : names[0];
}

/** Flag emoji from the two-letter ISO code – empty for LAN/VPN/unknown */
export function flagEmoji(cc: string | null | undefined): string {
  if (!cc || !/^[A-Za-z]{2}$/.test(cc)) return '';
  const base = 0x1f1e6;
  return String.fromCodePoint(...[...cc.toUpperCase()].map((ch) => base + ch.charCodeAt(0) - 65));
}
