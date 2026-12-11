// Country names in English and German, decided at build time (scripts/build-countries.mjs, build-world-map.mjs).
// English: Node's region names (what the dashboard showed before). German: i18n-iso-countries, the short common
// form where it has one ("Russland", not "Russische Föderation"), plus a few names it only has in a long or English form.
import countries from 'i18n-iso-countries';
import deLang from 'i18n-iso-countries/langs/de.json' with { type: 'json' };

countries.registerLocale(deLang);
const en = new Intl.DisplayNames(['en'], { type: 'region' });
const DE_OVERRIDE = {
  CD: 'Demokratische Republik Kongo',
  HK: 'Hongkong',
  SY: 'Syrien',
  UM: 'Amerikanische Überseeinseln',
};

export function nameEn(cc) {
  return en.of(cc) ?? cc;
}

export function nameDe(cc) {
  if (DE_OVERRIDE[cc]) return DE_OVERRIDE[cc];
  return countries.getName(cc, 'de', { select: 'alias' }) ?? nameEn(cc);
}

/** every ISO 3166-1 alpha-2 code i18n-iso-countries knows (includes XK), sorted */
export function isoCodes() {
  return Object.keys(countries.getAlpha2Codes()).sort();
}

export { countries };
