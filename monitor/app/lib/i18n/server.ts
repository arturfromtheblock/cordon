// Language on the server: the signed-in person's setting (settings key locale:<user id>), else the browser's
// Accept-Language (sign-in, invitation and reset pages), else English. Works in pages, layouts and API route handlers.
import { cache } from 'react';
import { headers } from 'next/headers';
import { currentUser } from '../auth';
import { setSetting, setting } from '../db';
import { DEFAULT_LOCALE, isLocale, localeFromAcceptLanguage, localeKey, makeT, type Locale, type T } from './index';

/** the stored language of one person, or null when none was chosen */
export function readLocale(userId: number | null | undefined): Locale | null {
  if (!userId) return null;
  const v = setting(localeKey(userId));
  return isLocale(v) ? v : null;
}

export function saveLocale(userId: number, locale: Locale) {
  if (!isLocale(locale)) throw new Error('unknown locale');
  setSetting(localeKey(userId), locale);
}

/** once per request (React cache): person's setting → Accept-Language → English; any failure → English */
export const getLocale = cache(async (): Promise<Locale> => {
  try {
    const u = await currentUser();
    const own = readLocale(u?.id);
    if (own) return own;
    return localeFromAcceptLanguage((await headers()).get('accept-language'));
  } catch {
    return DEFAULT_LOCALE;
  }
});

export async function getT(): Promise<T> {
  return makeT(await getLocale());
}
