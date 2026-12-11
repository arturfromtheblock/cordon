'use client';
// Language in client components: the root layout passes only the locale string; both dictionaries are imported
// statically, so server and browser render the same text (no Intl-generated names in the browser).
import { createContext, useContext } from 'react';
import { DEFAULT_LOCALE, makeT, type Locale, type T } from './index';

const Ctx = createContext<Locale>(DEFAULT_LOCALE);

export function I18nProvider({ locale, children }: { locale: Locale; children: React.ReactNode }) {
  return <Ctx.Provider value={locale}>{children}</Ctx.Provider>;
}

export function useT(): T {
  return makeT(useContext(Ctx));
}
