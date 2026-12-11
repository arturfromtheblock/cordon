import type { Metadata, Viewport } from 'next';
import '@fontsource/inter/400.css';
import '@fontsource/inter/500.css';
import '@fontsource/inter/600.css';
import './globals.css';
import { currentUser } from '@/lib/auth';
import { readAppearance } from '@/lib/appearance-store';
import { DEFAULT_APPEARANCE, type Appearance } from '@/lib/appearance';
import { PAGE_BG } from '@/lib/themes';
import { getLocale } from '@/lib/i18n/server';
import { I18nProvider } from '@/lib/i18n/client';

export const metadata: Metadata = { title: 'Cordon', applicationName: 'Cordon', robots: { index: false, follow: false }, appleWebApp: { title: 'Cordon', statusBarStyle: 'black-translucent' } };

/** the signed-in user's light/dark mode; the sign-in page (and any failure) uses the default */
async function appearance(): Promise<Appearance> {
  try {
    const u = await currentUser();
    return readAppearance(u?.id);
  } catch {
    return { ...DEFAULT_APPEARANCE };
  }
}

export async function generateViewport(): Promise<Viewport> {
  const a = await appearance();
  const themeColor = a.mode === 'system'
    ? [{ media: '(prefers-color-scheme: light)', color: PAGE_BG.light }, { media: '(prefers-color-scheme: dark)', color: PAGE_BG.dark }]
    : PAGE_BG[a.mode];
  return { themeColor, width: 'device-width', initialScale: 1, viewportFit: 'cover' };
}

export default async function RootLayout({ children }: { children: React.ReactNode }) {
  const a = await appearance();
  const locale = await getLocale();
  return (
    <html lang={locale} data-mode={a.mode} data-anim={a.anim} data-map={a.map} data-nav={a.nav} style={{ '--glass-n': a.glass } as React.CSSProperties}>
      <body><I18nProvider locale={locale}>{children}</I18nProvider></body>
    </html>
  );
}
