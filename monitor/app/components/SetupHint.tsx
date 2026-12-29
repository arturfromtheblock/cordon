'use client';
// Header: the way back to the setup assistant while it is open (admins only, decided in the layout); not on its own page.
import Link from 'next/link';
import { usePathname } from 'next/navigation';
import { useT } from '@/lib/i18n/client';

export function SetupHint() {
  const { t } = useT();
  if (usePathname() === '/setup') return null;
  return <Link href="/setup" className="update-hint" title={t('setup.hintTitle')}>{t('setup.hint')}</Link>;
}
