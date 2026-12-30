'use client';
// The section links of the settings page. On phones they are one row that scrolls sideways – the current one is
// scrolled into view, so "Stored data" is not hidden off-screen after opening it.
import Link from 'next/link';
import { useT } from '@/lib/i18n/client';
import { useScrollRow } from './useScrollRow';

export function SettingsNav({ tabs, current }: { tabs: { key: string; label: string }[]; current: string }) {
  const { t } = useT();
  const { ref, more } = useScrollRow(current);
  return (
    <nav ref={ref} className="settings-nav" data-more={more} aria-label={t('settings.sectionsLabel')}>
      {tabs.map((t) => (
        <Link key={t.key} href={t.key === 'account' ? '/settings' : `/settings?tab=${t.key}`} aria-current={t.key === current ? 'page' : undefined} scroll={false}>{t.label}</Link>
      ))}
    </nav>
  );
}
