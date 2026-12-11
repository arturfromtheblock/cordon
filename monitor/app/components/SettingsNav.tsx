'use client';
// The section links of the settings page. On phones they are one row that scrolls sideways – the current one is
// scrolled into view, so "Stored data" is not hidden off-screen after opening it.
import Link from 'next/link';
import { useEffect, useRef, useState } from 'react';
import { useT } from '@/lib/i18n/client';

export function SettingsNav({ tabs, current }: { tabs: { key: string; label: string }[]; current: string }) {
  const ref = useRef<HTMLElement>(null);
  const { t } = useT();
  const [more, setMore] = useState<'left' | 'right' | 'both' | undefined>(undefined);
  useEffect(() => {
    const nav = ref.current;
    const a = nav?.querySelector<HTMLElement>('[aria-current="page"]');
    if (nav && a && nav.scrollWidth > nav.clientWidth) nav.scrollLeft = a.offsetLeft - (nav.clientWidth - a.offsetWidth) / 2;
  }, [current]);
  // which side has tabs off-screen (fades that edge, see globals.css)
  useEffect(() => {
    const nav = ref.current;
    if (!nav) return;
    const check = () => {
      const l = nav.scrollLeft > 2, r = nav.scrollLeft + nav.clientWidth < nav.scrollWidth - 2;
      setMore(l && r ? 'both' : l ? 'left' : r ? 'right' : undefined);
    };
    check();
    nav.addEventListener('scroll', check, { passive: true });
    const ro = new ResizeObserver(check);
    ro.observe(nav);
    return () => { nav.removeEventListener('scroll', check); ro.disconnect(); };
  }, [current]);
  return (
    <nav ref={ref} className="settings-nav" data-more={more} aria-label={t('settings.sectionsLabel')}>
      {tabs.map((t) => (
        <Link key={t.key} href={t.key === 'account' ? '/settings' : `/settings?tab=${t.key}`} aria-current={t.key === current ? 'page' : undefined} scroll={false}>{t.label}</Link>
      ))}
    </nav>
  );
}
