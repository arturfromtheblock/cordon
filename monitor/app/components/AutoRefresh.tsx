'use client';
import { useEffect, useState } from 'react';
import { usePathname, useRouter } from 'next/navigation';
import { useT } from '@/lib/i18n/client';
import { isRefresh, type Appearance } from '@/lib/appearance';

/** Refreshes the view every few seconds – "Live" (2 s, as often as the logs are read) up to 60 s, chosen per person in
 *  Settings › Appearance. Can be paused; pauses automatically in a background tab and while a dialog is open. */
export function AutoRefresh({ seconds: initial = 5 }: { seconds?: number }) {
  const router = useRouter();
  const { t } = useT();
  const [paused, setPaused] = useState(false);
  const [seconds, setSeconds] = useState(initial);
  // the reports of an address are snapshots with their time on them, and reading them again every few seconds would be heavy
  const still = /^\/ip\/[^/]+\/(?:report|abuse)$/.test(usePathname());
  // the setting changes at once, without a reload
  useEffect(() => {
    const on = (e: Event) => { const r = (e as CustomEvent<Appearance>).detail?.refresh; if (isRefresh(r)) setSeconds(r); };
    window.addEventListener('cordon-appearance', on);
    return () => window.removeEventListener('cordon-appearance', on);
  }, []);
  useEffect(() => {
    if (paused || still) return;
    const id = setInterval(() => { if (document.visibilityState === 'visible' && !document.querySelector('[data-dialog-open]')) router.refresh(); }, seconds * 1000);
    return () => clearInterval(id);
  }, [paused, router, seconds, still]);
  if (still) return null;
  const live = seconds <= 2;
  return (
    <button type="button" className="live" onClick={() => setPaused((p) => !p)} aria-pressed={paused} title={paused ? t('refresh.resume') : t('refresh.pause')}>
      <span className={`dot${paused ? ' paused' : ''}`} />
      <span className="txt">{paused ? t('refresh.paused') : live ? t('refresh.live') : t('refresh.every', { n: seconds })}</span>
    </button>
  );
}
