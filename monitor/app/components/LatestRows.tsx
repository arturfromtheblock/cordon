'use client';
// Under the overview's "Latest requests": how many requests the table holds (10 / 25 / 50 / 100). The table keeps its
// height – more rows scroll inside it. Saved per person with the other appearance settings (POST /api/me/appearance,
// no password: it only changes the own view); the page is then rendered again.
import { useEffect, useState } from 'react';
import { useRouter } from 'next/navigation';
import { LATEST_OPTIONS, type LatestN } from '@/lib/appearance';
import { useT } from '@/lib/i18n/client';
import { Seg } from './Seg';

export function LatestRows({ current }: { current: LatestN }) {
  const router = useRouter();
  const { t } = useT();
  const [n, setN] = useState(current);
  const [error, setError] = useState(false);
  // the server's value wins after every refresh (another tab or device may have changed it)
  useEffect(() => { setN(current); }, [current]);
  const pick = async (v: LatestN) => {
    if (v === n) return;
    const before = n;
    setN(v);
    setError(false);
    try {
      const r = await fetch('/api/me/appearance', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ latest: v }) });
      if (!r.ok) throw new Error('refused');
      router.refresh();
    } catch {
      setN(before);
      setError(true);
    }
  };
  return (
    <span className="pager-per">
      {error ? <span className="small" role="alert" style={{ color: 'var(--waf-text)' }}>{t('gear.saveFailed')}</span> : null}
      <span className="small faint" aria-hidden="true">{t('pager.rows')}</span>
      <Seg size="sm" label={t('overview.latestRows')} items={LATEST_OPTIONS.map((o) => ({ key: String(o), label: String(o), current: o === n, onClick: () => void pick(o) }))} />
    </span>
  );
}
