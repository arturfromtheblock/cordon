'use client';
// Settings › Your account › Language: saves for the account, then renders the page again in the new language.
import { useState, useTransition } from 'react';
import { useRouter } from 'next/navigation';
import { Seg } from '@/components/Seg';
import { useT } from '@/lib/i18n/client';
import { LOCALES, type Locale } from '@/lib/i18n';

export function LanguageSetting() {
  const { t, locale } = useT();
  const router = useRouter();
  const [busy, start] = useTransition();
  const [sel, setSel] = useState<Locale>(locale);
  const [error, setError] = useState('');
  const choose = async (next: Locale) => {
    if (next === sel) return;
    setError('');
    setSel(next);
    try {
      const r = await fetch('/api/me/locale', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ locale: next }) });
      if (!r.ok) throw new Error('save');
      start(() => router.refresh());
    } catch {
      setSel(locale);
      setError(t('language.failed'));
    }
  };
  return (
    <>
      {/* the segment keeps its own width instead of filling the card */}
      <div style={{ display: 'flex' }}><Seg label={t('language.label')} items={LOCALES.map((l) => ({ key: l, label: t(`language.${l}`), current: sel === l, disabled: busy, onClick: () => void choose(l) }))} /></div>
      {error ? <p className="error" role="alert">{error}</p> : null}
    </>
  );
}
