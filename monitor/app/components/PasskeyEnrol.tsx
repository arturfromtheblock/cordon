'use client';
// First passkey of a person whose role allows sign-in only with a passkey (lib/passkey-rule.ts): shown by the dashboard
// layout instead of everything else until it exists. Same requests as Settings › Account (PasskeyAdmin).
import { useState } from 'react';
import { useRouter } from 'next/navigation';
import { startRegistration } from '@simplewebauthn/browser';
import { useT } from '@/lib/i18n/client';

export function PasskeyEnrol({ enabled, reason }: { enabled: boolean; reason: string | null }) {
  const router = useRouter();
  const { t } = useT();
  const [name, setName] = useState('');
  const [pw, setPw] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function add(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true); setError(null);
    const post = async (body: unknown) => {
      const res = await fetch('/api/passkeys', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
      const data = await res.json().catch(() => ({}));
      if (!res.ok || data.ok === false) throw new Error(data.error || t('ui.errorStatus', { status: res.status }));
      return data;
    };
    try {
      const { options } = await post({ step: 'options', password: pw });
      const response = await startRegistration({ optionsJSON: options });
      await post({ step: 'verify', name: name || t('pk.defaultName'), response });
      router.refresh();
    } catch (err) {
      setError((err as Error).name === 'NotAllowedError' ? t('login.cancelled') : (err as Error).message);
      setBusy(false);
    }
  }
  async function signOut() {
    try { await fetch('/api/auth/logout', { method: 'POST' }); } finally { router.replace('/login'); router.refresh(); }
  }

  return (
    <form onSubmit={add} style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
      {enabled ? (
        <>
          <div className="field"><label htmlFor="enrol-name">{t('ui.name')}</label>
            <input id="enrol-name" className="input" maxLength={60} placeholder={t('pk.namePlaceholder')} value={name} onChange={(e) => setName(e.target.value)} /></div>
          <div className="field"><label htmlFor="enrol-pw">{t('ui.password')}</label>
            <input id="enrol-pw" className="input" type="password" autoComplete="current-password" required value={pw} onChange={(e) => setPw(e.target.value)} /></div>
        </>
      ) : <p className="note bad">{t('enrol.unavailable', { reason: reason ?? '' })}</p>}
      {error ? <p className="error" role="alert">{error}</p> : null}
      {enabled ? <button type="submit" className="btn primary lg" disabled={busy}>{busy ? t('pk.waiting') : t('enrol.create')}</button> : null}
      <button type="button" className="btn ghost" onClick={() => void signOut()}>{t('enrol.signOut')}</button>
    </form>
  );
}
