'use client';
import { useState } from 'react';
import { useRouter } from 'next/navigation';
import { useT } from '@/lib/i18n/client';

/** initial: after the first sign-in (no old password) · change: in the settings */
export function PasswordForm({ mode, minLength }: { mode: 'initial' | 'change'; minLength: number }) {
  const router = useRouter();
  const { t } = useT();
  const [pw, setPw] = useState('');
  const [pw2, setPw2] = useState('');
  const [current, setCurrent] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [ok, setOk] = useState(false);
  const [busy, setBusy] = useState(false);
  const strength = Math.min(4, (pw.length >= minLength ? 1 : 0) + (/[a-z]/.test(pw) && /[A-Z]/.test(pw) ? 1 : 0) + (/\d/.test(pw) ? 1 : 0) + (/[^A-Za-z0-9]/.test(pw) || pw.length >= 20 ? 1 : 0));
  const words = [t('pw.tooShort'), t('pw.weak'), t('pw.fair'), t('pw.good'), t('pw.strong')];

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setError(null); setOk(false);
    if (pw !== pw2) { setError(t('ui.pwMismatch')); return; }
    setBusy(true);
    const res = await fetch('/api/auth/password', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ password: pw, current }) });
    const data = await res.json().catch(() => ({}));
    setBusy(false);
    if (!res.ok) { setError(data.error || t('ui.errorStatus', { status: res.status })); return; }
    setOk(true); setPw(''); setPw2(''); setCurrent('');
    router.refresh();
  }

  return (
    <form onSubmit={submit} style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
      {mode === 'change' ? (
        <div className="field">
          <label htmlFor="pw-cur">{t('pw.current')}</label>
          <input id="pw-cur" className="input" type="password" autoComplete="current-password" required value={current} onChange={(e) => setCurrent(e.target.value)} />
        </div>
      ) : null}
      <div className="field">
        <label htmlFor="pw-new">{t('ui.pwNew')}</label>
        <input id="pw-new" className="input" type="password" autoComplete="new-password" required minLength={minLength} value={pw} onChange={(e) => setPw(e.target.value)} aria-describedby="pw-hint" />
        <div className="strength" aria-hidden="true" style={{ marginTop: 4 }}>{[0, 1, 2, 3].map((i) => <span key={i} className={i < strength ? 'on' : undefined} />)}</div>
        <span id="pw-hint" className="hint">{pw ? `${pw.length < minLength ? words[0] : words[strength]}. ` : ''}{t('ui.pwMinHint', { min: minLength })}</span>
      </div>
      <div className="field">
        <label htmlFor="pw-new2">{t('ui.pwRepeat')}</label>
        <input id="pw-new2" className="input" type="password" autoComplete="new-password" required value={pw2} onChange={(e) => setPw2(e.target.value)} />
      </div>
      {error ? <p className="error" role="alert">{error}</p> : null}
      {ok && mode === 'change' ? <p className="success" role="status">{t('pw.changed')}</p> : null}
      <button type="submit" className="btn primary lg" disabled={busy}>{busy ? t('ui.saving') : mode === 'initial' ? t('pw.saveContinue') : t('pw.save')}</button>
    </form>
  );
}
