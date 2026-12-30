'use client';
import { useRef, useState } from 'react';
import { useRouter } from 'next/navigation';
import { startAuthentication } from '@simplewebauthn/browser';
import { useT } from '@/lib/i18n/client';

/** rule: at least one role may only sign in with a passkey; only: the dashboard's own domain, no password at all */
export function LoginForm({ passkeys = false, rule = false, only = false }: { passkeys?: boolean; rule?: boolean; only?: boolean }) {
  const router = useRouter();
  const { t } = useT();
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  // set synchronously: `busy` disables the buttons only after the next render, so two submits in quick succession
  // (iOS password AutoFill + a tap, Enter + click) each created a session
  const inFlight = useRef(false);
  async function submit(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    if (inFlight.current) return;
    inFlight.current = true;
    const f = new FormData(e.currentTarget);
    setBusy(true); setError(null);
    let ok = false;
    try {
      const res = await fetch('/api/auth/login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ email: f.get('email'), password: f.get('password') }) });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) { setError(data.error || t('login.failed')); return; }
      ok = true;
      router.replace('/');
      router.refresh();
    } catch {
      setError(t('login.failed'));
    } finally {
      setBusy(false);
      // after success the page changes; the lock stays so a late second submit cannot sign in again
      if (!ok) inFlight.current = false;
    }
  }
  async function passkey() {
    if (inFlight.current) return;
    inFlight.current = true;
    setBusy(true); setError(null);
    try {
      const post = async (body: unknown) => {
        const res = await fetch('/api/auth/passkey', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(data.error || t('login.failed'));
        return data;
      };
      const { options } = await post({ step: 'options' });
      const response = await startAuthentication({ optionsJSON: options });
      await post({ step: 'verify', response });
      router.replace('/');
      router.refresh();
    } catch (err) {
      inFlight.current = false;
      setError((err as Error).name === 'NotAllowedError' ? t('login.cancelled') : (err as Error).message);
    } finally { setBusy(false); }
  }
  if (only) {
    return (
      <div style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
        <button type="button" className="btn primary lg" disabled={busy} onClick={passkey}>{t('login.passkey')}</button>
        {error ? <p className="error" role="alert">{error}</p> : null}
        <p className="hint">{t('login.onlyHint')}</p>
      </div>
    );
  }
  return (
    <form onSubmit={submit} style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
      {passkeys ? (
        <>
          <button type="button" className="btn primary lg" disabled={busy} onClick={passkey}>{t('login.passkey')}</button>
          <span className="faint small" style={{ textAlign: 'center' }}>{t('login.or')}</span>
        </>
      ) : null}
      <div className="field">
        <label htmlFor="email">{t('login.email')}</label>
        <input id="email" name="email" type="email" className="input" autoComplete="username" required autoFocus={!passkeys} />
      </div>
      <div className="field">
        <label htmlFor="password">{t('login.password')}</label>
        <input id="password" name="password" type="password" className="input" autoComplete="current-password" required />
      </div>
      {error ? <p className="error" role="alert">{error}</p> : null}
      <button type="submit" className={`btn lg${passkeys ? '' : ' primary'}`} disabled={busy}>{busy ? t('login.signingIn') : t('login.title')}</button>
      <p className="hint">{t('login.hint')}{rule ? ` ${t('login.hintRule')}` : ''}</p>
    </form>
  );
}
