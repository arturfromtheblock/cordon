'use client';
// /invite and /reset: the token is in the URL fragment (never sent to the server with the page request). It is read
// once, removed from the address bar, checked with the API ({ step: 'check' }) and redeemed with the new password.
import { useEffect, useState } from 'react';
import { useRouter } from 'next/navigation';
import { useT } from '@/lib/i18n/client';

export function LinkPasswordForm({ kind, minLength }: { kind: 'invite' | 'reset'; minLength: number }) {
  const router = useRouter();
  const { t } = useT();
  const UNREACHABLE = t('link.unreachable');
  // in state, not only in the address bar: the fragment is cleared at once, and "Try again" still needs the token
  const [token, setToken] = useState<string | null>(null);
  const [attempt, setAttempt] = useState(0);
  const [state, setState] = useState<'checking' | 'ready' | 'invalid' | 'offline'>('checking');
  const [who, setWho] = useState<{ email: string; role: string | null } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [pw, setPw] = useState('');
  const [pw2, setPw2] = useState('');

  /** never throws: a dropped connection comes back as { ok: false, offline: true } */
  const post = async (body: Record<string, unknown>) => {
    try {
      const res = await fetch(`/api/${kind}`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ ...body, token }) });
      const data = await res.json().catch(() => ({}));
      return { ok: res.ok, offline: false, data: data as { email?: string; role?: string | null; error?: string; enroll?: string } };
    } catch {
      return { ok: false, offline: true, data: { error: UNREACHABLE } as { email?: string; role?: string | null; error?: string; enroll?: string } };
    }
  };

  useEffect(() => {
    let t = '';
    try { t = decodeURIComponent(window.location.hash.slice(1)); } catch { t = ''; }
    if (window.location.hash) history.replaceState(null, '', window.location.pathname);
    // a second effect run (React dev mode) finds the address bar already cleared and keeps the token it has
    setToken((cur) => cur || t);
  }, []);

  useEffect(() => {
    if (token === null) return;
    if (!token) { setState('invalid'); setError(t('link.incomplete')); return; }
    let live = true;
    setState('checking'); setError(null);
    void post({ step: 'check' }).then(({ ok, offline, data }) => {
      if (!live) return;
      if (offline) { setState('offline'); setError(data.error ?? UNREACHABLE); return; }
      if (!ok || !data.email) { setState('invalid'); setError(data.error || t('link.invalid')); return; }
      setWho({ email: data.email, role: data.role ?? null });
      setState('ready');
    });
    return () => { live = false; };
  }, [token, attempt]);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    if (pw !== pw2) { setError(t('ui.pwMismatch')); return; }
    setBusy(true);
    const { ok, data } = await post({ step: 'accept', password: pw });
    setBusy(false);
    if (!ok) { setError(data.error || t('link.failed')); return; }
    // under the dashboard's own domain a password opens nothing: on to the page that creates the passkey
    if (typeof data.enroll === 'string') { window.location.assign(`/enroll#${data.enroll}`); return; }
    router.replace('/');
    router.refresh();
  }

  if (state === 'checking') return <p className="muted" role="status">{t('link.checking')}</p>;
  if (state === 'invalid') return <p className="note bad" role="alert">{error}</p>;
  if (state === 'offline') {
    return (
      <>
        <p className="note bad" role="alert">{error}</p>
        <button type="button" className="btn lg" onClick={() => setAttempt((n) => n + 1)}>{t('link.tryAgain')}</button>
      </>
    );
  }
  return (
    <form onSubmit={submit} style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
      <div className="list link-who">
        <div className="li"><span className="muted">{t('link.email')}</span><span className="ellipsis">{who?.email}</span></div>
        {kind === 'invite' ? <div className="li"><span className="muted">{t('link.role')}</span><span>{who?.role ?? t('link.noRole')}</span></div> : null}
      </div>
      <input type="email" name="email" autoComplete="username" value={who?.email ?? ''} readOnly hidden />
      <div className="field">
        <label htmlFor="lp-new">{kind === 'invite' ? t('link.choose') : t('ui.pwNew')}</label>
        <input id="lp-new" className="input" type="password" autoComplete="new-password" required minLength={minLength} autoFocus
          value={pw} onChange={(e) => setPw(e.target.value)} aria-describedby="lp-hint" />
        <span id="lp-hint" className="hint">{t('ui.pwMinHint', { min: minLength })}</span>
      </div>
      <div className="field">
        <label htmlFor="lp-new2">{t('ui.pwRepeat')}</label>
        <input id="lp-new2" className="input" type="password" autoComplete="new-password" required value={pw2} onChange={(e) => setPw2(e.target.value)} />
      </div>
      {error ? <p className="error" role="alert">{error}</p> : null}
      <button type="submit" className="btn primary lg" disabled={busy}>{busy ? t('ui.saving') : kind === 'invite' ? t('link.setAndSignIn') : t('link.saveAndSignIn')}</button>
      <p className="hint">{t('link.once')}</p>
    </form>
  );
}
