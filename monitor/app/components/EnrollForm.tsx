'use client';
// /enroll: the token is in the URL fragment (never sent with the page request). Read once, removed from the address bar,
// checked, then used up by the new passkey, which signs the person in (/api/enroll).
import { useEffect, useState } from 'react';
import { useRouter } from 'next/navigation';
import { startRegistration } from '@simplewebauthn/browser';
import { useT } from '@/lib/i18n/client';
import { send } from './StepUp';

export function EnrollForm() {
  const router = useRouter();
  const { t } = useT();
  const [token, setToken] = useState<string | null>(null);
  const [who, setWho] = useState<string | null>(null);
  const [dead, setDead] = useState<string | null>(null);
  const [name, setName] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    const h = window.location.hash.slice(1);
    if (h) history.replaceState(null, '', window.location.pathname);
    // a second effect run (React dev mode) finds the address bar already cleared and keeps the token it has
    setToken((cur) => cur || h);
  }, []);
  useEffect(() => {
    if (token === null) return;
    if (!token) { setDead(t('link.incomplete')); return; }
    let live = true;
    void send('/api/enroll', 'POST', { step: 'check', token }).then((r) => {
      if (!live) return;
      if (r.ok && typeof r.data.email === 'string') setWho(r.data.email); else setDead(r.error ?? t('link.invalid'));
    });
    return () => { live = false; };
  }, [token]);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true); setError(null);
    try {
      const o = await send('/api/enroll', 'POST', { step: 'options', token });
      if (!o.ok) throw new Error(o.error ?? '');
      const response = await startRegistration({ optionsJSON: o.data.options as Parameters<typeof startRegistration>[0]['optionsJSON'] });
      const v = await send('/api/enroll', 'POST', { step: 'verify', token, response, name: name || t('pk.defaultName') });
      if (!v.ok) throw new Error(v.error ?? '');
      router.replace('/');
      router.refresh();
    } catch (err) {
      setError((err as Error).name === 'NotAllowedError' ? t('login.cancelled') : (err as Error).message);
      setBusy(false);
    }
  }
  if (dead) return <p className="note bad" role="alert">{dead}</p>;
  if (!who) return <p className="muted" role="status">{t('link.checking')}</p>;
  return (
    <form onSubmit={submit} style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
      <div className="list link-who"><div className="li"><span className="muted">{t('link.email')}</span><span className="ellipsis">{who}</span></div></div>
      <div className="field">
        <label htmlFor="en-name">{t('enroll.name')}</label>
        <input id="en-name" className="input" maxLength={60} placeholder={t('pk.namePlaceholder')} value={name} onChange={(e) => setName(e.target.value)} />
      </div>
      {error ? <p className="error" role="alert">{error}</p> : null}
      <button type="submit" className="btn primary lg" disabled={busy}>{busy ? t('pk.waiting') : t('enroll.create')}</button>
      <p className="hint">{t('enroll.hint')}</p>
    </form>
  );
}
