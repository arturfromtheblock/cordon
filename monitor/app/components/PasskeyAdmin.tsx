'use client';
import { useState } from 'react';
import { useRouter } from 'next/navigation';
import { startRegistration } from '@simplewebauthn/browser';
import { useT } from '@/lib/i18n/client';
import { usePaged } from './ListPager';

interface P { id: string; name: string; created: string; used: string; host?: string | null }

/** rule: the person's role allows sign-in only with a passkey (lib/passkey-rule.ts) */
export function PasskeyAdmin({ passkeys, enabled, reason, rule = false }: { passkeys: P[]; enabled: boolean; reason: string | null; rule?: boolean }) {
  const router = useRouter();
  const { t } = useT();
  const [name, setName] = useState('');
  const [pw, setPw] = useState('');
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);

  const { rows, bar } = usePaged(passkeys, t('pk.list'));

  async function post(body: unknown, method = 'POST') {
    const res = await fetch('/api/passkeys', { method, headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
    const data = await res.json().catch(() => ({}));
    if (!res.ok || data.ok === false) throw new Error(data.error || t('ui.errorStatus', { status: res.status }));
    return data;
  }
  async function add(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true); setMsg(null);
    try {
      const { options } = await post({ step: 'options', password: pw });
      const response = await startRegistration({ optionsJSON: options });
      await post({ step: 'verify', name: name || t('pk.defaultName'), response });
      setMsg({ ok: true, text: t('pk.saved') }); setName(''); setPw('');
      router.refresh();
    } catch (err) {
      const m = (err as Error).name === 'NotAllowedError' ? t('login.cancelled') : (err as Error).message;
      setMsg({ ok: false, text: m });
    } finally { setBusy(false); }
  }
  async function remove(p: P) {
    if (!pw) { setMsg({ ok: false, text: t('pk.needPassword') }); document.getElementById('pk-pw')?.focus(); return; }
    setBusy(true); setMsg(null);
    try { await post({ id: p.id, password: pw }, 'DELETE'); setMsg({ ok: true, text: t('ui.nameRemoved', { name: p.name }) }); router.refresh(); }
    catch (err) { setMsg({ ok: false, text: (err as Error).message }); }
    finally { setBusy(false); }
  }

  if (!enabled) {
    return (
      <>
        <p className="muted" style={{ lineHeight: 1.5 }}>{t('pk.intro')}</p>
        <p className="note">{t('pk.needHttps', { reason: reason ?? '' })}</p>
      </>
    );
  }
  return (
    <>
      <p className="muted" style={{ lineHeight: 1.5 }}>{t(rule ? 'pk.introRule' : 'pk.introOn')}</p>
      {passkeys.length === 0 ? <p className="empty" style={{ padding: 0 }}>{t('pk.none')}</p> : (
        <div className="list">
          {rows.map((p) => (
            <div key={p.id} className="li">
              <span style={{ display: 'flex', flexDirection: 'column', gap: 2, flex: '1 1 auto', minWidth: 0 }}>
                <span className="ellipsis">{p.name}</span><span className="small faint">{p.host ? `${t('pk.forHost', { host: p.host })} · ` : ''}{t('pk.line', { created: p.created, used: p.used })}</span>
              </span>
              <button type="button" className="btn danger" disabled={busy} onClick={() => remove(p)}>{t('ui.remove')}</button>
            </div>
          ))}
        </div>
      )}
      {bar}
      <form className="toolbar" onSubmit={add} style={{ paddingTop: 14, borderTop: '1px solid var(--line)' }}>
        <div className="field" style={{ flex: '1 1 160px' }}><label htmlFor="pk-name">{t('ui.name')}</label>
          <input id="pk-name" className="input sm" maxLength={60} placeholder={t('pk.namePlaceholder')} value={name} onChange={(e) => setName(e.target.value)} /></div>
        <div className="field" style={{ flex: '1 1 160px' }}><label htmlFor="pk-pw">{t('ui.password')}</label>
          <input id="pk-pw" className="input sm" type="password" autoComplete="current-password" required value={pw} onChange={(e) => setPw(e.target.value)} /></div>
        <button type="submit" className="btn primary" style={{ height: 40 }} disabled={busy}>{busy ? t('pk.waiting') : t('pk.add')}</button>
      </form>
      {msg ? <p className={msg.ok ? 'success' : 'error'} role="status">{msg.text}</p> : null}
    </>
  );
}
