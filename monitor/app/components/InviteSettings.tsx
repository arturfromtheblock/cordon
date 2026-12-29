'use client';
// Settings › Invitations (admin only): how invitation and reset links reach people (copy only, or copy + e-mail),
// the SMTP server and a test e-mail. The SMTP password is write-only. Without MONITOR_SECRET the e-mail path is locked.
import { useState } from 'react';
import { useRouter } from 'next/navigation';
import type { Delivery, SmtpSettings } from '@/lib/mail';
import { StepUpButton, StepUpDialog, send } from './StepUp';
import { useT } from '@/lib/i18n/client';

export function InviteSettings({ delivery: initialDelivery, smtp, secretOk, myEmail }: { delivery: Delivery; smtp: SmtpSettings | null; secretOk: boolean; myEmail: string }) {
  const router = useRouter();
  const { t } = useT();
  const [delivery, setDelivery] = useState<Delivery>(initialDelivery);
  const [host, setHost] = useState(smtp?.host ?? '');
  const [port, setPort] = useState(String(smtp?.port ?? 465));
  const [security, setSecurity] = useState<'tls' | 'starttls'>(smtp?.security ?? 'tls');
  const [user, setUser] = useState(smtp?.user ?? '');
  const [from, setFrom] = useState(smtp?.from ?? '');
  const [smtpPw, setSmtpPw] = useState('');
  const [confirm, setConfirm] = useState(false);
  const [msg, setMsg] = useState<{ ok: boolean; text: string; note?: true } | null>(null);
  const locked = !secretOk;

  // checked before the password is asked for: an emptied host would otherwise send no SMTP block and silently keep
  // the stored server
  function review(e: React.FormEvent) {
    e.preventDefault();
    setMsg(null);
    if (!locked && smtp && host.trim() === '') {
      setMsg({ ok: false, text: t('invs.hostEmpty') });
      return;
    }
    setConfirm(true);
  }
  const save = async (password: string) => {
    const withSmtp = !locked && host.trim() !== '';
    const r = await send('/api/settings/invites', 'POST', {
      delivery, password,
      ...(withSmtp ? { smtp: { host: host.trim(), port: Number(port), security, user: user.trim(), from: from.trim(), ...(smtpPw ? { password: smtpPw } : {}) } } : {}),
    });
    if (!r.ok) return r.error;
    setMsg(typeof r.data.warning === 'string' ? { ok: false, text: `${t('invs.saved')} ${r.data.warning}` } : { ok: true, text: withSmtp ? t('invs.saved') : t('invs.savedNoSmtp') }); setSmtpPw('');
    router.refresh();
    return null;
  };
  const test = async (password: string) => {
    const r = await send('/api/settings/invites/test', 'POST', { password });
    if (!r.ok) return r.error;
    setMsg({ ok: true, note: true, text: t('invs.testSent', { email: myEmail }) });
    return null;
  };

  return (
    <form onSubmit={review} style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      <div className="field">
        <span className="small muted" id="dlv-l">{t('invs.delivery')}</span>
        <div className="seg" role="group" aria-labelledby="dlv-l">
          <button type="button" aria-pressed={delivery === 'link'} onClick={() => setDelivery('link')}>{t('invs.copyLink')}</button>
          <button type="button" aria-pressed={delivery === 'link_mail'} disabled={locked} onClick={() => setDelivery('link_mail')}>{t('invs.copyLinkMail')}</button>
        </div>
        <span className="hint">{t('invs.deliveryHint')}</span>
      </div>
      {locked ? <p className="note">{t('invs.locked')}</p> : null}
      <fieldset className="smtp" disabled={locked}>
        <legend className="small muted">{t('invs.smtp')}</legend>
        <div className="toolbar">
          <div className="field wide"><label htmlFor="smtp-host">{t('invs.host')}</label>
            <input id="smtp-host" className="input sm" placeholder="smtp.example.com" autoComplete="off" value={host} onChange={(e) => setHost(e.target.value)} /></div>
          <div className="field narrow"><label htmlFor="smtp-port">{t('invs.port')}</label>
            <input id="smtp-port" className="input sm" type="number" min={1} max={65535} inputMode="numeric" value={port} onChange={(e) => setPort(e.target.value)} /></div>
          <div className="field"><label htmlFor="smtp-sec">{t('invs.security')}</label>
            <select id="smtp-sec" className="input sm" value={security} onChange={(e) => { const s = e.target.value as 'tls' | 'starttls'; setSecurity(s); if (port === '465' || port === '587') setPort(s === 'tls' ? '465' : '587'); }}>
              <option value="tls">TLS (465)</option>
              <option value="starttls">STARTTLS (587)</option>
            </select></div>
        </div>
        <div className="toolbar">
          <div className="field"><label htmlFor="smtp-user">{t('invs.user')}</label>
            <input id="smtp-user" className="input sm" autoComplete="off" value={user} onChange={(e) => setUser(e.target.value)} /></div>
          <div className="field"><label htmlFor="smtp-pass">{t('invs.password')}</label>
            <input id="smtp-pass" className="input sm" type="password" autoComplete="new-password" placeholder={smtp?.hasPassword ? t('invs.passwordStored') : ''} value={smtpPw} onChange={(e) => setSmtpPw(e.target.value)} /></div>
          <div className="field wide"><label htmlFor="smtp-from">{t('invs.from')}</label>
            <input id="smtp-from" className="input sm" type="email" placeholder="monitor@example.com" autoComplete="off" value={from} onChange={(e) => setFrom(e.target.value)} /></div>
        </div>
        <span className="hint">{t('invs.certHint')}</span>
      </fieldset>
      <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8 }}>
        <button type="submit" className="btn primary">{t('invs.saveButton')}</button>
        <StepUpButton label={t('invs.testButton')} buttonClass="btn" disabled={locked || !smtp} title={t('invs.testTitle')}
          description={t('invs.testText', { email: myEmail })} confirmLabel={t('invs.testConfirm')} onConfirm={test} />
      </div>
      {msg ? <p key={msg.text} className={msg.ok ? 'success' : 'error'} data-note={msg.note} role="status">{msg.text}</p> : null}
      <StepUpDialog open={confirm} title={t('invs.dialogTitle')} confirmLabel={t('ui.save')} onClose={() => setConfirm(false)} onConfirm={save}
        description={delivery === 'link_mail' ? t('invs.dialogMail') : t('invs.dialogLink')} />
    </form>
  );
}
