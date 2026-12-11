'use client';
import { Portal } from './Portal';
import { useT } from '@/lib/i18n/client';
import { useEffect, useId, useRef, useState } from 'react';

interface Contact { emails: string[]; network: string | null; org: string | null; source: string | null }
interface Report { subject: string; text: string; contact: Contact | null; empty: boolean }

/** Button → dialog with a ready-made abuse report (recipient, subject, text) to copy into an e-mail */
export function AbuseReport({ ip, buttonClass = 'btn' }: { ip: string; buttonClass?: string }) {
  const { t } = useT();
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [report, setReport] = useState<Report | null>(null);
  const [copied, setCopied] = useState<string | null>(null);
  const textRef = useRef<HTMLTextAreaElement>(null);
  const id = useId();

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => e.key === 'Escape' && setOpen(false);
    document.addEventListener('keydown', onKey);
    return () => document.removeEventListener('keydown', onKey);
  }, [open]);

  async function load() {
    setOpen(true);
    setBusy(true);
    setError(null);
    try {
      const res = await fetch('/api/abuse', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ ip }) });
      const j = await res.json();
      if (!res.ok) throw new Error(j.error || t('ui.errorStatus', { status: res.status }));
      setReport(j as Report);
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function copy(what: string, value: string) {
    try {
      await navigator.clipboard.writeText(value);
    } catch {
      // without clipboard access (e.g. plain http): select the text so ⌘C works
      if (what === 'text') textRef.current?.select();
    }
    setCopied(what);
    setTimeout(() => setCopied((c) => (c === what ? null : c)), 1800);
  }

  const to = report?.contact?.emails.join(', ') ?? '';
  return (
    <>
      <button type="button" className={buttonClass} onClick={load}>{t('abuse.button')}</button>
      {open ? (
        <Portal><div className="overlay" data-dialog-open onMouseDown={(e) => { if (e.target === e.currentTarget) setOpen(false); }}>
          <div role="dialog" aria-modal="true" aria-labelledby={`${id}-t`} className="dialog" style={{ maxWidth: 820 }}>
            <h2 id={`${id}-t`}>{t('abuse.title', { ip })}</h2>
            {busy ? <p className="muted">{t('abuse.busy')}</p> : null}
            {error ? <p className="c-bad">{error}</p> : null}
            {report && !busy ? (
              <>
                {report.empty ? <p className="muted">{t('abuse.empty')}</p> : null}
                <div className="field">
                  <label>{t('abuse.to')}</label>
                  <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
                    {to ? <code style={{ userSelect: 'all' }}>{to}</code> : <span className="muted">{report.contact === null ? t('abuse.noContactLookup') : t('abuse.noContact')}</span>}
                    {to ? <button type="button" className="btn" style={{ height: 30, padding: '0 10px', fontSize: 13 }} onClick={() => copy('to', to)}>{copied === 'to' ? t('ui.copied') : t('ui.copy')}</button> : null}
                  </div>
                  {report.contact?.network || report.contact?.org ? <span className="small faint">{[report.contact.network, report.contact.org].filter(Boolean).join(' · ')}{report.contact.source ? ` · ${t('abuse.via', { source: report.contact.source })}` : ''}</span> : null}
                </div>
                <div className="field">
                  <label>{t('abuse.subject')}</label>
                  <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
                    <code lang="en" style={{ userSelect: 'all' }}>{report.subject}</code>
                    <button type="button" className="btn" style={{ height: 30, padding: '0 10px', fontSize: 13 }} onClick={() => copy('subject', report.subject)}>{copied === 'subject' ? t('ui.copied') : t('ui.copy')}</button>
                  </div>
                </div>
                <div className="field">
                  <label htmlFor={`${id}-x`}>{t('abuse.report')}</label>
                  <span className="small faint">{t('abuse.englishNote')}</span>
                  <textarea id={`${id}-x`} lang="en" ref={textRef} readOnly value={report.text} rows={16} className="input"
                    style={{ width: '100%', fontFamily: 'ui-monospace, SFMono-Regular, Menlo, monospace', fontSize: 12.5, lineHeight: 1.5, whiteSpace: 'pre', resize: 'vertical', height: 'auto' }} />
                </div>
              </>
            ) : null}
            <div className="actions">
              {report && to ? <a className="btn" href={`mailto:${report.contact!.emails.map(encodeURIComponent).join(',')}?subject=${encodeURIComponent(report.subject)}`}>{t('abuse.openMail')}</a> : null}
              <button type="button" className="btn" onClick={() => setOpen(false)}>{t('ui.close')}</button>
              {report ? <button type="button" className="btn primary" onClick={() => copy('text', report.text)}>{copied === 'text' ? t('ui.copied') : t('abuse.copyReport')}</button> : null}
            </div>
          </div>
        </div></Portal>
      ) : null}
    </>
  );
}
