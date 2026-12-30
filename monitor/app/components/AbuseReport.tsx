'use client';
import { Portal } from './Portal';
import { useT } from '@/lib/i18n/client';
import { useEffect, useId, useRef, useState } from 'react';
import { ABUSE_LINES, REPORT_PERIODS, type AbuseLines, type ReportPeriod } from '@/lib/report-periods';
import { Seg } from './Seg';

interface Contact { emails: string[]; network: string | null; org: string | null; source: string | null }
interface Report { subject: string; text: string; contact: Contact | null; empty: boolean }

/** Button → dialog with a ready-made abuse report (recipient, subject, text for a chosen period) to copy into an e-mail,
 *  and the evidence as a CSV file to attach */
export function AbuseReport({ ip, buttonClass = 'btn' }: { ip: string; buttonClass?: string }) {
  const { t } = useT();
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [report, setReport] = useState<Report | null>(null);
  const [text, setText] = useState('');
  const [period, setPeriod] = useState<ReportPeriod>('all');
  const [lines, setLines] = useState<AbuseLines>(100);
  const seq = useRef(0);
  const [copied, setCopied] = useState<string | null>(null);
  const textRef = useRef<HTMLTextAreaElement>(null);
  const id = useId();

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => e.key === 'Escape' && setOpen(false);
    document.addEventListener('keydown', onKey);
    return () => document.removeEventListener('keydown', onKey);
  }, [open]);

  async function load(p: ReportPeriod, l: AbuseLines) {
    const mine = ++seq.current; // a slower, older answer never replaces a newer one
    setPeriod(p); setLines(l);
    setOpen(true);
    setBusy(true);
    setError(null);
    try {
      const res = await fetch('/api/abuse', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ ip, period: p, lines: l }) });
      const j = await res.json();
      if (!res.ok) throw new Error(j.error || t('ui.errorStatus', { status: res.status }));
      if (mine !== seq.current) return;
      setReport(j as Report);
      setText((j as Report).text);
    } catch (e) {
      if (mine === seq.current) { setReport(null); setError((e as Error).message); }
    } finally {
      if (mine === seq.current) setBusy(false);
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
      <button type="button" className={buttonClass} onClick={() => void load(period, lines)}>{t('abuse.button')}</button>
      {open ? (
        <Portal><div className="overlay" data-dialog-open onMouseDown={(e) => { if (e.target === e.currentTarget) setOpen(false); }}>
          <div role="dialog" aria-modal="true" aria-labelledby={`${id}-t`} className="dialog" style={{ maxWidth: 820 }}>
            <h2 id={`${id}-t`}>{t('abuse.title', { ip })}</h2>
            <div className="abuse-opts">
              <div className="field"><span>{t('abuse.period')}</span>
                <Seg size="sm" label={t('abuse.period')} items={REPORT_PERIODS.map((p) => ({ key: p, label: p === 'all' ? t('rep.all') : t(`range.${p}`), current: p === period, disabled: busy, onClick: () => void load(p, lines) }))} /></div>
              <div className="field"><span>{t('abuse.lines')}</span>
                <Seg size="sm" label={t('abuse.lines')} items={ABUSE_LINES.map((l) => ({ key: String(l), label: String(l), current: l === lines, disabled: busy, onClick: () => void load(period, l) }))} /></div>
            </div>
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
                  <span className="small faint">{t('abuse.englishNote')} {t('abuse.editNote')}</span>
                  <textarea id={`${id}-x`} lang="en" ref={textRef} value={text} onChange={(e) => setText(e.target.value)} rows={16} className="input"
                    style={{ width: '100%', fontFamily: 'ui-monospace, SFMono-Regular, Menlo, monospace', fontSize: 12.5, lineHeight: 1.5, whiteSpace: 'pre', resize: 'vertical', height: 'auto' }} />
                  <span className="small faint">{t('abuse.csvNote')}</span>
                </div>
              </>
            ) : null}
            <div className="actions">
              {report && !busy && !report.empty ? <a className="btn" href={`/ip/${encodeURIComponent(ip)}/abuse?p=${period}&l=${lines}`} target="_blank" rel="noopener">{t('abuse.pdf')}</a> : null}
              {report && !busy && !report.empty ? <a className="btn" href={`/api/abuse?ip=${encodeURIComponent(ip)}&p=${period}`} download>{t('abuse.csv')}</a> : null}
              {report && !busy && to ? <a className="btn" href={`mailto:${report.contact!.emails.map(encodeURIComponent).join(',')}?subject=${encodeURIComponent(report.subject)}`}>{t('abuse.openMail')}</a> : null}
              <button type="button" className="btn" onClick={() => setOpen(false)}>{t('ui.close')}</button>
              {report && !busy ? <button type="button" className="btn primary" onClick={() => copy('text', text)}>{copied === 'text' ? t('ui.copied') : t('abuse.copyReport')}</button> : null}
            </div>
          </div>
        </div></Portal>
      ) : null}
    </>
  );
}
