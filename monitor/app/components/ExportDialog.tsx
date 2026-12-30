'use client';
// Export of the settings in a dialog: readable without secrets, or complete and encrypted with a password of its own. The
// complete one needs a release on the server and the passkey of whoever has one; the server checks all of it (app/api/transfer).
import { useEffect, useId, useState } from 'react';
import { startAuthentication, type PublicKeyCredentialRequestOptionsJSON } from '@simplewebauthn/browser';
import { useT } from '@/lib/i18n/client';
import type { Obj } from '@/lib/transfer';
import { BigDialog } from './BigDialog';
import { CopyField } from './IngestForm';
import { send, StepUpButton } from './StepUp';

const MIN = 12;

export function ExportDialog({ onClose }: { onClose: () => void }) {
  const { t } = useT();
  const uid = useId();
  const [complete, setComplete] = useState(false);
  const [pw, setPw] = useState('');
  const [again, setAgain] = useState('');
  const [release, setRelease] = useState<string | null>(null);
  const [done, setDone] = useState<{ file: string; complete: boolean; failed: { label: string; error: string }[]; missing: string[] } | null>(null);

  // asks again until the command was run on the server
  const wait = complete && !done && release === null;
  useEffect(() => {
    if (!wait) return;
    let stop = false, timer: ReturnType<typeof setTimeout>;
    const look = async () => {
      const r = await send('/api/transfer', 'POST', { action: 'release' });
      if (stop) return;
      if (r.ok) setRelease(typeof r.data.until === 'string' ? r.data.until : null);
      timer = setTimeout(look, 5000);
    };
    void look();
    return () => { stop = true; clearTimeout(timer); };
  }, [wait]);

  async function doExport(password: string) {
    let passkey: unknown;
    if (complete) {
      const c = await send('/api/transfer', 'POST', { action: 'confirm', password });
      if (!c.ok) return c.error;
      if (c.data.options) {
        try { passkey = await startAuthentication({ optionsJSON: c.data.options as PublicKeyCredentialRequestOptionsJSON }); } catch (e) { return (e as Error).name === 'NotAllowedError' ? t('login.cancelled') : (e as Error).message; }
      }
    }
    const r = await send('/api/transfer', 'POST', { action: 'export', password, ...(complete ? { complete, filePassword: pw, passkey } : {}) });
    // the release can have expired meanwhile
    if (!r.ok) { setRelease(null); return r.error; }
    const file = r.data.file as Obj, name = `cordon-settings-${complete ? 'complete-' : ''}${String(file.exported).slice(0, 10)}.json`;
    const url = URL.createObjectURL(new Blob([`${JSON.stringify(file, null, 2)}\n`], { type: 'application/json' }));
    const a = document.createElement('a');
    a.href = url; a.download = name;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 10000);
    setPw(''); setAgain('');
    setDone({ file: name, complete, failed: r.data.failed as { label: string; error: string }[], missing: (r.data.missing as string[] | undefined) ?? [] });
    return null;
  }

  if (done) return (
    <BigDialog title={t('tr.exp.done')} done onClose={onClose} footer={<button type="button" className="btn primary lg" onClick={onClose}>{t('tr.done.close')}</button>}>
      <p role="status" className="tr-wrap">{t('tr.exported', { file: done.file })}</p>
      {done.complete ? <p>{t('tr.exp.keepPw')}</p> : null}
      {done.failed.length ? <div className="tr-group"><h3>{t('tr.exp.failed')}</h3><ul className="tr-list small">{done.failed.map((x) => <li key={x.label}><b>{x.label}</b> {x.error}</li>)}</ul></div> : null}
      {done.missing.length ? <div className="tr-group"><h3>{t('tr.exp.missing')}</h3><ul className="tr-list small">{done.missing.map((x) => <li key={x}>{x}</li>)}</ul></div> : null}
    </BigDialog>
  );

  const ready = !complete || (pw.length >= MIN && pw === again && release !== null);
  const choice = (on: boolean, title: string, text: string) => (
    <label className={`tr-choice${complete === on ? ' on' : ''}`}>
      <input type="radio" name={`${uid}-c`} checked={complete === on} onChange={() => setComplete(on)} />
      <span><b>{title}</b><span className="muted small">{text}</span></span>
    </label>
  );
  return (
    <BigDialog title={t('tr.exp.title')} onClose={onClose}
      footer={<StepUpButton label={t('tr.export')} buttonClass="btn primary lg" disabled={!ready} title={t('tr.exportTitle')} description={t('tr.exportDesc')} confirmLabel={t('tr.exportConfirm')} onConfirm={doExport} />}>
      <div className="tr-group" role="radiogroup" aria-label={t('tr.exp.title')}>
        {choice(false, t('tr.exp.plain'), t('tr.exp.plainText'))}
        {choice(true, t('tr.exp.complete'), t('tr.exp.completeText'))}
      </div>
      {complete ? (
        <>
          <p className="note">{t('tr.exp.warn')}</p>
          <div className="tr-pair">
            <div className="field">
              <label htmlFor={`${uid}-p`}>{t('tr.exp.pw')}</label>
              <input id={`${uid}-p`} className="input" type="password" autoComplete="new-password" maxLength={200} value={pw} onChange={(e) => setPw(e.target.value)} aria-describedby={`${uid}-h`} />
            </div>
            <div className="field">
              <label htmlFor={`${uid}-a`}>{t('tr.exp.again')}</label>
              <input id={`${uid}-a`} className="input" type="password" autoComplete="new-password" maxLength={200} value={again} onChange={(e) => setAgain(e.target.value)} aria-describedby={`${uid}-h`} />
            </div>
            <p id={`${uid}-h`} className={`small ${again && pw !== again ? 'error' : 'muted'}`}>{again && pw !== again ? t('tr.exp.differ') : t('tr.exp.pwHint', { min: MIN })}</p>
          </div>
          <div className="tr-group" role="status">
            {release ? <p className="success">{t('tr.exp.released')}</p> : <><p className="small">{t('tr.exp.release')}</p><CopyField label={t('tr.exp.command')} value="sudo ./cordon.sh secrets" /></>}
          </div>
          <p className="small muted">{t('tr.exp.notify')}</p>
        </>
      ) : null}
    </BigDialog>
  );
}
