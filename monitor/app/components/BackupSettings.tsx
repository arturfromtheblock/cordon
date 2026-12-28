'use client';
// Settings › Backup: set up (creates the key pair and shows the private key once), state of the last backup, folder, new
// key, and how to test and restore. Times come formatted from the server (lib/backup.ts). Setting up, folder and key
// always ask for the password. The private key lives in this component's state only until it is confirmed as stored. Key
// and folder are only a proposal: they wait until someone approves them on the server (backup.sh --approve), so a key that
// got lost on the way costs nothing and a taken-over dashboard cannot redirect the backups.
import { useEffect, useId, useState } from 'react';
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { useT } from '@/lib/i18n/client';
import type { BackupView } from '@/lib/backup';
import { StepUpButton, send } from './StepUp';
import { CopyField } from './IngestForm';

const POLL_MS = 3000;
type Pair = { recipient: string; identity: string };

export function BackupSettings({ v, channels }: { v: BackupView; channels: number }) {
  const { t } = useT();
  const router = useRouter();
  const uid = useId();
  const [target, setTarget] = useState(v.target);
  const [pair, setPair] = useState<Pair | null>(null);
  const [stored, setStored] = useState(false);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);

  // while a backup runs the page looks again every few seconds
  useEffect(() => {
    if (!v.running) return;
    const timer = setInterval(() => router.refresh(), POLL_MS);
    // finished: the state above says how it went, "started" is old news
    return () => { clearInterval(timer); setMsg(null); };
  }, [v.running, router]);
  // the key is on the screen and not confirmed yet: leaving the page asks first
  useEffect(() => {
    if (!pair) return;
    const ask = (e: BeforeUnloadEvent) => e.preventDefault();
    window.addEventListener('beforeunload', ask);
    return () => window.removeEventListener('beforeunload', ask);
  }, [pair]);

  const create = (action: 'setup' | 'new-key') => async (password: string) => {
    const r = await send('/api/backup', 'POST', { action, password, ...(action === 'setup' ? { target: target.trim() } : {}) });
    if (!r.ok) return r.error;
    setMsg(null); setStored(false);
    setPair({ recipient: String(r.data.recipient), identity: String(r.data.identity) });
    return null;
  };
  async function saveTarget(password: string) {
    const r = await send('/api/backup', 'POST', { action: 'target', target: target.trim(), password });
    if (!r.ok) return r.error;
    setMsg({ ok: true, text: t('bak.folderSaved') });
    router.refresh();
    return null;
  }
  async function discard() {
    setBusy(true); setMsg(null);
    const r = await send('/api/backup', 'POST', { action: 'discard' });
    setBusy(false);
    if (!r.ok) { setMsg({ ok: false, text: r.error ?? '' }); return; }
    setTarget(v.target);
    router.refresh();
  }
  async function run() {
    setBusy(true); setMsg(null);
    const r = await send('/api/backup', 'POST', { action: 'run' });
    setBusy(false);
    setMsg(r.ok ? { ok: true, text: t('bak.started') } : { ok: false, text: r.error ?? '' });
    router.refresh();
  }
  function saveFile({ recipient, identity }: Pair) {
    const url = URL.createObjectURL(new Blob([`# Cordon backup key\n# public key: ${recipient}\n${identity}\n`], { type: 'text/plain' }));
    const a = document.createElement('a');
    a.href = url; a.download = `cordon-backup-key-${recipient.slice(-6)}.txt`;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 10000);
  }

  const status = (
    <span className="small" role="status">{msg ? <span className={msg.ok ? 'success' : 'error'}>{msg.text}</span> : null}</span>
  );
  const folderField = (
    <div className="field">
      <label htmlFor={`${uid}-folder`}>{t('bak.folderLabel')}</label>
      <input id={`${uid}-folder`} className="input sm mono" value={target} maxLength={300} placeholder={v.defaultFolder} autoComplete="off" spellCheck={false}
        onChange={(e) => { setTarget(e.target.value); setMsg(null); }} />
      <span className="small faint bak-wrap">{t('bak.folderHelp', { path: v.defaultFolder })}</span>
    </div>
  );

  if (pair) {
    return (
      <section className="card" aria-labelledby={`${uid}-once`} data-dialog-open>{/* no automatic refresh meanwhile */}
        <h3 id={`${uid}-once`}>{t('bak.once.title')}</h3>
        <p className="note bad" role="alert" style={{ margin: 0 }}>{t('bak.once.lead')}</p>
        <div className="field">
          <span className="small">{t('bak.once.label')}</span>
          <CopyField value={pair.identity} label={t('bak.once.label')} />
        </div>
        <div className="site-acts">
          <button type="button" className="btn" onClick={() => saveFile(pair)}>{t('bak.once.file')}</button>
          <span className="small faint">{t('bak.once.fileHint')}</span>
        </div>
        <label className="toggle-row" htmlFor={`${uid}-stored`}>
          <input id={`${uid}-stored`} type="checkbox" checked={stored} onChange={() => setStored((x) => !x)} />
          <span>{t('bak.once.check')}</span>
        </label>
        <div className="site-acts">
          <button type="button" className="btn primary" disabled={!stored} onClick={() => { setPair(null); router.refresh(); }}>{t('bak.once.done')}</button>
        </div>
      </section>
    );
  }

  return (
    <>
      {v.waiting ? (
        <section className="card callout" aria-labelledby={`${uid}-w`}>
          <h3 id={`${uid}-w`}>{t('bak.wait.title')}</h3>
          <p style={{ margin: 0 }}>{t(v.waiting.newKey ? 'bak.wait.key' : 'bak.wait.folder')}</p>
          <CopyField label={t('bak.wait.command')} value="sudo ./backup.sh --approve" />
          <dl className="fo-status">
            <div><dt>{t('bak.folder')}</dt><dd className="mono bak-wrap">{v.waiting.folder}</dd></div>
            <div><dt>{t('bak.wait.public')}</dt><dd className="mono small bak-wrap">{v.waiting.key}</dd></div>
          </dl>
          <div className="site-acts">
            <button type="button" className="btn" disabled={busy} onClick={() => void discard()}>{t('ui.discard')}</button>
            {v.configured ? null : status}
          </div>
        </section>
      ) : null}
      <section className="card" aria-labelledby={`${uid}-h`}>
        <div className="card-head"><h3 id={`${uid}-h`}>{t('bak.title')}</h3><span className={`badge ${v.tone}`}>{v.line}</span></div>
        <p className="muted small" style={{ margin: 0 }}>{t('bak.lead')}</p>
        {v.configured ? (
          <>
            <dl className="fo-status">
              <div><dt>{t('bak.last')}</dt><dd>{v.last ? <>{v.last.when}<span className="faint"> · {v.last.size}</span><br /><span className="mono small faint">{v.last.file}</span></> : t('bak.lastNone')}</dd></div>
              <div><dt>{t('bak.folder')}</dt><dd><span className="mono">{v.folder}</span>{v.ownFolder ? null : <span className="faint"> · {t('bak.folderDefault')}</span>}</dd></div>
              <div><dt>{t('bak.key')}</dt><dd><span className="mono">{v.key}</span>{v.since ? <span className="faint"> · {t('bak.keySince', { when: v.since })}</span> : null}</dd></div>
              {v.error ? <div className="fo-err"><dt className="sr-only">{t('bak.title')}</dt><dd className="error" role="status">{v.error}</dd></div>
                : v.overdue ? <div className="fo-err"><dt className="sr-only">{t('bak.title')}</dt><dd className="error" role="status">{t('bak.overdueText')}</dd></div> : null}
            </dl>
            {v.log ? <details><summary className="small">{t('bak.log')}</summary><pre className="pre">{v.log}</pre></details> : null}
            <div className="site-acts">
              <button type="button" className="btn primary" disabled={busy || v.running} onClick={run}>{v.running ? t('bak.state.running') : t('bak.run')}</button>
              {status}
            </div>
            {folderField}
            <div className="site-acts">
              <StepUpButton label={t('bak.changeFolder')} disabled={target.trim() === v.target} title={t('bak.changeFolderTitle')}
                description={t('bak.changeFolderDesc')} confirmLabel={t('ui.save')} onConfirm={saveTarget} />
              <StepUpButton label={t('bak.newKey')} disabled={v.running} title={t('bak.newKeyTitle')} variant="danger"
                description={t('bak.newKeyDesc')} confirmLabel={t('bak.setupConfirm')} onConfirm={create('new-key')} />
            </div>
          </>
        ) : v.waiting ? null : (
          <>
            {folderField}
            <div className="site-acts">
              <StepUpButton label={t('bak.setup')} buttonClass="btn primary" title={t('bak.setupTitle')} description={t('bak.setupDesc')}
                confirmLabel={t('bak.setupConfirm')} onConfirm={create('setup')} />
              {status}
            </div>
          </>
        )}
        <p className="card-foot">{t('bak.contents')} {t('bak.keep', { n: v.keep })}</p>
      </section>
      {v.configured ? (
        <section className="card" aria-labelledby={`${uid}-r`}>
          <h3 id={`${uid}-r`}>{t('bak.restore')}</h3>
          <p className="muted small" style={{ margin: 0 }}>{t('bak.restoreLead')}</p>
          <div className="field"><span className="small">{t('bak.restoreCheck')}</span>
            <CopyField label={t('bak.restoreCheck')} value={`sudo ./restore.sh --check "${v.folder}/${v.last?.file ?? 'cordon-….age'}"`} /></div>
          <div className="field"><span className="small">{t('bak.restoreNew')}</span>
            <CopyField label={t('bak.restoreNew')} value={`sudo ./restore.sh "${v.last?.file ?? 'cordon-….age'}"`} /></div>
          <p className="card-foot">{t('bak.restoreFoot')}</p>
        </section>
      ) : null}
      {v.configured ? (
        <p className="small muted" style={{ margin: 0 }}>{t('bak.notify')} {channels > 0 ? t('bak.notifyOn', { n: channels }) : t('bak.notifyOff')} <Link href="/settings?tab=notifications">{t('bak.notifyLink')}</Link></p>
      ) : null}
    </>
  );
}
