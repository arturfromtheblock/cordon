'use client';
// API ingest host of a site (spec §3): the settings saved with the site (IngestFields) and, for a saved site, the four
// mutual-TLS files and the proxy token (IngestFiles). Files are read in the browser as text and checked on the server
// with node:crypto (certificate/key pair, CA certificate) before the agent gets them. The token is shown once when it
// is generated – neither the monitor nor this page keeps it.
import { useId, useRef, useState } from 'react';
import { useRouter } from 'next/navigation';
import type { IngestFilesState } from '@/lib/sites-client';
import { useT } from '@/lib/i18n/client';
import { StepUpButton, send } from './StepUp';
import { FieldErr, ListField, type FieldError } from './FormBits';

import { NEW_INGEST, type IngestDraft } from '@/lib/site-draft';
import { InfoTip } from './InfoTip';
export type { IngestDraft };

/** copy a value; without the clipboard API (plain http) the field is selected for a manual copy */
export function CopyField({ value, label }: { value: string; label: string }) {
  const { t } = useT();
  const ref = useRef<HTMLInputElement>(null);
  const [copied, setCopied] = useState(false);
  async function copy() {
    try {
      if (!navigator.clipboard || !window.isSecureContext) throw new Error('no clipboard API');
      await navigator.clipboard.writeText(value);
      setCopied(true); setTimeout(() => setCopied(false), 1800);
    } catch {
      ref.current?.select();
      try { if (document.execCommand('copy')) setCopied(true); } catch { /* selected for a manual copy */ }
    }
  }
  return (
    <span className="link-row">
      <input ref={ref} className="input sm mono" readOnly value={value} aria-label={label} onFocus={(e) => e.currentTarget.select()} />
      <button type="button" className="btn sm" onClick={copy}>{copied ? t('ui.copied') : t('ui.copy')}</button>
    </span>
  );
}

/** afterSave: the site is not saved with an ingest host yet – files and token can only be added after saving; "here" =
 *  this form stays open and shows them then */
export function IngestFields({ value, onChange, err, afterSave = false }: { value: IngestDraft | null; onChange: (v: IngestDraft | null) => void; err: FieldError; afterSave?: boolean | 'here' }) {
  const { t } = useT();
  const id = useId();
  const v = value;
  const set = (p: Partial<IngestDraft>) => v && onChange({ ...v, ...p });
  return (
    <fieldset className="site-sub" aria-labelledby={`${id}-h`}>
      <div className="site-sub-h">
        <h3><span id={`${id}-h`}>{t('ingest.title')}</span><InfoTip k="ingest" name={t('ingest.title')} /></h3>
        <label className="toggle-row" htmlFor={`${id}-on`} style={{ borderTop: 0, padding: 0 }}>
          <input id={`${id}-on`} type="checkbox" role="switch" className="switch" checked={!!v} onChange={() => onChange(v ? null : { ...NEW_INGEST, allow: [''] })} />
          <span className="perm-t"><span>{t('ingest.configure')}</span></span>
        </label>
      </div>
      <p className="small faint">{t('ingest.lead')}</p>
      <FieldErr err={err} field="ingest" />
      {v ? (
        <>
          <label className="toggle-row" htmlFor={`${id}-en`}>
            <input id={`${id}-en`} type="checkbox" role="switch" className="switch" checked={v.enabled} onChange={() => set({ enabled: !v.enabled })} aria-labelledby={`${id}-en-t`} />
            <span className="perm-t"><span><span id={`${id}-en-t`}>{t('ingest.enabled')}</span><InfoTip k="ingestEnabled" name={t('ingest.enabled')} /></span><span className="small faint">{t('ingest.enabledHelp')}</span></span>
          </label>
          <div className="form-grid">
            <div className="field">
              <span><label htmlFor={`${id}-host`}>{t('ingest.hostname')}</label><InfoTip k="ingestHost" name={t('ingest.hostname')} /></span>
              <input id={`${id}-host`} className="input mono" value={v.hostname} placeholder="ingest.example.com" maxLength={253} autoComplete="off" spellCheck={false}
                aria-invalid={err?.field === 'ingest.hostname' || undefined} onChange={(e) => set({ hostname: e.target.value })} />
              <span className="small faint">{t('ingest.hostnameHelp')}</span>
              <FieldErr err={err} field="ingest.hostname" />
            </div>
            <div className="form-grid tight">
              <div className="field">
                <span><label htmlFor={`${id}-mb`}>{t('ingest.body')}</label><InfoTip k="ingestLimits" name={`${t('ingest.body')} · ${t('ingest.rate')}`} /></span>
                <input id={`${id}-mb`} className="input" inputMode="numeric" value={v.bodyMB} maxLength={3} onChange={(e) => set({ bodyMB: e.target.value })} />
                <FieldErr err={err} field="ingest.bodyMB" />
              </div>
              <div className="field">
                <label htmlFor={`${id}-rate`}>{t('ingest.rate')}</label>
                <input id={`${id}-rate`} className="input" inputMode="numeric" value={v.rate} maxLength={3} onChange={(e) => set({ rate: e.target.value })} />
                <FieldErr err={err} field="ingest.rate" />
              </div>
            </div>
          </div>
          <div className="form-grid">
            <ListField id={`${id}-paths`} label={t('ingest.paths')} help={t('ingest.pathsHelp')} items={v.paths} onChange={(x) => set({ paths: x })}
              placeholder="/api/ingest" max={10} err={err} field="ingest.paths" mono info={<InfoTip k="ingestPaths" name={t('ingest.paths')} />} />
            <ListField id={`${id}-allow`} label={t('ingest.allow')} help={t('ingest.allowHelp')} items={v.allow} onChange={(x) => set({ allow: x })}
              placeholder="198.51.100.0/24" max={100} err={err} field="ingest.allow" mono info={<InfoTip k="ingestAllow" name={t('ingest.allow')} />} />
          </div>
          {afterSave ? <p className="note" role="note">{t(afterSave === 'here' ? 'ingest.filesHere' : 'ingest.filesAfterSave')}</p> : null}
        </>
      ) : null}
    </fieldset>
  );
}

const FILES = [
  { key: 'serverCrt', label: 'ingest.file.serverCrt', help: 'ingest.file.serverCrtHelp' },
  { key: 'serverKey', label: 'ingest.file.serverKey', help: 'ingest.file.serverKeyHelp' },
  { key: 'caCrt', label: 'ingest.file.caCrt', help: 'ingest.file.caCrtHelp' },
  { key: 'caCrl', label: 'ingest.file.caCrl', help: 'ingest.file.caCrlHelp' },
] as const;
type FileKey = (typeof FILES)[number]['key'];
const MAX_FILE = 64 * 1024;

/** a token field the browser does not treat as a password (no save prompt): plain text, masked by CSS, with a
 *  show/hide switch */
export function TokenInput({ id, value, onChange, placeholder, label, maxLength = 128, invalid }: {
  id?: string; value: string; onChange: (v: string) => void; placeholder?: string; label?: string; maxLength?: number; invalid?: boolean;
}) {
  const { t } = useT();
  const [shown, setShown] = useState(false);
  return (
    <span className="token-in">
      <input id={id} className={`input sm mono${value && !shown ? ' masked' : ''}`} type="text" value={value} maxLength={maxLength} placeholder={placeholder}
        aria-label={label} aria-invalid={invalid || undefined} autoComplete="off" autoCorrect="off" autoCapitalize="off" spellCheck={false}
        data-1p-ignore="" data-lpignore="true" data-form-type="other" onChange={(e) => onChange(e.target.value)} />
      <button type="button" className="btn sm ghost" aria-pressed={shown} onClick={() => setShown((x) => !x)}>{shown ? t('sites.conceal') : t('sites.reveal')}</button>
    </span>
  );
}

export function IngestFiles({ id, state, legacyIngest }: { id: string; state: { files: IngestFilesState; token: boolean; active: boolean }; legacyIngest: boolean }) {
  const router = useRouter();
  const { t } = useT();
  const uid = useId();
  const [picked, setPicked] = useState<Partial<Record<FileKey, { name: string; text: string }>>>({});
  const [err, setErr] = useState<FieldError>(null);
  const [own, setOwn] = useState('');
  const [token, setToken] = useState<string | null>(null);
  const [done, setDone] = useState<string | null>(null);
  const missing = FILES.filter((f) => !state.files[f.key]).length;

  async function pick(key: FileKey, file: File | undefined) {
    setErr(null); setDone(null);
    // the input is cleared after every pick (so the same file can be chosen again); no file = keep the earlier pick
    if (!file) return;
    if (file.size > MAX_FILE) { setErr({ field: key, message: t('siteErr.pemSize') }); return; }
    const text = await file.text();
    setPicked((p) => ({ ...p, [key]: { name: file.name, text } }));
  }
  const upload = async (password: string) => {
    const body: Record<string, unknown> = { action: 'ingestFiles', id, password };
    for (const [k, v] of Object.entries(picked)) body[k] = v.text;
    const r = await send('/api/sites', 'POST', body);
    if (!r.ok) {
      if (typeof r.data.field === 'string' && r.data.field !== 'id') { setErr({ field: r.data.field, message: r.error ?? '' }); return null; }
      return r.error;
    }
    setPicked({}); setErr(null); setDone(typeof r.data.warning === 'string' ? r.data.warning : t('ingest.uploaded'));
    router.refresh();
    return null;
  };
  const setTok = (mode: 'generate' | 'paste') => async (password: string) => {
    const r = await send('/api/sites', 'POST', { action: 'ingestToken', id, mode, ...(mode === 'paste' ? { token: own.trim() } : {}), password });
    if (!r.ok) return r.error;
    setOwn('');
    if (mode === 'generate' && typeof r.data.token === 'string') setToken(r.data.token);
    else setDone(t('ingest.tokenSaved'));
    router.refresh();
    return null;
  };
  const adopt = async (password: string) => {
    const r = await send('/api/sites', 'POST', { action: 'ingestAdopt', id, password });
    if (!r.ok) return r.error;
    setDone(t('ingest.adopted'));
    router.refresh();
    return null;
  };
  const ownOk = /^[A-Za-z0-9_-]{32,128}$/.test(own.trim());

  return (
    <fieldset className="site-sub" aria-labelledby={`${uid}-h`}>
      <div className="site-sub-h">
        <h3><span id={`${uid}-h`}>{t('ingest.filesTitle')}</span><InfoTip k="ingestFiles" name={t('ingest.filesTitle')} /></h3>
        <span className={`badge ${state.active ? 'ok' : 'warn'}`}>{state.active ? t('sites.ingest.active') : t('ingest.notActive')}</span>
      </div>
      <p className="small faint">{t('ingest.filesLead')}</p>
      <div className="ing-files">
        {FILES.map((f) => (
          <div key={f.key} className="field ing-file">
            <label htmlFor={`${uid}-${f.key}`}>
              {t(f.label)} {state.files[f.key] ? <span className="badge ok">{t('ingest.present')}</span> : <span className="badge neutral">{t('ingest.missing')}</span>}
            </label>
            {/* the browser's own file button speaks the browser's language – a hidden input with our own button instead */}
            <input id={`${uid}-${f.key}`} type="file" className="sr-only" accept=".pem,.crt,.key,.crl,.cer,text/plain"
              aria-invalid={err?.field === f.key || undefined} onChange={(e) => { const file = e.target.files?.[0]; e.target.value = ''; void pick(f.key, file); }} />
            <label htmlFor={`${uid}-${f.key}`} className="btn sm ing-pick">{picked[f.key] ? t('ingest.chooseOther') : t('ingest.choose')}</label>
            <span className="small faint">{picked[f.key] ? t('ingest.picked', { name: picked[f.key]!.name }) : t(f.help)}</span>
            <FieldErr err={err} field={f.key} />
          </div>
        ))}
      </div>
      <FieldErr err={err} field="files" />
      <div className="site-acts">
        <StepUpButton area="sites" label={t('ingest.upload')} buttonClass="btn primary sm" disabled={!Object.keys(picked).length}
          title={t('ingest.uploadTitle', { id })} description={t('ingest.uploadDesc')} confirmLabel={t('ingest.upload')} onConfirm={upload} />
        {missing && legacyIngest ? (
          <StepUpButton area="sites" label={t('ingest.adopt')} buttonClass="btn sm" title={t('ingest.adoptTitle')} description={t('ingest.adoptDesc')}
            confirmLabel={t('ingest.adoptConfirm')} onConfirm={adopt} />
        ) : null}
      </div>

      <div className="field">
        <span>{t('ingest.token')}<InfoTip k="ingestToken" name={t('ingest.token')} /> {state.token ? <span className="badge ok">{t('ingest.tokenSet')}</span> : <span className="badge neutral">{t('ingest.tokenNotSet')}</span>}</span>
        <span className="small faint">{t('ingest.tokenHelp')}</span>
        {token ? (
          <div className="ing-token" role="status">
            <CopyField value={token} label={t('ingest.token')} />
            <span className="note">{t('ingest.tokenOnce')}</span>
          </div>
        ) : null}
        <div className="site-acts">
          <StepUpButton area="sites" label={state.token ? t('ingest.tokenNew') : t('ingest.tokenGenerate')} buttonClass="btn sm"
            title={t('ingest.tokenGenerateTitle')} description={state.token ? t('ingest.tokenReplaceDesc') : t('ingest.tokenGenerateDesc')}
            confirmLabel={t('ingest.tokenGenerate')} onConfirm={setTok('generate')} />
        </div>
        <div className="link-row tok-row">
          <TokenInput value={own} onChange={setOwn} placeholder={t('ingest.tokenPastePlaceholder')} label={t('ingest.tokenPaste')} />
          <StepUpButton area="sites" label={t('ingest.tokenPaste')} buttonClass="btn sm" disabled={!ownOk} hint={own && !ownOk ? t('siteErr.token') : undefined}
            title={t('ingest.tokenPasteTitle')} description={t('ingest.tokenReplaceDesc')} confirmLabel={t('ui.save')} onConfirm={setTok('paste')} />
        </div>
      </div>
      {done ? <p className="success" role="status">{done}</p> : null}
    </fieldset>
  );
}
