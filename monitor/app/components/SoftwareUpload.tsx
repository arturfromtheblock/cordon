'use client';
// Lockfile of the app behind a site (site form, section "Vulnerabilities"): for packages the container does not show. The file is
// read by the server and not kept; names and versions stay (lib/vulns-upload.ts).
import { useId, useState } from 'react';
import { useRouter } from 'next/navigation';
import type { SoftwareView } from '@/lib/vulns-view';
import { useT } from '@/lib/i18n/client';
import { StepUpButton, send } from './StepUp';

const NAMES = ['package-lock.json', 'npm-shrinkwrap.json', 'pnpm-lock.yaml', 'yarn.lock', 'package.json'];
const MAX = 8 * 1024 * 1024;

export function SoftwareUpload({ site, upload }: { site: string; upload: SoftwareView['upload'] }) {
  const router = useRouter();
  const { t } = useT();
  const uid = useId();
  const [picked, setPicked] = useState<{ name: string; text: string }[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState<string | null>(null);

  const pick = async (files: File[]) => {
    setDone(null); setError(null);
    if (!files.length) return;
    // browsers add " (1)" to a file downloaded twice
    const named = files.map((file) => ({ file, name: file.name.replace(/ ?\(\d+\)(?=\.\w+$)/, '') }));
    if (named.length > 2 || named.some((f) => !NAMES.includes(f.name))) { setError(t('vuln.up.err.files')); return; }
    if (named.reduce((n, f) => n + f.file.size, 0) > MAX) { setError(t('vuln.up.err.tooLarge')); return; }
    try { setPicked(await Promise.all(named.map(async (f) => ({ name: f.name, text: await f.file.text() })))); } catch { setError(t('vuln.up.err.malformed')); }
  };
  const act = (action: 'upload' | 'remove') => async (password: string) => {
    const r = await send('/api/software', 'POST', { action, site, password, ...(action === 'upload' ? { files: picked } : {}) });
    if (!r.ok) return r.error;
    setPicked([]); setError(null);
    setDone(typeof r.data.message === 'string' ? r.data.message : t('vuln.up.removed'));
    router.refresh();
    return null;
  };
  return (
    <div className="field ing-file vl-up">
      <span className="vl-up-h">{t('vuln.up.title')}</span>
      <span className="small faint">{t('vuln.up.help')}</span>
      {upload ? <span className={`small ${upload.warn ? '' : 'muted'}`}>{upload.text}</span> : null}
      <div className="site-acts">
        <input id={`${uid}-f`} type="file" multiple className="sr-only" accept=".json,.yaml,.lock" aria-describedby={error ? `${uid}-e` : undefined} aria-invalid={error ? true : undefined}
          onChange={(e) => { const files = [...(e.target.files ?? [])]; e.target.value = ''; void pick(files); }} />
        <label htmlFor={`${uid}-f`} className="btn sm ing-pick">{picked.length ? t('ingest.chooseOther') : t('ingest.choose')}</label>
        <StepUpButton area="sites" label={t('ingest.upload')} buttonClass="btn primary sm" disabled={!picked.length} title={t('vuln.up.uploadTitle', { id: site })}
          description={t('vuln.up.uploadDesc')} confirmLabel={t('ingest.upload')} onConfirm={act('upload')} />
        {upload ? (
          <StepUpButton area="sites" label={t('vuln.up.remove')} buttonClass="btn sm" title={t('vuln.up.removeTitle', { id: site })}
            description={t('vuln.up.removeDesc')} confirmLabel={t('vuln.up.remove')} onConfirm={act('remove')} />
        ) : null}
      </div>
      {picked.length ? <span className="small faint">{t('ingest.picked', { name: picked.map((f) => f.name).join(', ') })}</span> : null}
      {error ? <p id={`${uid}-e`} className="error small" role="alert">{error}</p> : null}
      {done ? <p className="success small" role="status">{done}</p> : null}
    </div>
  );
}
