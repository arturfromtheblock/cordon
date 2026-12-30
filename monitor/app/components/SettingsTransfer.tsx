'use client';
// Settings › Backup: the settings as a file. On the page only one line with two buttons; everything else is in the dialogs
// (ExportDialog.tsx, ImportDialog.tsx). Logic: lib/transfer-run.ts.
import { useCallback, useId, useRef, useState } from 'react';
import { useT } from '@/lib/i18n/client';
import { ExportDialog } from './ExportDialog';
import { ImportDialog } from './ImportDialog';

export function SettingsTransfer() {
  const { t } = useT();
  const uid = useId();
  const refs = { out: useRef<HTMLButtonElement>(null), in: useRef<HTMLButtonElement>(null) };
  const [open, setOpen] = useState<'out' | 'in' | null>(null);
  const closeOut = useCallback(() => { setOpen(null); refs.out.current?.focus(); }, [refs.out]);
  const closeIn = useCallback(() => { setOpen(null); refs.in.current?.focus(); }, [refs.in]);
  return (
    <section className="card tr-card" aria-labelledby={`${uid}-h`}>
      <div><h3 id={`${uid}-h`}>{t('tr.title')}</h3><p className="muted small">{t('tr.lead')}</p></div>
      <div className="site-acts">
        <button ref={refs.out} type="button" className="btn" aria-haspopup="dialog" onClick={() => setOpen('out')}>{t('tr.export')}</button>
        <button ref={refs.in} type="button" className="btn" aria-haspopup="dialog" onClick={() => setOpen('in')}>{t('tr.open')}</button>
      </div>
      {open === 'out' ? <ExportDialog onClose={closeOut} /> : open === 'in' ? <ImportDialog onClose={closeIn} /> : null}
    </section>
  );
}
