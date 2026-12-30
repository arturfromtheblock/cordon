'use client';
// The "Add ban path" dialog: pattern, preview (what it would have hit in the last 24 hours) and OK or STOP. Used by
// Bans › Ban paths and, with the path filled in, by the requests in a table (components/BanPathHit.tsx).
import { useEffect, useId, useRef, useState } from 'react';
import { useT } from '@/lib/i18n/client';
import { BP_NOTE_MAX, BP_PATH_MAX, BP_PATH_MIN } from '@/lib/ban-path-limits';
import { banPathChoices } from '@/lib/ban-path-suggest';
import { StepUpDialog, send } from './StepUp';

interface Stop { path: string; why: string; text: string }
export interface Check { stops: Stop[]; gaps: string[]; unsure: boolean }
interface Preview extends Check { n: number; ips: number; own: number; top: { path: string; n: number }[]; partial: boolean; problem: string | null }

export const checkOf = (d: Partial<Check>): Check => ({ stops: Array.isArray(d.stops) ? d.stops : [], gaps: Array.isArray(d.gaps) ? d.gaps : [], unsure: d.unsure === true });

/** what the check could not look at: apps without a readable list of their paths, a log with too many different ones */
export function Gaps({ check }: { check: Check }) {
  const { t } = useT();
  return (
    <>
      {check.gaps.length ? <span className="small faint">{t('bp.check.gaps', { sites: check.gaps.join(', ') })}</span> : null}
      {check.unsure ? <span className="small c-warn">{t('bp.check.unsure')}</span> : null}
    </>
  );
}

/** `from`: opened on a request – its path is filled in and wider patterns are offered (lib/ban-path-suggest.ts) */
export function AddPath({ open, onClose, onAdded, from }: { open: boolean; onClose: () => void; onAdded: (path: string) => void; from?: { path: string; note: string } }) {
  const { t, f } = useT();
  const uid = useId();
  const [path, setPath] = useState(from?.path ?? '');
  const [note, setNote] = useState(from?.note ?? '');
  const choices = from ? banPathChoices(from.path) : [];
  const [preview, setPreview] = useState<Preview | null>(null);
  const [failed, setFailed] = useState(false);
  const [force, setForce] = useState(false);
  const seq = useRef(0);
  const value = path.trim();

  // preview while typing (300 ms after the last key); an older answer never replaces a newer one
  useEffect(() => {
    if (!open) return;
    const mine = ++seq.current;
    setFailed(false); setForce(false);
    if (value.length < BP_PATH_MIN) { setPreview(null); return; }
    const id = window.setTimeout(async () => {
      try {
        const res = await fetch(`/api/ban-paths?path=${encodeURIComponent(value)}`, { cache: 'no-store' });
        const d = (await res.json()) as Partial<Preview> & { ok?: boolean };
        if (mine !== seq.current) return;
        if (!res.ok || d.ok === false || typeof d.n !== 'number' || !Array.isArray(d.top)) { setPreview(null); setFailed(true); return; }
        setPreview({ n: d.n, ips: d.ips ?? 0, own: d.own ?? 0, top: d.top, ...checkOf(d), partial: d.partial === true, problem: typeof d.problem === 'string' ? d.problem : null });
      } catch {
        if (mine === seq.current) { setPreview(null); setFailed(true); }
      }
    }, 300);
    return () => window.clearTimeout(id);
  }, [open, value]);

  const add = async (password: string) => {
    const r = await send('/api/ban-paths', 'POST', { op: 'add', rule: { path: value, note: note.trim() }, force, password });
    if (!r.ok) return r.error;
    setPath(''); setNote(''); setPreview(null); setForce(false);
    onAdded(value);
    return null;
  };

  return (
    <StepUpDialog area="ban_rules" open={open} onClose={onClose} title={t('bp.addTitle')} confirmLabel={t('bp.add')} onConfirm={add}
      description={(
        <div className="uar-form">
          {from ? <span className="muted">{t('bp.fromDesc')}</span> : null}
          {choices.length > 1 ? (
            <div className="field" role="radiogroup" aria-labelledby={`${uid}-c`}>
              <span id={`${uid}-c`}>{t('bp.choice')}</span>
              {choices.map((c) => (
                <label key={c.path} className="code-pick bp-choice"><input type="radio" name={`${uid}-choice`} checked={value === c.path} onChange={() => setPath(c.path)} />
                  <span>{t(`bp.choice.${c.kind}`)} <span className="mono faint">{c.path}</span></span></label>
              ))}
            </div>
          ) : null}
          <div className="field">
            <label htmlFor={`${uid}-p`}>{t('bp.colPath')}</label>
            <input id={`${uid}-p`} className="input mono" value={path} maxLength={BP_PATH_MAX} required autoComplete="off" autoCapitalize="off" spellCheck={false}
              placeholder="/.git/" aria-describedby={`${uid}-ph ${uid}-pv`} aria-invalid={preview?.problem ? true : undefined} onChange={(e) => setPath(e.target.value)} />
            <span id={`${uid}-ph`} className="small faint">{t('bp.pathHelp', { min: BP_PATH_MIN, max: BP_PATH_MAX })} {t('bp.syntax')}</span>
          </div>
          <div id={`${uid}-pv`} className="uar-preview" role="status">
            {preview?.problem ? <span className="error">{preview.problem}</span> : null}
            {preview && !preview.problem ? (
              <>
                <span className={preview.n > 0 ? '' : 'faint'}>{t('bp.preview', { n: f.n(preview.n), ips: f.n(preview.ips) })}</span>
                {preview.stops.length ? (
                  <>
                    <span><span className="badge bad">{t('bp.check.stop')}</span> {preview.stops[0].text}</span>
                    {preview.stops[0].why === 'log' ? (
                      <label style={{ display: 'flex', gap: 8, alignItems: 'flex-start' }}><input type="checkbox" checked={force} onChange={(e) => setForce(e.target.checked)} /> {t('bp.check.force')}</label>
                    ) : null}
                  </>
                ) : <span><span className="badge ok">{t('bp.check.ok')}</span> {t('bp.check.okText')}</span>}
                <Gaps check={preview} />
                {preview.own > 0 ? <span className="c-warn">{t('bp.previewOwn', { n: f.n(preview.own) })}</span> : null}
                {preview.partial ? <span className="c-warn">{t('bp.previewPartial')}</span> : null}
                {preview.top.length ? (
                  <ul aria-label={t('bp.previewTop')}>
                    {preview.top.map((x) => <li key={x.path}><span className="n">{f.n(x.n)}</span><span className="ua mono">{x.path}</span></li>)}
                  </ul>
                ) : null}
              </>
            ) : null}
            {!preview ? <span className="faint">{failed ? t('bp.previewFailed') : t('bp.previewEmpty')}</span> : null}
          </div>
          <div className="field">
            <label htmlFor={`${uid}-n`}>{t('bp.colNote')}</label>
            <input id={`${uid}-n`} className="input" value={note} maxLength={BP_NOTE_MAX} autoComplete="off" onChange={(e) => setNote(e.target.value)} />
          </div>
        </div>
      )} />
  );
}
