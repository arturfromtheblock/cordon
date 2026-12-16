'use client';
// Bans › Ban paths: the templates, the rules as a table and the "Add path" dialog with its preview (what the pattern
// would have hit in the last 24 hours, and whether the application answered such a path or it came from the own
// network). Every change asks for the password; the server checks the permission "ban_rules", the pattern and the
// sites' own paths again (lib/ban-paths-run.ts). Dates and hit figures come formatted from the server.
import { useEffect, useId, useRef, useState } from 'react';
import { useRouter } from 'next/navigation';
import { useT } from '@/lib/i18n/client';
import { BP_NOTE_MAX, BP_PATH_MAX, BP_PATH_MIN } from '@/lib/ban-path-limits';
import { StepUpButton, StepUpDialog, send } from './StepUp';

export interface BpRow { path: string; note: string; hits: string; added: string }
export interface BpPresetView { id: string; label: string; missing: string[] }
interface Preview { n: number; ips: number; used: number; own: number; top: { path: string; n: number }[]; partial: boolean; problem: string | null }

function AddPath({ open, onClose, onAdded }: { open: boolean; onClose: () => void; onAdded: (path: string) => void }) {
  const { t, f } = useT();
  const uid = useId();
  const [path, setPath] = useState('');
  const [note, setNote] = useState('');
  const [preview, setPreview] = useState<Preview | null>(null);
  const [failed, setFailed] = useState(false);
  const seq = useRef(0);
  const value = path.trim();

  // preview while typing (300 ms after the last key); an older answer never replaces a newer one
  useEffect(() => {
    if (!open) return;
    const mine = ++seq.current;
    setFailed(false);
    if (value.length < BP_PATH_MIN) { setPreview(null); return; }
    const id = window.setTimeout(async () => {
      try {
        const res = await fetch(`/api/ban-paths?path=${encodeURIComponent(value)}`, { cache: 'no-store' });
        const d = (await res.json()) as Partial<Preview> & { ok?: boolean };
        if (mine !== seq.current) return;
        if (!res.ok || d.ok === false || typeof d.n !== 'number' || !Array.isArray(d.top)) { setPreview(null); setFailed(true); return; }
        setPreview({ n: d.n, ips: d.ips ?? 0, used: d.used ?? 0, own: d.own ?? 0, top: d.top, partial: d.partial === true, problem: typeof d.problem === 'string' ? d.problem : null });
      } catch {
        if (mine === seq.current) { setPreview(null); setFailed(true); }
      }
    }, 300);
    return () => window.clearTimeout(id);
  }, [open, value]);

  const add = async (password: string) => {
    const r = await send('/api/ban-paths', 'POST', { op: 'add', rule: { path: value, note: note.trim() }, password });
    if (!r.ok) return r.error;
    setPath(''); setNote(''); setPreview(null);
    onAdded(value);
    return null;
  };

  return (
    <StepUpDialog area="ban_rules" open={open} onClose={onClose} title={t('bp.addTitle')} confirmLabel={t('bp.add')} onConfirm={add}
      description={(
        <div className="uar-form">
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
                {preview.used > 0 ? <span className="error">{t('bp.previewUsed', { n: f.n(preview.used) })}</span> : null}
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

export function BanPathsAdmin({ rows, presets, canEdit, max }: { rows: BpRow[]; presets: BpPresetView[]; canEdit: boolean; max: number }) {
  const router = useRouter();
  const { t } = useT();
  const [adding, setAdding] = useState(false);
  const [group, setGroup] = useState<BpPresetView | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  const full = rows.length >= max;

  const change = async (payload: Record<string, unknown>, done: string) => {
    const r = await send('/api/ban-paths', 'POST', payload);
    if (!r.ok) return r.error;
    setMsg(done);
    router.refresh();
    return null;
  };

  return (
    <>
      <div className="field" role="group" aria-labelledby="bp-sug">
        <span id="bp-sug">{t('bp.suggestions')}</span>
        <div className="uar-chips">
          {presets.map((p) => (
            <button key={p.id} type="button" className="btn sm" disabled={!canEdit || p.missing.length === 0 || full} onClick={() => setGroup(p)}>
              {p.label} <span className="n">{p.missing.length ? `+${p.missing.length}` : t('bp.presetDone')}</span>
            </button>
          ))}
        </div>
        <span className="small faint">{t('bp.suggestionsHelp')}</span>
      </div>
      <StepUpDialog area="ban_rules" open={group !== null} onClose={() => setGroup(null)} title={group ? t('bp.presetTitle', { label: group.label, n: group.missing.length }) : ''}
        confirmLabel={t('ui.add')}
        description={group ? (
          <div className="uar-form">
            <span>{t('bp.presetDesc')}</span>
            <span className="mono" style={{ overflowWrap: 'anywhere' }}>{group.missing.join('  ')}</span>
          </div>
        ) : undefined}
        onConfirm={(password) => change({ op: 'preset', group: group?.id, password }, t('bp.presetAdded', { n: group?.missing.length ?? 0 }))} />

      {rows.length === 0 ? <p className="empty">{t('bp.empty')}</p> : (
        <table className="t stack uar-t">
          <thead><tr><th>{t('bp.colPath')}</th><th className="right">{t('bp.colHits')}</th><th>{t('bp.colNote')}</th><th>{t('bp.colAdded')}</th>{canEdit ? <th /> : null}</tr></thead>
          <tbody>
            {rows.map((r) => (
              <tr key={r.path}>
                <td className="mono uar-text full">{r.path}</td>
                <td className="right nowrap">{r.hits}<span className="faint small"> {t('bp.hitsUnit')}</span></td>
                <td className="muted uar-note">{r.note || <span className="faint">–</span>}</td>
                <td className="muted small" style={{ overflowWrap: 'anywhere' }}>{r.added}</td>
                {canEdit ? (
                  <td className="right act">
                    <StepUpButton area="ban_rules" label={t('ui.remove')} buttonClass="btn xs danger" variant="danger" title={t('bp.removeTitle', { path: r.path })}
                      description={t('bp.removeDesc')} confirmLabel={t('ui.remove')}
                      onConfirm={(password) => change({ op: 'remove', path: r.path, password }, t('bp.removed', { path: r.path }))} />
                  </td>
                ) : null}
              </tr>
            ))}
          </tbody>
        </table>
      )}

      {canEdit ? (
        <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: '10px 14px' }}>
          <button type="button" className="btn primary" disabled={full} onClick={() => { setMsg(null); setAdding(true); }}>{t('bp.add')}</button>
          {full ? <span className="hint">{t('bp.full', { max })}</span> : null}
          {msg ? <span className="success" role="status">{msg}</span> : null}
        </div>
      ) : null}
      <AddPath open={adding} onClose={() => setAdding(false)} onAdded={(path) => { setMsg(t('bp.added', { path })); router.refresh(); }} />
    </>
  );
}
