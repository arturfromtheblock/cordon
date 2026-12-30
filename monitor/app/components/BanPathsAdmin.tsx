'use client';
// Bans › Ban paths: the templates, the rules as a table and the "Add path" dialog with its preview (what the pattern
// would have hit in the last 24 hours) and OK or STOP: does a site need the path (lib/ban-path-check.ts). A template
// leaves stopped paths out, and rules in force that an app needs by now are marked in the table. Every change asks for the password; the server checks the permission "ban_rules", the pattern and the
// sites' own paths again (lib/ban-paths-run.ts). Dates and hit figures come formatted from the server.
import { useEffect, useState, type ReactNode } from 'react';
import { useRouter } from 'next/navigation';
import { useT } from '@/lib/i18n/client';
import { AddPath, checkOf, Gaps, type Check } from './BanPathDialog';
import { StepUpButton, StepUpDialog, send } from './StepUp';

export interface BpRow { path: string; note: string; hits: string; added: string }
export interface BpPresetView { id: string; label: string; missing: string[] }
async function loadCheck(query: string): Promise<Check | null> {
  try {
    const res = await fetch(`/api/ban-paths?${query}`, { cache: 'no-store' });
    const d = (await res.json()) as Partial<Check> & { ok?: boolean };
    return res.ok && d.ok === true ? checkOf(d) : null;
  } catch { return null; }
}

/** `rows`: the rules of the page shown; `paths`: all rules in force; `pager`: the bar under the table (components/Pager.tsx) */
export function BanPathsAdmin({ rows, paths, presets, canEdit, max, pager }: { rows: BpRow[]; paths: string[]; presets: BpPresetView[]; canEdit: boolean; max: number; pager?: ReactNode }) {
  const router = useRouter();
  const { t } = useT();
  const [adding, setAdding] = useState(false);
  const [group, setGroup] = useState<BpPresetView | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  const [groupCheck, setGroupCheck] = useState<Check | 'failed' | null>(null);
  const [needed, setNeeded] = useState<ReadonlyMap<string, string>>(new Map());
  const full = paths.length >= max;

  // the rules in force, checked after the page is there (reading the apps can take a few seconds)
  const inForce = paths.join(' ');
  useEffect(() => {
    let live = true;
    void loadCheck('check=rules').then((c) => { if (live && c) setNeeded(new Map(c.stops.map((s) => [s.path, s.text]))); });
    return () => { live = false; };
  }, [inForce]);
  const groupId = group?.id ?? null;
  useEffect(() => {
    if (!groupId) return;
    let live = true;
    setGroupCheck(null);
    void loadCheck(`group=${encodeURIComponent(groupId)}`).then((c) => { if (live) setGroupCheck(c ?? 'failed'); });
    return () => { live = false; };
  }, [groupId]);
  // a rule an app needs by now must not hide on another page of the table
  const shown = new Set(rows.map((r) => r.path));
  const elsewhere = [...needed.keys()].filter((p) => !shown.has(p));
  const stopped = new Set(groupCheck && groupCheck !== 'failed' ? groupCheck.stops.map((s) => s.path) : []);

  const change = async (payload: Record<string, unknown>, done: string | ((d: Record<string, unknown>) => string)) => {
    const r = await send('/api/ban-paths', 'POST', payload);
    if (!r.ok) return r.error;
    setMsg(typeof done === 'string' ? done : done(r.data));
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
            <span className="mono" style={{ overflowWrap: 'anywhere' }}>{group.missing.filter((p) => !stopped.has(p)).join('  ')}</span>
            <div className="uar-preview" role="status">
              {groupCheck === null ? <span className="faint">{t('bp.check.running')}</span> : null}
              {groupCheck === 'failed' ? <span className="c-warn">{t('bp.check.failed')}</span> : null}
              {groupCheck && groupCheck !== 'failed' ? (
                <>
                  {groupCheck.stops.length < group.missing.length
                    ? <span><span className="badge ok">{t('bp.check.ok')}</span> {t('bp.check.groupOk', { n: group.missing.length - groupCheck.stops.length })}</span> : null}
                  {groupCheck.stops.map((s) => <span key={s.path}><span className="badge bad">{t('bp.check.stop')}</span> <span className="mono">{s.path}</span> – {s.text}</span>)}
                  <Gaps check={groupCheck} />
                </>
              ) : null}
            </div>
          </div>
        ) : undefined}
        onConfirm={(password) => change({ op: 'preset', group: group?.id, password }, (d) => t('bp.presetAdded', { n: Number(d.added) || 0 }) + (Number(d.skipped) > 0 ? ` ${t('bp.presetSkipped', { n: Number(d.skipped) })}` : ''))} />

      {elsewhere.length ? (
        <div className="uar-preview" role="status">
          <span>{t('bp.check.elsewhere')}</span>
          {elsewhere.map((p) => <span key={p}><span className="badge bad">{t('bp.check.stop')}</span> <span className="mono">{p}</span> – {needed.get(p)}</span>)}
        </div>
      ) : null}
      {rows.length === 0 ? <p className="empty">{t('bp.empty')}</p> : (
        <table className="t stack uar-t">
          <thead><tr><th>{t('bp.colPath')}</th><th className="right">{t('bp.colHits')}</th><th>{t('bp.colNote')}</th><th>{t('bp.colAdded')}</th>{canEdit ? <th /> : null}</tr></thead>
          <tbody>
            {rows.map((r) => (
              <tr key={r.path}>
                <td className="uar-text full"><span className="mono">{r.path}</span>{needed.has(r.path) ? (
                  <span className="small" style={{ display: 'block' }}><span className="badge bad">{t('bp.check.stop')}</span> {needed.get(r.path)}</span>
                ) : null}</td>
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
      {pager}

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
