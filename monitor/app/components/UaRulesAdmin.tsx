'use client';
// Bans › User agents: the switch for requests without a User-Agent, the suggestion groups, the rules as a table and the
// "Add rule" dialog with its preview (how many requests of the last 24 hours the text would have matched). Every change
// asks for the password; the server checks the permission "ban_rules" and the rule again (lib/ua-rules-run.ts). Dates
// and the hit figures come formatted from the server (no date formatting here).
import { useEffect, useId, useRef, useState, type ReactNode } from 'react';
import { useRouter } from 'next/navigation';
import { useT } from '@/lib/i18n/client';
import { UA_ACTIONS, UA_NOTE_MAX, UA_TAB, UA_TEXT_MAX, UA_TEXT_MIN, type UaAction } from '@/lib/ua-limits';
import { Seg } from './Seg';
import { StepUpButton, StepUpDialog, send } from './StepUp';

export interface UaRow { text: string; action: UaAction; note: string; hits: string; added: string }
export interface UaPresetView { id: string; label: string; missing: string[]; warn: boolean }
interface Preview { n: number; top: { ua: string; n: number }[]; problem: string | null }

const ACTION_TONE: Record<UaAction, string> = { block: 'rej', check: 'info' };

function AddRule({ open, onClose, prefill, onAdded }: { open: boolean; onClose: () => void; prefill: string; onAdded: (text: string) => void }) {
  const { t, f } = useT();
  const uid = useId();
  const [text, setText] = useState(prefill);
  const [action, setAction] = useState<UaAction>('block');
  const [note, setNote] = useState('');
  const [preview, setPreview] = useState<Preview | null>(null);
  const [failed, setFailed] = useState(false);
  const seq = useRef(0);
  const value = text.trim();

  // preview while typing (300 ms after the last key); an older answer never replaces a newer one
  useEffect(() => {
    if (!open) return;
    const mine = ++seq.current;
    setFailed(false);
    if (value.length < UA_TEXT_MIN) { setPreview(null); return; }
    const id = window.setTimeout(async () => {
      try {
        const res = await fetch(`/api/ua-rules?text=${encodeURIComponent(value)}`, { cache: 'no-store' });
        const d = (await res.json()) as Partial<Preview> & { ok?: boolean };
        if (mine !== seq.current) return;
        if (!res.ok || d.ok === false || typeof d.n !== 'number' || !Array.isArray(d.top)) { setPreview(null); setFailed(true); return; }
        setPreview({ n: d.n, top: d.top, problem: typeof d.problem === 'string' ? d.problem : null });
      } catch {
        if (mine === seq.current) { setPreview(null); setFailed(true); }
      }
    }, 300);
    return () => window.clearTimeout(id);
  }, [open, value]);

  const add = async (password: string) => {
    const r = await send('/api/ua-rules', 'POST', { op: 'add', rule: { text: value, action, note: note.trim() }, password });
    if (!r.ok) return r.error;
    setText(''); setNote(''); setAction('block'); setPreview(null);
    onAdded(value);
    return null;
  };

  return (
    <StepUpDialog area="ban_rules" open={open} onClose={onClose} title={t('uar.addTitle')} confirmLabel={t('uar.add')} onConfirm={add}
      description={(
        <div className="uar-form">
          <div className="field">
            <label htmlFor={`${uid}-t`}>{t('uar.colText')}</label>
            <input id={`${uid}-t`} className="input mono" value={text} maxLength={UA_TEXT_MAX} required autoComplete="off" autoCapitalize="off" spellCheck={false}
              placeholder="sqlmap" aria-describedby={`${uid}-th ${uid}-pv`} aria-invalid={preview?.problem ? true : undefined} onChange={(e) => setText(e.target.value)} />
            <span id={`${uid}-th`} className="small faint">{t('uar.textHelp', { min: UA_TEXT_MIN, max: UA_TEXT_MAX })}</span>
          </div>
          <div id={`${uid}-pv`} className="uar-preview" role="status">
            {preview?.problem ? <span className="error">{preview.problem}</span> : null}
            {preview ? (
              <>
                <span className={preview.n > 0 ? '' : 'faint'}>{t('uar.preview', { n: f.n(preview.n) })}</span>
                {preview.top.length ? (
                  <ul aria-label={t('uar.previewTop')}>
                    {preview.top.map((x) => <li key={x.ua}><span className="n">{f.n(x.n)}</span><span className="ua mono">{x.ua}</span></li>)}
                  </ul>
                ) : null}
              </>
            ) : <span className="faint">{failed ? t('uar.previewFailed') : t('uar.previewEmpty')}</span>}
          </div>
          <div className="field">
            <span id={`${uid}-a`}>{t('uar.colAction')}</span>
            <Seg label={t('uar.colAction')} items={UA_ACTIONS.map((k) => ({ key: k, label: t(`uar.action.${k}`), current: action === k, onClick: () => setAction(k) }))} />
            <span className="small faint">{t(`uar.actionHelp.${action}`)}</span>
          </div>
          <div className="field">
            <label htmlFor={`${uid}-n`}>{t('uar.colNote')}</label>
            <input id={`${uid}-n`} className="input" value={note} maxLength={UA_NOTE_MAX} autoComplete="off" onChange={(e) => setNote(e.target.value)} />
          </div>
        </div>
      )} />
  );
}

/** `rows`: the rules of the page shown; `total`: number of all rules; `pager`: the bar under the table (components/Pager.tsx) */
export function UaRulesAdmin({ blockEmpty, emptyHits, rows, total, presets, canEdit, prefill, max, pager }: {
  blockEmpty: boolean;
  /** requests without a User-Agent blocked in the last 24 hours (formatted) – null while the switch is off */
  emptyHits: string | null;
  rows: UaRow[]; total: number; presets: UaPresetView[]; canEdit: boolean;
  /** text for "Add rule" taken over from a request (?ua=…); the dialog then opens at once */
  prefill: string;
  max: number;
  pager?: ReactNode;
}) {
  const router = useRouter();
  const { t } = useT();
  const [adding, setAdding] = useState(false);
  const [emptyOpen, setEmptyOpen] = useState(false);
  const [group, setGroup] = useState<UaPresetView | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  const full = total >= max;
  // coming from a request ("Block this user agent"): open the dialog with the text filled in
  useEffect(() => { if (prefill && canEdit) setAdding(true); }, [prefill, canEdit]);

  const change = async (payload: Record<string, unknown>, done: string) => {
    const r = await send('/api/ua-rules', 'POST', payload);
    if (!r.ok) return r.error;
    setMsg(done);
    router.refresh();
    return null;
  };

  return (
    <>
      <div className="perms">
        <label className="toggle-row" htmlFor="uar-empty">
          <input id="uar-empty" type="checkbox" role="switch" className="switch" checked={blockEmpty} disabled={!canEdit} onChange={() => setEmptyOpen(true)} />
          <span className="perm-t">
            <span>{t('uar.blockEmpty')}</span>
            <span className="small faint">{emptyHits !== null ? t('uar.blockEmptyHits', { n: emptyHits }) : t('uar.blockEmptyHelp')}</span>
          </span>
        </label>
      </div>
      <StepUpDialog area="ban_rules" open={emptyOpen} onClose={() => setEmptyOpen(false)} title={t(blockEmpty ? 'uar.emptyOffTitle' : 'uar.emptyOnTitle')}
        description={t(blockEmpty ? 'uar.emptyOffDesc' : 'uar.emptyOnDesc')} confirmLabel={t(blockEmpty ? 'uar.emptyOff' : 'uar.emptyOn')}
        onConfirm={(password) => change({ op: 'blockEmpty', value: !blockEmpty, password }, t('uar.saved'))} />

      {canEdit ? (
        <div className="field" role="group" aria-labelledby="uar-sug">
          <span id="uar-sug">{t('uar.suggestions')}</span>
          <div className="uar-chips">
            {presets.map((p) => (
              <button key={p.id} type="button" className="btn sm" disabled={p.missing.length === 0 || full} onClick={() => setGroup(p)}
                title={p.warn ? t('uar.presetWarn') : undefined}>
                {p.label} <span className="n">{p.missing.length ? `+${p.missing.length}` : t('uar.presetDone')}</span>{p.warn ? <span className="c-warn" aria-hidden="true">!</span> : null}
              </button>
            ))}
          </div>
          <span className="small faint">{t('uar.suggestionsHelp')}</span>
        </div>
      ) : null}
      <StepUpDialog area="ban_rules" open={group !== null} onClose={() => setGroup(null)} title={group ? t('uar.presetTitle', { label: group.label, n: group.missing.length }) : ''}
        confirmLabel={t('ui.add')}
        description={group ? (
          <div className="uar-form">
            <span>{t('uar.presetDesc')}</span>
            <span className="mono" style={{ overflowWrap: 'anywhere' }}>{group.missing.join(', ')}</span>
            {group.warn ? <p className="note small">{t('uar.presetWarn')}</p> : null}
          </div>
        ) : undefined}
        onConfirm={(password) => change({ op: 'preset', group: group?.id, password }, t('uar.presetAdded', { n: group?.missing.length ?? 0 }))} />

      {rows.length === 0 ? <p className="empty">{t('uar.empty')}</p> : (
        <table className="t stack uar-t">
          <thead><tr><th>{t('uar.colText')}</th><th>{t('uar.colAction')}</th><th className="right">{t('uar.colHits')}</th><th>{t('uar.colNote')}</th><th>{t('uar.colAdded')}</th>{canEdit ? <th /> : null}</tr></thead>
          <tbody>
            {rows.map((r) => (
              <tr key={r.text}>
                <td className="mono uar-text full">{r.text}</td>
                <td><span className={`badge ${ACTION_TONE[r.action]}`}>{t(`uar.action.${r.action}`)}</span></td>
                <td className="right nowrap">{r.hits}<span className="faint small"> {t('uar.hitsUnit')}</span></td>
                <td className="muted uar-note">{r.note || <span className="faint">–</span>}</td>
                <td className="muted small" style={{ overflowWrap: 'anywhere' }}>{r.added}</td>
                {canEdit ? (
                  <td className="right act">
                    <StepUpButton area="ban_rules" label={t('ui.remove')} buttonClass="btn xs danger" variant="danger" title={t('uar.removeTitle', { text: r.text })}
                      description={t('uar.removeDesc')} confirmLabel={t('ui.remove')}
                      onConfirm={(password) => change({ op: 'remove', text: r.text, password }, t('uar.removed', { text: r.text }))} />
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
          <button type="button" className="btn primary" disabled={full} onClick={() => { setMsg(null); setAdding(true); }}>{t('uar.add')}</button>
          {full ? <span className="hint">{t('uar.full', { max })}</span> : null}
          {msg ? <span className="success" role="status">{msg}</span> : null}
        </div>
      ) : null}
      <AddRule key={prefill} open={adding} prefill={prefill} onClose={() => { setAdding(false); if (prefill) router.replace(`?tab=${UA_TAB}`, { scroll: false }); }}
        onAdded={(text) => { setMsg(t('uar.added', { text })); router.refresh(); }} />
    </>
  );
}
