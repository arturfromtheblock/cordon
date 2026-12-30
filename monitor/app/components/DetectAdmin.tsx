'use client';
// Bans › Detection: attack tools and crawlers, decoy path, decoy names, tripwires, watch level – one card each. Every
// change asks for the password; the server checks the permission "ban_rules" and the names again (lib/detect-run.ts).
// Dates and figures come formatted from the server (components/DetectionTab.tsx).
import { useEffect, useId, useState, type ReactNode } from 'react';
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { useT } from '@/lib/i18n/client';
import { BOT_GROUPS, DT_NOTE_MAX, MAX_DECOY_NAMES, MAX_TRIPWIRES, NAME_MAX, NAME_MIN, NAME_SUGGESTIONS, type BotGroup } from '@/lib/detect-limits';
import { CopyField } from './IngestForm';
import { usePaged } from './ListPager';
import { StepUpButton, StepUpDialog, send } from './StepUp';

export interface DetectProps {
  canEdit: boolean;
  bots: Record<BotGroup, boolean>;
  /** entries per group ("113 names"), empty when the agent did not say */
  counts: Partial<Record<BotGroup, string>>;
  attackHits: string;
  /** sites that do not use the list */
  botsNote: string;
  decoyPath: boolean;
  paths: { site: string; path: string; hits: string }[];
  names: { name: string; hits: number }[];
  /** where names are checked and where not, as text */
  namesNote: string;
  tripwires: { name: string; note: string; used: string | null; added: string }[];
  watch: boolean;
  watchNote: string;
}

type Change = (payload: Record<string, unknown>, done?: (d: Record<string, unknown>) => void) => Promise<string | null>;
function useChange(): Change {
  const router = useRouter();
  return async (payload, done) => {
    const r = await send('/api/detect', 'POST', payload);
    if (!r.ok) return r.error;
    done?.(r.data);
    router.refresh();
    return null;
  };
}

function Toggle({ on, onChange, label, text, disabled }: { on: boolean; onChange: () => void; label: ReactNode; text: string; disabled: boolean }) {
  const id = useId();
  return (
    <label className="toggle-row" htmlFor={id}>
      <input id={id} type="checkbox" role="switch" className="switch" checked={on} disabled={disabled} onChange={onChange} aria-labelledby={`${id}-l`} aria-describedby={`${id}-d`} />
      <span className="perm-t"><span id={`${id}-l`}>{label}</span><span id={`${id}-d`} className="small faint">{text}</span></span>
    </label>
  );
}

/** "Save" of a card with switches: active once something differs from what is in force */
function SaveBar({ changed, payload, canEdit, onSaved, saved }: { changed: boolean; payload: Record<string, unknown>; canEdit: boolean; onSaved: () => void; saved: boolean }) {
  const { t } = useT();
  const change = useChange();
  if (!canEdit) return null;
  return (
    <div className="site-acts dt-end">
      <StepUpButton area="ban_rules" label={t('sys.save')} buttonClass="btn primary" disabled={!changed} title={t('dt.saveTitle')} description={t('dt.saveDesc')}
        confirmLabel={t('ui.save')} onConfirm={(password) => change({ op: 'set', ...payload, password }, onSaved)} />
      {saved && !changed ? <span className="success" role="status">{t('sys.savedNow')}</span> : null}
    </div>
  );
}

/** a switch position that follows the server once a change is in force */
function useDraft<V>(value: V): [V, (v: V) => void] {
  const [draft, setDraft] = useState(value);
  const mark = JSON.stringify(value);
  useEffect(() => { setDraft(JSON.parse(mark) as V); }, [mark]);
  return [draft, setDraft];
}

function BotsCard(p: DetectProps) {
  const { t } = useT();
  const [bots, setBots] = useDraft(p.bots);
  const [saved, setSaved] = useState(false);
  const changed = BOT_GROUPS.filter((g) => bots[g] !== p.bots[g]);
  return (
    <section className="card" aria-labelledby="dt-bots">
      <div className="card-head"><h3 id="dt-bots">{t('dt.bots.title')}</h3><span className="small faint">{t('dt.hits', { n: p.attackHits })}</span></div>
      <p className="muted small dt-lead">{t('dt.bots.lead')}</p>
      <div>
        {BOT_GROUPS.map((g) => (
          <Toggle key={g} on={bots[g]} disabled={!p.canEdit} onChange={() => { setBots({ ...bots, [g]: !bots[g] }); setSaved(false); }}
            label={<>{t(`dt.bots.${g}`)}{p.counts[g] ? <span className="faint small"> · {p.counts[g]}</span> : null}</>} text={t(`dt.bots.${g}Text`)} />
        ))}
      </div>
      <SaveBar canEdit={p.canEdit} changed={changed.length > 0} payload={{ bots: Object.fromEntries(changed.map((g) => [g, bots[g]])) }} saved={saved} onSaved={() => setSaved(true)} />
      {p.botsNote ? <p className="card-foot">{p.botsNote}</p> : null}
    </section>
  );
}

function PathCard(p: DetectProps) {
  const { t } = useT();
  const [on, setOn] = useDraft(p.decoyPath);
  const shown = usePaged(p.paths, t('dt.path.title'));
  const [saved, setSaved] = useState(false);
  return (
    <section className="card" aria-labelledby="dt-path">
      <div className="card-head"><h3 id="dt-path">{t('dt.path.title')}</h3></div>
      <p className="muted small dt-lead">{t('dt.path.lead')}</p>
      <div><Toggle on={on} disabled={!p.canEdit} onChange={() => { setOn(!on); setSaved(false); }} label={t('dt.path.on')} text={t('dt.path.onText')} /></div>
      {p.paths.length === 0 ? <p className="empty">{t('dt.path.none')}</p> : (
        <table className="t dt-paths">
          <thead><tr><th>{t('dt.path.site')}</th><th>{t('dt.path.path')}</th><th className="right">{t('dt.path.hits')}</th></tr></thead>
          <tbody>{shown.rows.map((x) => <tr key={x.site}><td>{x.site}</td><td className="mono">{x.path}</td><td className="right">{x.hits}</td></tr>)}</tbody>
        </table>
      )}
      {shown.bar}
      <SaveBar canEdit={p.canEdit} changed={on !== p.decoyPath} payload={{ decoyPath: on }} saved={saved} onSaved={() => setSaved(true)} />
    </section>
  );
}

function NamesCard(p: DetectProps) {
  const { t, f } = useT();
  const change = useChange();
  const uid = useId();
  const [value, setValue] = useState('');
  const [adding, setAdding] = useState<string | null>(null);
  const [removing, setRemoving] = useState<string | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  const shown = usePaged(p.names, t('dt.names.title'));
  const has = (n: string) => p.names.some((x) => x.name.toLowerCase() === n.toLowerCase());
  const full = p.names.length >= MAX_DECOY_NAMES;
  const name = value.trim();
  const open = (n: string) => { setMsg(null); setAdding(n); };
  const suggestions = NAME_SUGGESTIONS.filter((n) => !has(n));
  return (
    <section className="card" aria-labelledby="dt-names">
      <div className="card-head"><h3 id="dt-names">{t('dt.names.title')}</h3><span className="small faint">{p.names.length} / {MAX_DECOY_NAMES}</span></div>
      <p className="muted small dt-lead">{t('dt.names.lead')}</p>
      {p.names.length === 0 ? <p className="empty">{t('dt.names.empty')}</p> : (
        <table className="t dt-names">
          <thead><tr><th>{t('dt.wire.name')}</th><th className="right">{t('dt.path.hits')}</th>{p.canEdit ? <th /> : null}</tr></thead>
          <tbody>
            {shown.rows.map((x) => (
              <tr key={x.name}>
                <td className="mono any">{x.name}</td>
                <td className="right nowrap">{f.n(x.hits)}</td>
                {p.canEdit ? <td className="right"><button type="button" className="btn xs danger" aria-label={t('dt.names.removeAria', { name: x.name })} onClick={() => { setMsg(null); setRemoving(x.name); }}>{t('ui.remove')}</button></td> : null}
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {shown.bar}
      {p.canEdit ? (
        <>
          <form className="dt-add" onSubmit={(e) => { e.preventDefault(); if (name.length >= NAME_MIN) open(name); }}>
            <div className="field"><label htmlFor={`${uid}-n`}>{t('dt.names.new')}</label>
              <input id={`${uid}-n`} className="input mono" value={value} minLength={NAME_MIN} maxLength={NAME_MAX} required autoComplete="off" autoCapitalize="off" spellCheck={false}
                disabled={full} onChange={(e) => setValue(e.target.value)} /></div>
            <button type="submit" className="btn" disabled={full || name.length < NAME_MIN}>{t('ui.add')}</button>
          </form>
          {suggestions.length && !full ? (
            <div className="field" role="group" aria-labelledby={`${uid}-s`}>
              <span id={`${uid}-s`}>{t('dt.names.suggestions')}</span>
              <div className="uar-chips">{suggestions.map((n) => <button key={n} type="button" className="btn sm mono" onClick={() => open(n)}>{n}</button>)}</div>
            </div>
          ) : null}
          {full ? <span className="hint">{t('dt.names.full', { max: MAX_DECOY_NAMES })}</span> : null}
          {msg ? <span className="success" role="status">{msg}</span> : null}
          <p className="small c-warn dt-lead">{t('dt.names.warn')}</p>
        </>
      ) : null}
      <p className="card-foot">{p.namesNote}</p>
      <StepUpDialog area="ban_rules" open={adding !== null} onClose={() => setAdding(null)} title={t('dt.names.addTitle', { name: adding ?? '' })} confirmLabel={t('ui.add')}
        description={<>{t('dt.names.addDesc')} {t('dt.names.warn')}</>}
        onConfirm={(password) => change({ op: 'addNames', names: [adding], password }, () => { setMsg(t('dt.names.added', { name: adding ?? '' })); if (adding === name) setValue(''); })} />
      <StepUpDialog area="ban_rules" variant="danger" open={removing !== null} onClose={() => setRemoving(null)} title={t('dt.names.removeTitle', { name: removing ?? '' })} confirmLabel={t('ui.remove')}
        description={t('dt.names.removeDesc')} onConfirm={(password) => change({ op: 'removeName', name: removing, password }, () => setMsg(t('dt.names.removed', { name: removing ?? '' })))} />
    </section>
  );
}

/** a password-looking value for the entry next to the name; made in the browser, never sent anywhere */
function decoration(): string {
  const set = 'abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789-_!';
  return Array.from(crypto.getRandomValues(new Uint32Array(18)), (x) => set[x % set.length]).join('');
}

function TripwireCard(p: DetectProps) {
  const { t } = useT();
  const change = useChange();
  const uid = useId();
  const [adding, setAdding] = useState(false);
  const [note, setNote] = useState('');
  const [made, setMade] = useState<{ name: string; password: string } | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  const shown = usePaged(p.tripwires, t('dt.wire.title'));
  const full = p.tripwires.length >= MAX_TRIPWIRES;
  return (
    <section className="card" aria-labelledby="dt-wire">
      <div className="card-head"><h3 id="dt-wire">{t('dt.wire.title')}</h3><span className="small faint">{p.tripwires.length} / {MAX_TRIPWIRES}</span></div>
      <p className="muted small dt-lead">{t('dt.wire.lead')}</p>
      {made ? (
        <div className="dt-made" role="status">
          <span>{t('dt.wire.ready')}</span>
          <div className="field"><span>{t('dt.wire.name')}</span><CopyField value={made.name} label={t('dt.wire.name')} /></div>
          <div className="field"><span>{t('dt.wire.password')}</span><CopyField value={made.password} label={t('dt.wire.password')} />
            <span className="small faint">{t('dt.wire.passwordHelp')}</span></div>
          <div><button type="button" className="btn sm" onClick={() => setMade(null)}>{t('dt.wire.done')}</button></div>
        </div>
      ) : null}
      {p.tripwires.length === 0 ? <p className="empty">{t('dt.wire.empty')}</p> : (
        <ul className="dt-wires">
          {shown.rows.map((w) => (
            <li key={w.name}>
              <span className="dt-w">
                <span className="mono">{w.name}</span>
                {w.note ? <span className="small muted">{w.note}</span> : null}
                <span className="small faint">{w.added}</span>
              </span>
              <span className={w.used ? 'badge bad' : 'badge neutral'}>{w.used ?? t('dt.wire.unused')}</span>
              {p.canEdit ? (
                <StepUpButton area="ban_rules" label={t('ui.remove')} buttonClass="btn xs danger" variant="danger" title={t('dt.wire.removeTitle', { name: w.name })} description={t('dt.wire.removeDesc')}
                  confirmLabel={t('ui.remove')} onConfirm={(password) => change({ op: 'removeTripwire', name: w.name, password }, () => { setMsg(t('dt.wire.removed', { name: w.name })); if (made?.name === w.name) setMade(null); })} />
              ) : null}
            </li>
          ))}
        </ul>
      )}
      {shown.bar}
      {p.canEdit ? (
        <div className="site-acts dt-end">
          <button type="button" className="btn primary" disabled={full} onClick={() => { setMsg(null); setNote(''); setAdding(true); }}>{t('dt.wire.create')}</button>
          {full ? <span className="hint">{t('dt.wire.full', { max: MAX_TRIPWIRES })}</span> : null}
          {msg ? <span className="success" role="status">{msg}</span> : null}
        </div>
      ) : null}
      <StepUpDialog area="ban_rules" open={adding} onClose={() => setAdding(false)} title={t('dt.wire.createTitle')} confirmLabel={t('dt.wire.create')}
        description={(
          <div className="uar-form">
            <span>{t('dt.wire.createDesc')}</span>
            <div className="field"><label htmlFor={`${uid}-note`}>{t('dt.wire.note')}</label>
              <input id={`${uid}-note`} className="input" value={note} maxLength={DT_NOTE_MAX} autoComplete="off" aria-describedby={`${uid}-help`} onChange={(e) => setNote(e.target.value)} />
              <span id={`${uid}-help`} className="small faint">{t('dt.wire.noteHelp')}</span></div>
          </div>
        )}
        onConfirm={(password) => change({ op: 'addTripwire', note, password }, (d) => setMade({ name: String(d.name), password: decoration() }))} />
    </section>
  );
}

function WatchCard(p: DetectProps) {
  const { t } = useT();
  const [on, setOn] = useDraft(p.watch);
  const [saved, setSaved] = useState(false);
  return (
    <section className="card" aria-labelledby="dt-watch">
      <div className="card-head"><h3 id="dt-watch">{t('dt.watch.title')}</h3><Link href="/firewall?tab=watch">{t('dt.watch.link')}</Link></div>
      <p className="muted small dt-lead">{t('dt.watch.lead')}</p>
      <div><Toggle on={on} disabled={!p.canEdit} onChange={() => { setOn(!on); setSaved(false); }} label={t('dt.watch.on')} text={t('dt.watch.onText')} /></div>
      <SaveBar canEdit={p.canEdit} changed={on !== p.watch} payload={{ watch: on }} saved={saved} onSaved={() => setSaved(true)} />
      <p className="card-foot">{p.watchNote}</p>
    </section>
  );
}

/** the way out when the agent cannot read its file: the defaults, saved anew */
export function DetectReset() {
  const { t } = useT();
  const change = useChange();
  return (
    <div className="site-acts">
      <StepUpButton area="ban_rules" variant="danger" label={t('dt.reset')} buttonClass="btn danger" title={t('dt.resetTitle')} description={t('dt.resetDesc')}
        confirmLabel={t('dt.reset')} onConfirm={(password) => change({ op: 'reset', password })} />
    </div>
  );
}

export function DetectAdmin(p: DetectProps) {
  return (
    <>
      <div className="dt-grid"><BotsCard {...p} /><PathCard {...p} /></div>
      <div className="dt-grid"><NamesCard {...p} /><TripwireCard {...p} /></div>
      <WatchCard {...p} />
    </>
  );
}
