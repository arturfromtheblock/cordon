'use client';
// Bans › Attack protection: attack mode (switch and duration), the automatic, the early drop and the sites left out. Every
// change asks for the password; the server checks the permission "ban_rules" and the values again (lib/protect-run.ts).
// Dates and figures come formatted from the server (components/ProtectTab.tsx).
import { useEffect, useId, useState } from 'react';
import { useRouter } from 'next/navigation';
import { useT } from '@/lib/i18n/client';
import type { TKey } from '@/lib/i18n';
import { DROP_MODES, DURATIONS, RATE_MAX, RATE_MIN, type ProtectSet } from '@/lib/protect-limits';
import { Seg } from './Seg';
import { StepUpButton, send } from './StepUp';

export interface ProtectProps {
  canEdit: boolean;
  /** the stored setting cannot be read: saving writes it anew, also without a change */
  broken: boolean;
  set: ProtectSet;
  sites: { id: string; domain: string }[];
  attack: { auto: boolean; text: string } | null;
  traffic: string;
  busiest: number;
  paused: string | null;
  dropState: string | null;
  dropNote: string | null;
}

function useChange() {
  const router = useRouter();
  return async (payload: Record<string, unknown>, done?: () => void): Promise<string | null> => {
    const r = await send('/api/protect', 'POST', payload);
    if (!r.ok) return r.error;
    done?.();
    router.refresh();
    return null;
  };
}
/** a draft that follows the server once a change is in force */
function useDraft<V>(value: V): [V, (v: V) => void] {
  const [draft, setDraft] = useState(value);
  const mark = JSON.stringify(value);
  useEffect(() => { setDraft(JSON.parse(mark) as V); }, [mark]);
  return [draft, setDraft];
}

/** "Save" of one card: the whole setting goes along, the other cards' parts as they are in force */
function SaveBar({ p, part, changed }: { p: ProtectProps; part: Partial<ProtectSet> | null; changed: boolean }) {
  const { t } = useT();
  const change = useChange();
  const [saved, setSaved] = useState(false);
  useEffect(() => { if (changed) setSaved(false); }, [changed]);
  if (!p.canEdit) return null;
  return (
    <div className="site-acts dt-end">
      <StepUpButton area="ban_rules" label={t('sys.save')} buttonClass="btn primary" disabled={!part || !(changed || p.broken)} title={t('prot.saveTitle')} description={t('prot.saveDesc')}
        confirmLabel={t('ui.save')} onConfirm={(password) => change({ op: 'set', ...p.set, ...part, password }, () => setSaved(true))} />
      {saved && !changed ? <span className="success" role="status">{t('sys.savedNow')}</span> : null}
    </div>
  );
}

const DURATION_TEXT: Record<string, TKey> = { 15: 'prot.mode.min', 60: 'prot.mode.hour', 240: 'prot.mode.hours', 1440: 'prot.mode.day', null: 'prot.mode.open' };

function ModeCard(p: ProtectProps) {
  const { t } = useT();
  const change = useChange();
  const [minutes, setMinutes] = useState<number | null>(60);
  const a = p.attack;
  return (
    <section className="card" aria-labelledby="pr-mode">
      <div className="card-head"><h3 id="pr-mode">{t('prot.mode.title')}</h3></div>
      <p className="muted small dt-lead">{t('prot.mode.lead')} {t('prot.mode.note')}</p>
      <div className={`pr-state${a ? ' on' : ''}`} role="status">
        <div className="pr-now"><b>{t(a ? 'prot.mode.on' : 'prot.mode.off')}</b>{a ? <span className="small">{a.text}</span> : null}</div>
        {!p.canEdit ? null : a ? (
          <StepUpButton area="ban_rules" label={t('prot.mode.stop')} buttonClass="btn primary" title={t('prot.mode.stopTitle')} description={t(p.set.auto ? 'prot.mode.stopAuto' : 'prot.mode.stopDesc')}
            confirmLabel={t('prot.mode.stop')} onConfirm={(password) => change({ op: 'attack', on: false, password })} />
        ) : (
          <>
            <Seg label={t('prot.mode.duration')} size="sm" items={DURATIONS.map((m) => ({ key: String(m), label: t(DURATION_TEXT[String(m)]), current: m === minutes, onClick: () => setMinutes(m) }))} />
            <StepUpButton area="ban_rules" variant="danger" label={t('prot.mode.start')} buttonClass="btn danger" title={t('prot.mode.startTitle')} description={t('prot.mode.startDesc')}
              confirmLabel={t('prot.mode.start')} onConfirm={(password) => change({ op: 'attack', on: true, minutes, password })} />
          </>
        )}
      </div>
    </section>
  );
}

function AutoCard(p: ProtectProps) {
  const { t, f } = useT();
  const id = useId();
  const [on, setOn] = useDraft(p.set.auto);
  const [rate, setRate] = useDraft(String(p.set.perMinute));
  const n = /^\d{1,7}$/.test(rate.trim()) ? Number(rate) : NaN;
  const ok = n >= RATE_MIN && n <= RATE_MAX;
  return (
    <section className="card" aria-labelledby="pr-auto">
      <div className="card-head"><h3 id="pr-auto">{t('prot.auto.title')}</h3></div>
      <p className="muted small dt-lead">{t('prot.auto.lead')}</p>
      <div>
        <label className="toggle-row" htmlFor={`${id}-on`}>
          <input id={`${id}-on`} type="checkbox" role="switch" className="switch" checked={on} disabled={!p.canEdit} onChange={() => setOn(!on)} aria-labelledby={`${id}-l`} aria-describedby={`${id}-d`} />
          <span className="perm-t"><span id={`${id}-l`}>{t('prot.auto.on')}</span><span id={`${id}-d`} className="small faint">{t('prot.auto.onText')}</span></span>
        </label>
      </div>
      <div className="field pr-rate">
        <label htmlFor={`${id}-n`}>{t('prot.auto.limit')}</label>
        <input id={`${id}-n`} className="input" type="text" inputMode="numeric" autoComplete="off" maxLength={7} value={rate} disabled={!p.canEdit} aria-invalid={!ok || undefined} aria-describedby={`${id}-t`}
          onChange={(e) => setRate(e.target.value)} />
        <p id={`${id}-t`} className="small faint">{p.traffic}</p>
      </div>
      {!ok ? <p className="error" role="alert">{t('prot.err.rate', { min: f.n(RATE_MIN), max: f.n(RATE_MAX) })}</p>
        : on && n <= p.busiest ? <p className="note">{t('prot.auto.low')}</p> : p.paused ? <p className="note">{p.paused}</p> : null}
      <SaveBar p={p} part={ok ? { auto: on, perMinute: n } : null} changed={on !== p.set.auto || n !== p.set.perMinute} />
    </section>
  );
}

function DropCard(p: ProtectProps) {
  const { t } = useT();
  const [mode, setMode] = useDraft(p.set.drop);
  return (
    <section className="card" aria-labelledby="pr-drop">
      <div className="card-head"><h3 id="pr-drop">{t('prot.drop.title')}</h3>{p.dropState ? <span className="small faint">{p.dropState}</span> : null}</div>
      <p className="muted small dt-lead">{t('prot.drop.lead')}</p>
      <div className="field">
        <Seg label={t('prot.drop.choice')} items={DROP_MODES.map((m) => ({ key: m, label: t(`prot.drop.${m}`), current: m === mode, disabled: !p.canEdit, onClick: () => setMode(m) }))} />
        <p className="small faint">{t(`prot.drop.${mode}Text`)}</p>
      </div>
      <p className="muted small dt-lead">{t('prot.drop.what')}</p>
      {p.dropNote ? <p className="note">{p.dropNote}</p> : null}
      <SaveBar p={p} part={{ drop: mode }} changed={mode !== p.set.drop} />
    </section>
  );
}

function SkipCard(p: ProtectProps) {
  const { t } = useT();
  const id = useId();
  // ids of sites that are gone or switched off stay as they are
  const [skip, setSkip] = useDraft(p.set.skipSites);
  const flip = (s: string) => setSkip(skip.includes(s) ? skip.filter((x) => x !== s) : [...skip, s].sort());
  return (
    <section className="card" aria-labelledby="pr-skip">
      <div className="card-head"><h3 id="pr-skip">{t('prot.skip.title')}</h3></div>
      <p className="muted small dt-lead">{t('prot.skip.lead')}</p>
      {p.sites.length === 0 ? <p className="empty">{t('prot.skip.none')}</p> : (
        <div className="pr-sites">
          {p.sites.map((s) => (
            <label key={s.id} className="toggle-row" htmlFor={`${id}-${s.id}`}>
              <input id={`${id}-${s.id}`} type="checkbox" role="switch" className="switch" checked={skip.includes(s.id)} disabled={!p.canEdit} onChange={() => flip(s.id)} />
              <span className="perm-t pr-site">{s.domain}</span>
            </label>
          ))}
        </div>
      )}
      {p.sites.length ? <SaveBar p={p} part={{ skipSites: skip }} changed={skip.join() !== p.set.skipSites.join()} /> : null}
    </section>
  );
}

export function ProtectAdmin(p: ProtectProps) {
  return (
    <>
      <ModeCard {...p} />
      <div className="dt-grid"><AutoCard {...p} /><DropCard {...p} /></div>
      <SkipCard {...p} />
    </>
  );
}
