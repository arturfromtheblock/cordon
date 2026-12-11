'use client';
// Light/dark, glass and live animation: switches at once on <html> (data-mode / data-anim),
// then saves it for the user.
import { useEffect, useRef, useState } from 'react';
import { ANIMS, GLASS_MAX, GLASS_MIN, GLASS_STEP, MAP_VIEWS, MODES, NAVS, REFRESHES, isMapView, type Anim, type Appearance, type MapView, type Mode, type Nav } from '@/lib/appearance';
import { Seg } from '@/components/Seg';
import { useT } from '@/lib/i18n/client';

function systemDark() { return typeof window === 'undefined' || !window.matchMedia('(prefers-color-scheme: light)').matches; }

/** shared state: applies to the page immediately, saves in the background; a failed save is reported, the view stays */
function useAppearance(initial: Appearance) {
  const { t } = useT();
  const [a, setA] = useState(initial);
  const [error, setError] = useState('');
  const [sysDark, setSysDark] = useState(true);
  useEffect(() => {
    setSysDark(systemDark());
    const mq = window.matchMedia('(prefers-color-scheme: light)');
    const on = () => setSysDark(!mq.matches);
    mq.addEventListener('change', on);
    // the header menu and the settings page change the same thing – keep both in step
    const sync = (e: Event) => setA((e as CustomEvent<Appearance>).detail);
    window.addEventListener('cordon-appearance', sync);
    // the switch on the map itself changes the view (and saves it there)
    const view = (e: Event) => { const v = (e as CustomEvent<unknown>).detail; if (isMapView(v)) setA((cur) => ({ ...cur, map: v })); };
    window.addEventListener('cordon-map-view', view);
    return () => { mq.removeEventListener('change', on); window.removeEventListener('cordon-appearance', sync); window.removeEventListener('cordon-map-view', view); };
  }, []);
  // applied at once; saved shortly after the last change (the glass slider sends many values while it is dragged)
  const pending = useRef<Partial<Appearance>>({});
  const timer = useRef<number | null>(null);
  useEffect(() => () => { if (timer.current) window.clearTimeout(timer.current); }, []);
  const save = async () => {
    const body = pending.current; pending.current = {}; timer.current = null;
    try {
      const r = await fetch('/api/me/appearance', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
      if (!r.ok) setError(t('appearance.saveFailed'));
    } catch {
      setError(t('appearance.saveFailed'));
    }
  };
  const change = (next: Partial<Appearance>) => {
    const v = { ...a, ...next };
    setA(v);
    const html = document.documentElement;
    html.dataset.mode = v.mode;
    html.style.setProperty('--glass-n', String(v.glass));
    html.dataset.anim = v.anim;
    html.dataset.map = v.map;
    html.dataset.nav = v.nav;
    window.dispatchEvent(new CustomEvent('cordon-appearance', { detail: v }));
    // a new animation is shown once on the map right away (if the overview is open)
    if (next.anim && next.anim !== 'off') window.dispatchEvent(new CustomEvent('cordon-anim-preview'));
    setError('');
    pending.current = { ...pending.current, ...next };
    if (timer.current) window.clearTimeout(timer.current);
    timer.current = window.setTimeout(() => void save(), next.glass !== undefined ? 400 : 0);
  };
  const dark = a.mode === 'dark' || (a.mode === 'system' && sysDark);
  return { a, dark, change, error };
}

/** how see-through the panels on the map are */
function GlassSlider({ value, onChange, id }: { value: number; onChange: (v: number) => void; id: string }) {
  const { t } = useT();
  return (
    <div className="field glass-field">
      <label htmlFor={id}>{t('appearance.glass')}</label>
      <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
        <span className="faint small">{t('appearance.clear')}</span>
        <input id={id} type="range" className="range" min={GLASS_MIN} max={GLASS_MAX} step={GLASS_STEP} value={value}
          onChange={(e) => onChange(Number(e.target.value))} aria-valuetext={t('appearance.opaque', { value })} />
        <span className="faint small">{t('appearance.solid')}</span>
      </div>
    </div>
  );
}

/** small picture of each animation */
function AnimIcon({ kind }: { kind: Anim }) {
  const p = { fill: 'none', stroke: 'currentColor', strokeWidth: 1.6, strokeLinecap: 'round' as const };
  return (
    <svg className="anim-ico" width="28" height="20" viewBox="0 0 28 20" aria-hidden="true">
      {kind === 'pulse' ? <><circle cx="14" cy="10" r="3.2" {...p} /><circle cx="14" cy="10" r="7.5" {...p} opacity=".45" /><circle cx="14" cy="10" r="1.3" fill="currentColor" /></> : null}
      {kind === 'comet' ? <><path d="M3 15 Q12 3 22 8" {...p} strokeDasharray="1.5 2.5" opacity=".5" /><circle cx="22" cy="8" r="2.6" fill="currentColor" /><circle cx="22" cy="8" r="5" fill="currentColor" opacity=".2" /></> : null}
      {kind === 'ripple' ? <><circle cx="14" cy="10" r="2.5" {...p} /><circle cx="14" cy="10" r="5.5" {...p} opacity=".6" /><circle cx="14" cy="10" r="8.6" {...p} opacity=".3" /></> : null}
      {kind === 'flare' ? <path d="M6 6 L12 3 L20 5 L23 11 L18 17 L9 16 L5 11 Z" fill="currentColor" fillOpacity=".45" stroke="currentColor" strokeWidth="1.4" strokeLinejoin="round" /> : null}
      {kind === 'beam' ? <><path d="M5 15 L24 4" {...p} /><circle cx="5" cy="15" r="3.4" {...p} /><path d="M5 9.5v2.2M5 18.3v1.2M0.5 15h1.2M8.3 15h1.2" {...p} strokeWidth="1.2" /></> : null}
      {kind === 'shield' ? <><path d="M3 15 Q10 4 18 8" {...p} strokeDasharray="1.5 2.5" opacity=".5" /><path d="M20 3.5 A7 7 0 0 1 20 16.5" {...p} /><circle cx="24.5" cy="10" r="1.8" fill="currentColor" /><circle cx="17" cy="9" r="1.6" fill="currentColor" /></> : null}
      {kind === 'flow' ? <><path d="M3 16 Q12 2 24 9" {...p} strokeDasharray="2 2.5" /><path d="M3 18 Q14 10 24 11" {...p} strokeDasharray="2 2.5" opacity=".5" /></> : null}
      {kind === 'heat' ? <path d="M6 6 L12 3 L20 5 L23 11 L18 17 L9 16 L5 11 Z" fill="currentColor" fillOpacity=".25" stroke="currentColor" strokeWidth="1.2" strokeLinejoin="round" opacity=".9" /> : null}
      {kind === 'heat' ? <circle cx="14" cy="10" r="3.5" fill="currentColor" opacity=".7" /> : null}
      {kind === 'radar' ? <><circle cx="14" cy="10" r="8" {...p} opacity=".4" /><path d="M14 10 L21.5 6.5" {...p} /><path d="M14 10 L21.5 6.5 A8 8 0 0 0 16 2.3 Z" fill="currentColor" opacity=".25" /><circle cx="8" cy="14" r="1.5" fill="currentColor" /></> : null}
      {kind === 'swarm' ? <><path d="M3 16 Q12 3 24 8" {...p} opacity=".25" />{[[15, 6.3, 1.7], [12, 7.8, 1.4], [9.5, 9.6, 1.2], [7.3, 11.6, 1]].map(([x, y, rr]) => <circle key={x} cx={x} cy={y} r={rr} fill="currentColor" />)}</> : null}
      {kind === 'off' ? <><circle cx="14" cy="10" r="7.5" {...p} opacity=".6" /><path d="M8.7 15.3 L19.3 4.7" {...p} opacity=".6" /></> : null}
    </svg>
  );
}

/** how a new live event is drawn on the map; choosing one plays it once on the map */
function AnimPicker({ value, onChange, compact }: { value: Anim; onChange: (v: Anim) => void; compact?: boolean }) {
  const { t } = useT();
  return (
    <div className="field">
      <span className="lbl" id={compact ? 'anim-menu-l' : 'anim-set-l'}>{t('appearance.liveAnim')}</span>
      <div className={`anim-grid${compact ? ' compact' : ''}`} role="group" aria-labelledby={compact ? 'anim-menu-l' : 'anim-set-l'}>
        {ANIMS.map((k) => (
          <button key={k} type="button" className="anim-pick" aria-pressed={value === k} onClick={() => onChange(k)} title={t(`appearance.animNote.${k}`)}>
            <AnimIcon kind={k} />
            <span className="nm"><span>{t(`appearance.anim.${k}`)}</span>{compact ? null : <span>{t(`appearance.animNote.${k}`)}</span>}</span>
          </button>
        ))}
      </div>
    </div>
  );
}

/** small picture of each map view */
function MapIcon({ kind }: { kind: MapView }) {
  const p = { fill: 'none', stroke: 'currentColor', strokeWidth: 1.5, strokeLinecap: 'round' as const };
  return (
    <svg className="anim-ico" width="28" height="20" viewBox="0 0 28 20" aria-hidden="true">
      {kind === 'flat' ? <><rect x="2.5" y="3.5" width="23" height="13" rx="2.5" {...p} opacity=".5" /><path d="M6 8.5l3-1.5 3 1.5 1 3-2.5 2M16 7h4l2.5 2.5-2 3-3-1z" {...p} /></> : null}
      {kind === 'globe' ? <><circle cx="14" cy="10" r="8" {...p} opacity=".5" />{[[10, 7], [13, 6.5], [16, 7.5], [9.5, 10], [12.5, 10], [15.5, 10.5], [18.5, 10], [11, 13], [14, 13.5], [17, 13]].map(([x, y]) => <circle key={`${x}-${y}`} cx={x} cy={y} r="1" fill="currentColor" />)}</> : null}
      {kind === 'radar' ? <><circle cx="14" cy="10" r="8.5" {...p} opacity=".5" /><circle cx="14" cy="10" r="4.5" {...p} opacity=".5" strokeDasharray="1.5 2" /><path d="M14 10L7.5 5.5M14 10l6.5 3.5" {...p} /><circle cx="14" cy="10" r="1.6" fill="currentColor" /></> : null}
    </svg>
  );
}

/** how the overview draws the world; the map switches at once */
function MapPicker({ value, onChange, compact }: { value: MapView; onChange: (v: MapView) => void; compact?: boolean }) {
  const { t } = useT();
  const id = compact ? 'map-menu-l' : 'map-set-l';
  return (
    <div className="field">
      <span className="lbl" id={id}>{t('appearance.mapView')}</span>
      <div className={`anim-grid${compact ? ' compact' : ''}`} role="group" aria-labelledby={id}>
        {MAP_VIEWS.map((k) => (
          <button key={k} type="button" className="anim-pick" aria-pressed={value === k} onClick={() => onChange(k)} title={t(`appearance.mapNote.${k}`)}>
            <MapIcon kind={k} />
            <span className="nm"><span>{t(`appearance.map.${k}`)}</span>{compact ? null : <span>{t(`appearance.mapNote.${k}`)}</span>}</span>
          </button>
        ))}
      </div>
    </div>
  );
}

/** small picture of each phone navigation: where the bar, button or dock sits */
function NavSketch({ kind }: { kind: Nav }) {
  const s = { fill: 'none', stroke: 'currentColor', strokeWidth: 1.4 };
  return (
    <svg className="nav-sketch" width="30" height="44" viewBox="0 0 30 44" aria-hidden="true">
      <rect x="1" y="1" width="28" height="42" rx="6" {...s} opacity=".55" />
      {kind === 'hubs' ? <><path d="M6 8h18" {...s} opacity=".5" /><rect x="5" y="11" width="20" height="5" rx="2" {...s} /><path d="M1 35h28" {...s} opacity=".55" />{[7, 12, 18, 23].map((x) => <circle key={x} cx={x} cy="39" r="1.6" fill="currentColor" />)}</> : null}
      {kind === 'action' ? <><path d="M1 35h28" {...s} opacity=".55" />{[6, 10, 20, 24].map((x) => <circle key={x} cx={x} cy="39" r="1.4" fill="currentColor" opacity=".6" />)}<rect x="11" y="31" width="8" height="8" rx="2.5" fill="currentColor" /></> : null}
      {kind === 'dock' ? <><rect x="4" y="33" width="22" height="6" rx="3" {...s} /><circle cx="7.5" cy="36" r="1.3" fill="currentColor" /><path d="M11 36h8" {...s} /><circle cx="22.5" cy="36" r="1.3" fill="currentColor" /></> : null}
      {kind === 'classic' ? <><path d="M1 35h28" {...s} opacity=".55" />{[6, 11, 15, 19, 24].map((x) => <path key={x} d={`M${x - 1.5} 39h3`} {...s} />)}</> : null}
    </svg>
  );
}

/** navigation style on phones */
function NavPicker({ value, onChange }: { value: Nav; onChange: (v: Nav) => void }) {
  const { t } = useT();
  return (
    <div className="field">
      <span className="lbl" id="nav-set-l">{t('appearance.navPhones')}</span>
      <div className="anim-grid nav-grid" role="group" aria-labelledby="nav-set-l">
        {NAVS.map((k) => (
          <button key={k} type="button" className="anim-pick" aria-pressed={value === k} onClick={() => onChange(k)}>
            <NavSketch kind={k} />
            <span className="nm"><span>{t(`appearance.nav.${k}`)}</span><span>{t(`appearance.navNote.${k}`)}</span></span>
          </button>
        ))}
      </div>
      <span className="faint small">{t('appearance.navFoot')}</span>
    </div>
  );
}

/** header: moon/sun for light ↔ dark, and a menu for mode, glass and animation */
export function AppearanceMenu({ initial }: { initial: Appearance }) {
  const { t } = useT();
  const { a, dark, change, error } = useAppearance(initial);
  const [open, setOpen] = useState(false);
  const box = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return;
    const close = (e: MouseEvent | KeyboardEvent) => {
      if (e instanceof KeyboardEvent ? e.key === 'Escape' : !box.current?.contains(e.target as Node)) setOpen(false);
    };
    document.addEventListener('mousedown', close);
    document.addEventListener('keydown', close);
    return () => { document.removeEventListener('mousedown', close); document.removeEventListener('keydown', close); };
  }, [open]);
  return (
    <>
      <button type="button" className="btn icon ghost" onClick={() => change({ mode: dark ? 'light' : 'dark' })}
        aria-label={dark ? t('appearance.toLight') : t('appearance.toDark')} title={dark ? t('appearance.lightTitle') : t('appearance.darkTitle')} style={{ width: 36, height: 36 }}>
        {dark ? (
          <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d="M20 14.5A8 8 0 0 1 9.5 4a8 8 0 1 0 10.5 10.5z" /></svg>
        ) : (
          <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" aria-hidden="true"><circle cx="12" cy="12" r="4" /><path d="M12 2.5v2M12 19.5v2M4.6 4.6l1.4 1.4M18 18l1.4 1.4M2.5 12h2M19.5 12h2M4.6 19.4L6 18M18 6l1.4-1.4" /></svg>
        )}
      </button>
      <div className="appear" ref={box}>
        <button type="button" className="btn icon ghost theme-btn" style={{ width: 36, height: 36 }} title={t('pg.settings.appearance')} aria-expanded={open} aria-haspopup="dialog" onClick={() => setOpen((o) => !o)}>
          <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" aria-hidden="true"><path d="M4 7h10M18 7h2M4 17h4M12 17h8" /><circle cx="16" cy="7" r="2" /><circle cx="10" cy="17" r="2" /></svg>
          <span className="sr-only">{t('pg.settings.appearance')}</span>
        </button>
        {open ? (
          <div className="menu" role="dialog" aria-label={t('pg.settings.appearance')}>
            <span className="eyebrow">{t('pg.settings.appearance')}</span>
            <Seg label={t('appearance.lightOrDark')} items={MODES.map((m) => ({ key: m, label: t(`appearance.mode.${m}`), current: a.mode === m, onClick: () => change({ mode: m as Mode }) }))} />
            <GlassSlider id="glass-menu" value={a.glass} onChange={(glass) => change({ glass })} />
            <MapPicker compact value={a.map} onChange={(map) => change({ map })} />
            <AnimPicker compact value={a.anim} onChange={(anim) => change({ anim })} />
            {error ? <span className="error" role="status">{error}</span> : <span className="faint small">{t('appearance.menuFoot')}</span>}
          </div>
        ) : null}
      </div>
    </>
  );
}

/** settings page: larger previews */
export function AppearanceSettings({ initial }: { initial: Appearance }) {
  const { t } = useT();
  const { a, dark, change, error } = useAppearance(initial);
  return (
    <>
      <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: '12px 20px' }}>
        <span className="muted" style={{ fontSize: 14 }}>{t('appearance.mode')}</span>
        <Seg label={t('appearance.lightOrDark')} items={MODES.map((m) => ({ key: m, label: t(`appearance.mode.${m}`), current: a.mode === m, onClick: () => change({ mode: m as Mode }) }))} />
        <span className="faint small">{t('appearance.systemNote')}</span>
      </div>
      <div style={{ maxWidth: 420 }}><GlassSlider id="glass-settings" value={a.glass} onChange={(glass) => change({ glass })} /></div>
      <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: '12px 20px' }}>
        <span className="muted" style={{ fontSize: 14 }}>{t('overview.liveEvents')}</span>
        <Seg label={t('appearance.refreshLabel')} items={REFRESHES.map((s) => ({ key: String(s), label: s === 2 ? t('refresh.live') : `${s} s`, current: a.refresh === s, onClick: () => change({ refresh: s }) }))} />
        <span className="faint small">{a.refresh === 2 ? t('appearance.refreshLive') : t('appearance.refreshN', { n: a.refresh })}</span>
      </div>
      <MapPicker value={a.map} onChange={(map) => change({ map })} />
      <AnimPicker value={a.anim} onChange={(anim) => change({ anim })} />
      <NavPicker value={a.nav} onChange={(nav) => change({ nav })} />
      {error ? <p className="error" role="status">{error}</p> : null}
    </>
  );
}
