'use client';
import { useState } from 'react';
import { useRouter } from 'next/navigation';
import type { BanPolicy, JailKey } from '@/lib/policy';
import { useT } from '@/lib/i18n/client';
import { useAsksPassword } from '@/components/StepUp';

interface JailInfo { key: JailKey; label: string; what: string; counts: string }
const UNITS = [{ k: 'bpf.min', m: 1 }, { k: 'bpf.unitHours', m: 60 }, { k: 'bpf.unitDays', m: 1440 }] as const;
const split = (min: number) => { const u = [...UNITS].reverse().find((x) => min % x.m === 0) ?? UNITS[0]; return { v: min / u.m, u: u.m }; };

function Duration({ id, label, value, onChange }: { id: string; label: string; value: number; onChange: (m: number) => void }) {
  const { t } = useT();
  // the unit is chosen by the user and kept – deriving it from the value after every keystroke switched units while
  // typing (e.g. "605" minutes passed through "60" = 1 hour and was saved as 15 hours)
  const [unit, setUnit] = useState<number>(() => split(value).u);
  const [text, setText] = useState(() => String(value / split(value).u));
  // value changed from outside (restore defaults / discard): show it in its natural unit again
  const [seen, setSeen] = useState(value);
  if (value !== seen) {
    setSeen(value);
    if (value !== Math.round(Number(text) * unit)) { const s = split(value); setUnit(s.u); setText(String(s.v)); }
  }
  return (
    <div className="field">
      <label htmlFor={id}>{label}</label>
      <span style={{ display: 'flex', gap: 8 }}>
        <input id={id} className="input" type="number" min={1} step={1} inputMode="numeric" value={text} style={{ flex: '1 1 80px' }}
          onChange={(e) => {
            setText(e.target.value);
            const v = Number(e.target.value);
            if (e.target.value !== '' && Number.isFinite(v) && v > 0) onChange(Math.round(v * unit)); // empty input: keep the last valid value
          }} />
        <select className="input" aria-label={t('bpf.unitOf', { label })} value={unit} style={{ flex: '0 1 110px' }}
          onChange={(e) => {
            const u = Number(e.target.value);
            setUnit(u);
            const v = Number(text);
            if (text !== '' && Number.isFinite(v) && v > 0) onChange(Math.round(v * u));
          }}>
          {UNITS.map((u) => <option key={u.k} value={u.m}>{t(u.k)}</option>)}
        </select>
      </span>
    </div>
  );
}

export function BanPolicyForm({ initial, defaults, jails, custom, savedNote }: { initial: BanPolicy; defaults: BanPolicy; jails: JailInfo[]; custom: boolean; savedNote: string | null }) {
  const asks = useAsksPassword('ban_rules');
  const { t } = useT();
  const router = useRouter();
  const [p, setP] = useState<BanPolicy>(initial);
  const [pw, setPw] = useState('');
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const dirty = JSON.stringify(p) !== JSON.stringify(initial);
  const setStage = (i: number, m: number) => setP({ ...p, stages: p.stages.map((x, j) => (j === i ? m : x)) as BanPolicy['stages'] });
  const setJail = (k: JailKey, patch: Partial<BanPolicy['jails'][JailKey]>) => setP({ ...p, jails: { ...p.jails, [k]: { ...p.jails[k], ...patch } } });

  async function save(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true); setMsg(null);
    const res = await fetch('/api/control', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ action: 'f2b-policy', policy: p, password: pw, reason: 'ban rules changed' }) });
    const data = await res.json().catch(() => ({}));
    setBusy(false);
    if (!res.ok || data.ok === false) { setMsg({ ok: false, text: data.error || t('ui.errorStatus', { status: res.status }) }); return; }
    setPw(''); setMsg({ ok: true, text: t('bpf.saved') });
    router.refresh();
  }

  return (
    <form onSubmit={save} style={{ display: 'flex', flexDirection: 'column', gap: 24 }}>
      <div className="row">
        <section className="card" style={{ flex: '2 1 380px' }}>
          <h2>{t('bpf.lastTitle')}</h2>
          <p className="muted" style={{ lineHeight: 1.5 }}>{t('bpf.lastLead')}</p>
          <div className="figs" style={{ gridTemplateColumns: 'repeat(auto-fit, minmax(190px, 1fr))', gap: 16 }}>
            <Duration id="st0" label={t('bpf.first')} value={p.stages[0]} onChange={(m) => setStage(0, m)} />
            <Duration id="st1" label={t('bpf.second')} value={p.stages[1]} onChange={(m) => setStage(1, m)} />
            <Duration id="st2" label={t('bpf.third')} value={p.stages[2]} onChange={(m) => setStage(2, m)} />
          </div>
          <div style={{ borderTop: '1px solid var(--line)', paddingTop: 16, display: 'flex', flexDirection: 'column', gap: 12 }}>
            <label style={{ display: 'flex', gap: 10, alignItems: 'center', cursor: 'pointer' }}>
              <input type="checkbox" checked={p.recidive.enabled} onChange={(e) => setP({ ...p, recidive: { ...p.recidive, enabled: e.target.checked } })} style={{ width: 18, height: 18 }} />
              {t('bpf.recidive')}
            </label>
            <div className="toolbar" style={{ opacity: p.recidive.enabled ? 1 : 0.45 }}>
              <div className="field" style={{ flex: '1 1 140px' }}><label htmlFor="rc">{t('bpf.afterBans')}</label>
                <input id="rc" className="input" type="number" min={2} max={20} disabled={!p.recidive.enabled} value={p.recidive.count} onChange={(e) => setP({ ...p, recidive: { ...p.recidive, count: Number(e.target.value) } })} /></div>
              <div className="field" style={{ flex: '1 1 140px' }}><label htmlFor="rd">{t('bpf.withinDays')}</label>
                <input id="rd" className="input" type="number" min={1} max={90} disabled={!p.recidive.enabled} value={p.recidive.days} onChange={(e) => setP({ ...p, recidive: { ...p.recidive, days: Number(e.target.value) } })} /></div>
            </div>
            <p className="small faint" style={{ margin: 0, lineHeight: 1.5 }}>{t('bpf.recidiveRule')}</p>
          </div>
          <p className="card-foot">{custom ? savedNote : t('bpf.defaultsNote')}</p>
        </section>

        <section className="card" style={{ flex: '3 1 520px' }}>
          <h2>{t('bpf.startTitle')}</h2>
          <p className="muted" style={{ lineHeight: 1.5 }}>{t('bpf.startLead')}</p>
          <div className="list">
            {jails.map((j) => {
              const v = p.jails[j.key];
              return (
                <div key={j.key} className="li" style={{ flexWrap: 'wrap', gap: '8px 14px', padding: '12px 0' }}>
                  <label style={{ display: 'flex', gap: 10, alignItems: 'flex-start', flex: '1 1 240px', minWidth: 0, cursor: 'pointer' }}>
                    <input type="checkbox" checked={v.enabled} onChange={(e) => setJail(j.key, { enabled: e.target.checked })} style={{ width: 18, height: 18, marginTop: 2, flex: 'none' }} />
                    <span style={{ display: 'flex', flexDirection: 'column', gap: 2 }}><span>{j.label}</span><span className="small faint">{j.what}</span></span>
                  </label>
                  <span style={{ display: 'flex', alignItems: 'center', gap: 8, opacity: v.enabled ? 1 : 0.45 }} className="nowrap">
                    <input aria-label={t('bpf.hitsAria', { label: j.label })} className="input sm" type="number" min={1} max={1000} disabled={!v.enabled} value={v.maxretry} style={{ width: 76 }} onChange={(e) => setJail(j.key, { maxretry: Number(e.target.value) })} />
                    <span className="muted small">{t('bpf.hitsIn')}</span>
                    <input aria-label={t('bpf.minutesAria', { label: j.label })} className="input sm" type="number" min={1} max={1440} disabled={!v.enabled} value={v.findtime} style={{ width: 76 }} onChange={(e) => setJail(j.key, { findtime: Number(e.target.value) })} />
                    <span className="muted small">{t('bpf.min')}</span>
                  </span>
                </div>
              );
            })}
          </div>
        </section>
      </div>

      <section className="card" style={{ flexDirection: 'row', flexWrap: 'wrap', alignItems: 'flex-end', gap: 12 }}>
        {asks ? (
          <div className="field" style={{ flex: '1 1 220px', maxWidth: 320 }}>
            <label htmlFor="pol-pw">{t('ui.password')}</label>
            <input id="pol-pw" className="input" type="password" autoComplete="current-password" required value={pw} onChange={(e) => setPw(e.target.value)} />
          </div>
        ) : null}
        <button type="submit" className="btn primary lg" disabled={busy || !dirty}>{busy ? t('ui.saving') : t('bpf.save')}</button>
        <button type="button" className="btn lg" disabled={busy} onClick={() => setP(defaults)}>{t('bpf.restore')}</button>
        {dirty ? <button type="button" className="btn lg" disabled={busy} onClick={() => { setP(initial); setMsg(null); }}>{t('bpf.discard')}</button> : null}
        <span style={{ flexBasis: '100%' }} className={msg ? (msg.ok ? 'success' : 'error') : 'hint'} role="status">
          {msg ? msg.text : t('bpf.hint')}
        </span>
      </section>
    </form>
  );
}
