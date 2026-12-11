'use client';
// Settings → Countries: allow only some countries, or block some and allow the rest. Saving asks for the password
// (a wrong list shuts real visitors out); the agent writes control/geo.policy and the edge loads the lists within a minute.
import { useMemo, useState } from 'react';
import { useRouter } from 'next/navigation';
import type { GeoApplied, GeoMode, GeoPolicy } from '@/lib/geo-policy';
import { Seg } from '@/components/Seg';
import { useT } from '@/lib/i18n/client';
import { useAsksPassword } from '@/components/StepUp';

export interface CountryOption { cc: string; name: string; flag: string; total: number; rejected: number }

const same = (a: GeoPolicy, b: GeoPolicy) => a.mode === b.mode && a.countries.join() === b.countries.join();

export function GeoPolicyForm({ initial, fromEnv, applied, unavailable, countries, main }: {
  initial: GeoPolicy; fromEnv: boolean; applied: GeoApplied | null; unavailable: boolean; countries: CountryOption[]; main: string | null;
}) {
  const router = useRouter();
  const { t } = useT();
  const asks = useAsksPassword('countries');
  const [p, setP] = useState<GeoPolicy>(initial);
  const [q, setQ] = useState('');
  const [pw, setPw] = useState('');
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const by = useMemo(() => new Map(countries.map((c) => [c.cc, c])), [countries]);
  const dirty = !same(p, initial);
  const allow = p.mode === 'allow';

  const add = (cc: string) => { if (!p.countries.includes(cc)) setP({ ...p, countries: [...p.countries, cc].sort() }); setQ(''); };
  const remove = (cc: string) => setP({ ...p, countries: p.countries.filter((c) => c !== cc) });
  // switching starts from the saved list of that mode; a new allow list starts with the country most visitors come from
  const setMode = (mode: GeoMode) => setP({ mode, countries: mode === initial.mode ? initial.countries : mode === 'allow' && main ? [main] : [] });

  const term = q.trim().toLowerCase();
  const matches = term
    ? countries.filter((c) => !p.countries.includes(c.cc) && (c.cc.toLowerCase() === term || c.name.toLowerCase().includes(term))).slice(0, 8)
    : [];
  // suggestions: countries seen recently – for a block list the ones that were rejected most, for an allow list the busiest
  const seen = (c: CountryOption) => (allow ? c.total : c.rejected);
  const suggest = countries.filter((c) => seen(c) > 0 && !p.countries.includes(c.cc)).sort((a, b) => seen(b) - seen(a)).slice(0, 8);

  const empty = allow && p.countries.length === 0;
  const mainCut = main && (allow ? !p.countries.includes(main) : p.countries.includes(main));
  const appliedNow = applied && applied.mode === initial.mode && applied.countries.slice().sort().join() === initial.countries.join();

  async function save(e: React.FormEvent) {
    e.preventDefault();
    if (empty) return;
    setBusy(true); setMsg(null);
    const res = await fetch('/api/control', { method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ action: 'geo-policy', policy: p, password: pw, reason: 'country filter changed' }) });
    const data = await res.json().catch(() => ({}));
    setBusy(false);
    if (!res.ok || data.ok === false) { setMsg({ ok: false, text: data.error || t('ui.errorStatus', { status: res.status }) }); return; }
    setPw('');
    setMsg({ ok: true, text: t('geof.saved') });
    router.refresh();
  }

  return (
    <form onSubmit={save} style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: '10px 16px' }}>
        <Seg label={t('pg.settings.countryFilter')} items={[
          { key: 'allow', label: t('geof.allowOnly'), current: allow, onClick: () => setMode('allow') },
          { key: 'block', label: t('geof.blockThese'), current: !allow, onClick: () => setMode('block') },
        ]} />
        <span className="hint">{allow ? t('geof.hintAllow') : t('geof.hintBlock')} {t('geof.hintOwn')}</span>
      </div>

      <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, minHeight: 34 }} aria-live="polite">
        {p.countries.length === 0 ? <span className="faint small" style={{ alignSelf: 'center' }}>{allow ? t('geof.noneAllow') : t('geof.noneBlock')}</span> : null}
        {p.countries.map((cc) => {
          const c = by.get(cc);
          return (
            <span key={cc} className={`badge ${allow ? 'pass' : 'rej'}`} style={{ height: 32, paddingRight: 4, fontSize: 13.5 }}>
              <span aria-hidden="true">{c?.flag}</span>{c?.name ?? cc}
              <button type="button" className="btn icon ghost" aria-label={t('geof.removeAria', { name: c?.name ?? cc })} onClick={() => remove(cc)} style={{ width: 24, height: 24, borderRadius: 999, color: 'inherit' }}>
                <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.4" strokeLinecap="round" aria-hidden="true"><path d="M6 6l12 12M18 6L6 18" /></svg>
              </button>
            </span>
          );
        })}
      </div>

      <div className="field" style={{ position: 'relative', maxWidth: 420 }}>
        <label htmlFor="geo-q">{allow ? t('geof.addAllow') : t('geof.addBlock')}</label>
        <input id="geo-q" className="input" value={q} autoComplete="off" placeholder={t('geof.search')}
          onChange={(e) => setQ(e.target.value)}
          onKeyDown={(e) => { if (e.key === 'Enter') { e.preventDefault(); if (matches[0]) add(matches[0].cc); } if (e.key === 'Escape') setQ(''); }}
          aria-controls="geo-results" aria-expanded={matches.length > 0} role="combobox" aria-autocomplete="list" />
        {matches.length ? (
          <div id="geo-results" role="listbox" className="menu" style={{ left: 0, right: 'auto', top: '100%', width: '100%', padding: 6, gap: 2 }}>
            {matches.map((c) => (
              <button key={c.cc} type="button" role="option" aria-selected="false" className="theme-pick" style={{ boxShadow: 'none', padding: '8px 10px' }} onClick={() => add(c.cc)}>
                <span aria-hidden="true">{c.flag}</span><span className="nm"><span>{c.name}</span></span><span className="faint small">{c.cc}</span>
              </button>
            ))}
          </div>
        ) : null}
      </div>

      {suggest.length ? (
        <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: 8 }}>
          <span className="faint small">{allow ? t('geof.seenAllow') : t('geof.seenBlock')}</span>
          {suggest.map((c) => (
            <button key={c.cc} type="button" className="btn sm" onClick={() => add(c.cc)} aria-label={t('geof.addAria', { name: c.name })}>
              <span aria-hidden="true">{c.flag}</span>{c.cc}<span className="faint">+</span>
            </button>
          ))}
        </div>
      ) : null}

      {mainCut ? <p className="note bad">{t('geof.mainCut', { name: by.get(main!)?.name ?? main! })}</p> : null}

      <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'flex-end', gap: 12 }}>
        {asks ? (
          <div className="field" style={{ flex: '0 1 260px' }}>
            <label htmlFor="geo-pw">{t('ui.password')}</label>
            <input id="geo-pw" className="input" type="password" autoComplete="current-password" value={pw} onChange={(e) => setPw(e.target.value)} />
          </div>
        ) : null}
        <button type="submit" className="btn primary lg" disabled={busy || !dirty || (asks && !pw) || empty}>{busy ? t('ui.saving') : t('geof.save')}</button>
        {dirty ? <button type="button" className="btn lg ghost" onClick={() => { setP(initial); setMsg(null); }}>{t('ui.discard')}</button> : null}
      </div>
      {msg ? <p className={msg.ok ? 'success' : 'error'} role="status">{msg.text}</p> : null}
      <p className="card-foot">
        {unavailable ? t('geof.unavailable')
          : applied?.mode === 'open' ? t('geof.open')
          : applied ? t(applied.mode === 'allow' ? (applied.updated ? 'geof.useAllowDated' : 'geof.useAllow') : (applied.updated ? 'geof.useBlockDated' : 'geof.useBlock'),
            { list: applied.countries.join(', ') || t('geof.useNone'), updated: applied.updated ?? '' })
          : t('geof.noReport')}
        {' '}{!dirty && !unavailable && !appliedNow && applied?.mode !== 'open' && !fromEnv ? `${t('geof.loading')} ` : ''}
        {fromEnv ? t('geof.fromEnv') : t('geof.credit')}
      </p>
    </form>
  );
}
