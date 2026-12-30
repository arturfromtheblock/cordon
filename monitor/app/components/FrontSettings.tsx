'use client';
// Settings › System › Protection service in front: switch, service, the way there step by step, the check of the domains and
// the sites whose direct way is closed. Saving asks for the password (area "system"); "Check" does not.
import { useId, useState } from 'react';
import { useRouter } from 'next/navigation';
import { useT } from '@/lib/i18n/client';
import { HEADERS, PROVIDERS, splitNets, type DomainState, type FrontHeader, type FrontSet } from '@/lib/front';
import { Seg } from './Seg';
import { StepUpButton, send } from './StepUp';

export interface FrontProps {
  set: FrontSet; broken: boolean;
  sites: { id: string; domains: string[] }[];
  /** host names that ask for a client certificate: they cannot run through a service */
  direct: string[];
  /** built-in and fetched networks of Cloudflare; null = another service is stored */
  cloudflare: { n: number; at: string | null } | null;
  changed: string | null;
}
const STEPS = ['service', 'dns', 'encryption', 'proxied', 'certs', 'check'] as const;
const TONE: Record<DomainState, string> = { service: 'ok', direct: 'neutral', mixed: 'warn', none: 'neutral', failed: 'neutral' };

export function FrontSettings(p: FrontProps) {
  const { t, f } = useT();
  const router = useRouter();
  const uid = useId();
  const [val, setVal] = useState({ ...p.set, nets: p.set.nets.join('\n') });
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const [found, setFound] = useState<{ domains: Record<string, DomainState>; own: number } | null>(null);
  const put = (o: Partial<typeof val>) => { setVal((x) => ({ ...x, ...o })); setMsg(null); };
  const nets = splitNets(val.nets);
  const changed = val.enabled !== p.set.enabled || val.provider !== p.set.provider || val.header !== p.set.header
    || nets.join() !== p.set.nets.join() || val.only.join() !== p.set.only.join();
  const cf = val.provider === 'cloudflare';
  const flip = (id: string) => put({ only: val.only.includes(id) ? val.only.filter((x) => x !== id) : [...val.only, id].sort() });

  async function save(password: string) {
    const r = await send('/api/front', 'POST', { op: 'set', ...val, nets, password });
    if (!r.ok) return r.error;
    setMsg({ ok: true, text: t('front.saved') });
    router.refresh();
    return null;
  }
  async function check() {
    setBusy(true); setMsg(null);
    const r = await send('/api/front', 'POST', { op: 'check' });
    setBusy(false);
    if (r.ok) setFound(r.data as unknown as { domains: Record<string, DomainState>; own: number });
    else setMsg({ ok: false, text: r.error ?? '' });
  }

  const states = found?.domains ?? {};
  const past = !found || !val.enabled ? [] : p.sites.filter((s) => val.only.includes(s.id)).flatMap((s) => s.domains).filter((d) => states[d] === 'direct' || states[d] === 'mixed');
  const early = !found || val.enabled ? [] : Object.keys(states).filter((d) => states[d] === 'service' || states[d] === 'mixed');
  return (
    <section className="card" id="front-service" aria-labelledby={`${uid}-h`}>
      <div className="card-head"><h3 id={`${uid}-h`}>{t('front.title')}</h3><span className={`badge ${p.set.enabled ? 'ok' : 'neutral'}`}>{t(p.set.enabled ? 'front.stateOn' : 'front.stateOff')}</span></div>
      <p className="muted small dt-lead">{t('front.lead')}</p>
      {p.broken ? <p className="note">{t('front.broken')}</p> : null}

      <label className="toggle-row" htmlFor={`${uid}-on`}>
        <input id={`${uid}-on`} type="checkbox" role="switch" className="switch" checked={val.enabled} onChange={() => put({ enabled: !val.enabled })} />
        <span className="perm-t"><span>{t('front.enabled')}</span><span className="small faint">{t('front.enabledText')}</span></span>
      </label>
      <div className="field">
        <span className="small muted">{t('front.provider')}</span>
        <Seg label={t('front.provider')} items={PROVIDERS.map((k) => ({ key: k, label: t(`front.provider.${k}`), current: k === val.provider, onClick: () => { put({ provider: k }); setFound(null); } }))} />
        {cf && p.cloudflare ? <span className="small faint">{t('front.cf.nets', { n: f.n(p.cloudflare.n) })}{p.cloudflare.at ? ` ${t('front.cf.at', { when: p.cloudflare.at })}` : ''}</span> : null}
      </div>
      {cf ? null : (
        <div className="form-grid">
          <div className="field">
            <label htmlFor={`${uid}-nets`}>{t('front.nets')}</label>
            <textarea id={`${uid}-nets`} className="input mono" rows={5} value={val.nets} placeholder={'203.0.113.0/24\n2001:db8:1::/48'} spellCheck={false} autoComplete="off" onChange={(e) => put({ nets: e.target.value })} />
            <span className="small faint">{t('front.netsHelp')}</span>
          </div>
          <div className="field">
            <label htmlFor={`${uid}-header`}>{t('front.header')}</label>
            <select id={`${uid}-header`} className="input sm" value={val.header} onChange={(e) => put({ header: e.target.value as FrontHeader })}>
              {HEADERS.map((h) => <option key={h} value={h}>{h}</option>)}
            </select>
            <span className="small faint">{t('front.headerHelp')}</span>
          </div>
        </div>
      )}

      {cf ? (
        <details className="wiz-more">
          <summary>{t('front.steps')}</summary>
          <div className="wiz-more-body">
            <ol className="front-steps">
              {STEPS.map((n) => (
                <li key={n}><b>{t(`front.step.${n}`)}</b><span className="small muted">{t(`front.stepText.${n}`)}</span>
                  {n === 'proxied' && p.direct.length ? <span className="small muted">{t('front.stepDirect', { hosts: p.direct.join(', ') })}</span> : null}</li>
              ))}
            </ol>
            <p className="note">{t('front.stop')}</p>
          </div>
        </details>
      ) : <p className="note">{t('front.stepsOther')}{p.direct.length ? ` ${t('front.directOther', { hosts: p.direct.join(', ') })}` : ''}</p>}

      <div className="front-sites" role="group" aria-labelledby={`${uid}-s`}>
        <div className="front-head"><h4 id={`${uid}-s`}>{t('front.sites')}</h4>
          <button type="button" className="btn" disabled={busy || changed || !p.sites.length} onClick={check}>{t(busy ? 'front.checking' : 'front.check')}</button></div>
        <p className="small muted">{t('front.sitesText')}</p>
        {p.sites.length ? p.sites.map((s) => (
          <label key={s.id} className="toggle-row" htmlFor={`${uid}-o-${s.id}`}>
            <input id={`${uid}-o-${s.id}`} type="checkbox" role="switch" className="switch" checked={val.only.includes(s.id)} disabled={!val.enabled && !val.only.includes(s.id)} onChange={() => flip(s.id)} />
            <span className="perm-t">{s.domains.map((d) => (
              <span key={d} className="front-dom"><span>{d}</span>{states[d] ? <span className={`badge ${TONE[states[d]]}`}>{t(`front.dns.${states[d]}`)}</span> : null}</span>
            ))}</span>
          </label>
        )) : <p className="empty">{t('front.noSites')}</p>}
        <p className="small faint">{changed ? t('front.checkSave') : t('front.checkHelp')}</p>
        <div role="status" className="front-notes">
          {past.length ? <p className="note">{t('front.warnOnly', { domains: past.join(', ') })}</p> : null}
          {early.length ? <p className="note">{t('front.warnOff', { domains: early.join(', ') })}</p> : null}
          {found && found.own > 0 ? <p className="note">{t('front.warnOwn', { n: f.n(found.own) })}</p> : null}
        </div>
      </div>
      <p className="small muted">{t('front.limits')}</p>
      <div className="site-acts">
        <StepUpButton area="system" label={t('sys.save')} buttonClass="btn primary" disabled={!changed && !p.broken} title={t('front.saveTitle')}
          description={t(p.set.enabled && !val.enabled ? 'front.saveDescOff' : 'front.saveDesc')} confirmLabel={t('ui.save')} onConfirm={save} />
        {msg ? <span className={msg.ok ? 'success' : 'error'} role="status">{msg.text}</span> : p.changed ? <span className="small faint">{p.changed}</span> : null}
      </div>
    </section>
  );
}
