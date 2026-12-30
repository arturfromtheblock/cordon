'use client';
// Parts of the setup assistant that no settings page has: the own public address as a small form, the sites with their
// certificate one after the other, and the optional features with one button. Everything is saved through the endpoints the
// settings pages use, with the same rights and the same password prompt.
import Link from 'next/link';
import { useId, useState } from 'react';
import { useRouter } from 'next/navigation';
import type { BotState } from '@/lib/ua-rules-run';
import { useT } from '@/lib/i18n/client';
import { FEATURE, FEATURES, LINKED, LINKED_HREF, featureRequests, setupHref, type FeatureKey, type LinkedKey } from '@/lib/setup-steps';
import { CertRequest } from './CertRequest';
import { Jobs, type JobView } from './SitesAdmin';
import { SiteWizard } from './SiteWizard';
import type { FallbackSite } from '@/lib/sites-client';
import type { LoginHint } from './site-form/fields';
import { StepUpButton, StepUpDialog, send, useStepUpSkip } from './StepUp';

export function OwnAddress({ value, hosted }: { value: string[]; hosted: boolean }) {
  const { t } = useT();
  const router = useRouter();
  const uid = useId();
  const [own, setOwn] = useState(value.join(', '));
  const [err, setErr] = useState<string | null>(null);
  const [ok, setOk] = useState(false);
  const list = own.split(/[,\s]+/).map((x) => x.trim().toLowerCase()).filter(Boolean);
  const save = async (password: string) => {
    const r = await send('/api/system', 'POST', { action: 'monitor', values: { ownAddresses: list.length ? list.join(',') : null }, password });
    if (!r.ok) {
      if (r.data.field === 'ownAddresses') { setErr(r.error); return null; } // close the dialog, show it at the field
      return r.error;
    }
    setErr(null); setOk(true);
    router.refresh();
    return null;
  };
  return (
    <section className="card" aria-labelledby={`${uid}-h`}>
      <h3 id={`${uid}-h`}>{t('setup.own.title')}</h3>
      <p className="muted small">{t(hosted ? 'setup.own.text.hosted' : 'setup.own.text')}</p>
      <div className="field">
        <label htmlFor={`${uid}-own`}>{t('setup.own.label')}</label>
        <input id={`${uid}-own`} className="input sm mono" value={own} maxLength={500} placeholder="203.0.113.10" autoComplete="off" autoCapitalize="off" spellCheck={false}
          aria-invalid={err ? true : undefined} aria-describedby={err ? `${uid}-e` : undefined} onChange={(e) => { setOwn(e.target.value); setErr(null); setOk(false); }} />
        {err ? <span id={`${uid}-e`} className="error small" role="alert">{err}</span> : null}
      </div>
      <div className="site-acts">
        <StepUpButton area="system" label={t('ui.save')} buttonClass="btn primary" disabled={list.join(',') === value.join(',')} title={t('sys.monitorTitle')} description={t('sys.monitorDesc')}
          confirmLabel={t('ui.save')} onConfirm={save} />
        {ok ? <span className="success" role="status">{t('sys.savedNow')}</span> : null}
      </div>
    </section>
  );
}

export interface SetupSite { id: string; domain: string; more: number; target: string; tone: 'ok' | 'warn' | 'bad' | 'neutral'; state: string; request: boolean }

export function SetupSites({ sites, fallback, jobs, jobsRunning, agentOk, acmeReady, tokenWaits, wafTrial, botState, ownCert, login }: {
  sites: SetupSite[]; jobs: JobView[]; jobsRunning: boolean; agentOk: boolean; acmeReady: boolean | null; wafTrial: boolean; botState: BotState;
  /** the shared certificate is self-signed: a new site starts with a certificate of its own */
  ownCert: boolean;
  login: LoginHint | null;
  /** the site setup.sh was given; nginx serves it until the first one is saved */
  fallback: (FallbackSite & Pick<SetupSite, 'tone' | 'state'>) | null;
  /** the deSEC token is saved, but not applied on the server yet */
  tokenWaits: boolean;
}) {
  const { t } = useT();
  const [adding, setAdding] = useState<false | 'new' | 'take'>(false);
  const first = !sites.length && !fallback;
  return (
    <>
      {!agentOk ? <p className="note bad" role="status">{t('setup.sites.agent')}</p> : null}
      {adding === 'new' && fallback ? <p className="note" role="status">{t('sites.fallbackText')}</p> : null}
      {adding ? (
        <SiteWizard from={adding === 'take' ? fallback : null} ids={sites.map((x) => x.id)} wafTrial={wafTrial} botState={botState} acmeReady={acmeReady} ownCert={ownCert} login={login} onDone={() => setAdding(false)} />
      ) : (
        <section className="card" aria-labelledby="setup-sites-h">
          <div className="card-head"><h3 id="setup-sites-h">{t('setup.sites.list')}</h3>{sites.length ? <Link href="/sites" className="small">{t('setup.sites.edit')}</Link> : null}</div>
          {sites.length ? (
            <ul className="setup-list">
              {sites.map((s) => (
                <li key={s.id}>
                  <span className="setup-t"><b>{s.domain}{s.more ? <span className="faint">{` +${s.more}`}</span> : null}</b><span className="mono small faint">{s.target}</span></span>
                  <span className={`badge ${s.tone}`}>{s.state}</span>
                  {s.request ? <CertRequest id={s.id} disabled={!agentOk || acmeReady === false} /> : null}
                </li>
              ))}
            </ul>
          ) : fallback ? (
            <>
              <ul className="setup-list">
                <li>
                  <span className="setup-t"><b>{fallback.domains[0]}{fallback.domains.length > 1 ? <span className="faint">{` +${fallback.domains.length - 1}`}</span> : null}</b>{fallback.upstream ? <span className="mono small faint">{fallback.upstream}</span> : null}</span>
                  <span className={`badge ${fallback.tone}`}>{fallback.state}</span>
                  <button type="button" className="btn sm primary" disabled={!agentOk} onClick={() => setAdding('take')}>{t('setup.sites.take')}</button>
                </li>
              </ul>
              <p className="muted small">{t('setup.sites.takeText')}</p>
              <p className="note small">{t('sites.fallbackText')}</p>
            </>
          ) : <p className="muted">{t('setup.sites.none')}</p>}
          {acmeReady === false && sites.some((s) => s.request) ? <p className="note small">{tokenWaits ? t('setup.sites.tokenWaits') : <>{t('setup.sites.acme')} <Link href={setupHref('certs')}>{t('setup.step.certs')}</Link></>}</p> : null}
          <div><button type="button" className={`btn ${first ? 'primary' : ''}`} disabled={!agentOk} onClick={() => setAdding('new')}>{t(first ? 'setup.sites.first' : 'setup.sites.another')}</button></div>
        </section>
      )}
      <details className="wiz-more setup-more">
        <summary>{t('setup.sites.reach')}</summary>
        <div className="wiz-more-body">
          <p>{t('setup.sites.reachText')}</p>
          <pre className="pre">{'services:\n  app:\n    networks: [cordon]\nnetworks:\n  cordon:\n    external: true'}</pre>
          <p>{t('setup.sites.reachOther')}</p>
        </div>
      </details>
      <Jobs initial={jobs} initialRunning={jobsRunning} />
    </>
  );
}

type State = 'on' | 'off' | 'unknown';
interface FeaturesProps { state: Record<FeatureKey, State>; linked: Record<LinkedKey, boolean | null>; now: Parameters<typeof featureRequests>[1]; running: boolean }

export function SetupFeatures({ state, linked, now, running }: FeaturesProps) {
  const { t } = useT();
  const router = useRouter();
  const skip = useStepUpSkip();
  const uid = useId();
  const [sel, setSel] = useState<FeatureKey[]>([]);
  const [asking, setAsking] = useState(false);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const chosen = FEATURES.filter((k) => sel.includes(k) && state[k] === 'off');
  const open = FEATURES.filter((k) => FEATURE[k].recommended && state[k] === 'off');
  const requests = featureRequests(chosen, now);
  // one prompt for all: that of the first area that still asks (the server decides for every request again)
  const area = requests.map((r) => r.req.area).find((a) => a && !skip.includes(a)) ?? null;

  const run = async (password: string): Promise<string | null> => {
    setMsg(null);
    for (const { keys, req } of requests) {
      const r = await send(req.url, 'POST', { ...req.body, password });
      if (r.ok) continue;
      router.refresh(); // the ones before are on by now
      return r.error === t('err.api.wrongPassword') ? r.error : `${keys.map((k) => t(`setup.f.${k}.title`)).join(', ')}: ${r.error}`;
    }
    setSel([]);
    setMsg({ ok: true, text: t('setup.f.applied') });
    router.refresh();
    return null;
  };
  const apply = async () => {
    if (area) { setAsking(true); return; }
    setBusy(true);
    const e = await run('');
    setBusy(false);
    if (e) setMsg({ ok: false, text: e });
  };
  const toggle = (k: FeatureKey) => { setMsg(null); setSel((s) => (s.includes(k) ? s.filter((x) => x !== k) : [...s, k])); };

  const row = (k: FeatureKey) => {
    const text = (
      <span className="perm-t">
        <span>{t(`setup.f.${k}.title`)}{FEATURE[k].recommended ? <span className="badge info">{t('setup.f.recommended')}</span> : null}</span>
        <span className="small faint">{t(`setup.f.${k}.text`)}</span>
      </span>
    );
    if (state[k] === 'off') {
      return (
        <label key={k} className="toggle-row" htmlFor={`${uid}-${k}`}>
          <input id={`${uid}-${k}`} type="checkbox" role="switch" className="switch" checked={sel.includes(k)} disabled={busy} onChange={() => toggle(k)} />
          {text}
        </label>
      );
    }
    return (
      <div key={k} className="toggle-row setup-on">
        <span className={`badge ${state[k] === 'on' ? 'ok' : 'neutral'}`}>{t(state[k] === 'on' ? 'setup.f.on' : 'setup.f.unknown')}</span>
        {text}
        {state[k] === 'on' ? <Link href={FEATURE[k].href} className="small" aria-label={`${t('setup.f.change')}: ${t(`setup.f.${k}.title`)}`}>{t('setup.f.change')}</Link> : null}
      </div>
    );
  };
  return (
    <>
      <div className="row setup-pair" data-unsaved={chosen.length ? '' : undefined}>
        {(['attackers', 'upkeep'] as const).map((g) => (
          <section key={g} className="card" aria-labelledby={`${uid}-${g}`}>
            <h3 id={`${uid}-${g}`}>{t(`setup.f.${g}`)}</h3>
            <div>{FEATURES.filter((k) => FEATURE[k].group === g).map(row)}</div>
          </section>
        ))}
      </div>
      <div className="site-acts setup-apply">
        <button type="button" className="btn primary" disabled={!chosen.length || busy} onClick={() => void apply()}>{chosen.length ? t('setup.f.apply', { n: chosen.length }) : t('setup.f.applyNone')}</button>
        {open.length ? <button type="button" className="btn" disabled={busy || open.every((k) => sel.includes(k))} onClick={() => { setMsg(null); setSel((s) => [...new Set([...s, ...open])]); }}>{t('setup.f.choose')}</button> : null}
        {msg ? <span className={msg.ok ? 'success' : 'error'} role="status">{msg.text}</span> : !open.length && !chosen.length ? <span className="muted small">{t('setup.f.allOn')}</span> : null}
      </div>
      <StepUpDialog open={asking} area={area ?? undefined} title={t('setup.f.applyTitle')} confirmLabel={t('setup.f.applyDo')} onClose={() => setAsking(false)} onConfirm={run}
        description={chosen.map((k) => t(`setup.f.${k}.title`)).join(', ')} />
      <section className="card" aria-labelledby={`${uid}-l`}>
        <h3 id={`${uid}-l`}>{t('setup.f.linked')}</h3>
        <p className="muted small">{t(running ? 'setup.f.linkedLead' : 'setup.f.linkedLeadPlain')}</p>
        <ul className="start-steps">
          {LINKED.map((k) => (
            <li key={k}><Link href={LINKED_HREF[k]}>
              <b>{t(`setup.l.${k}.title`)}{linked[k] === null ? null : <span className={`badge ${linked[k] ? 'ok' : 'neutral'}`}>{t(linked[k] ? 'setup.f.on' : 'setup.f.off')}</span>}</b>
              <span>{t(`setup.l.${k}.text`)}</span>
            </Link></li>
          ))}
        </ul>
      </section>
    </>
  );
}
