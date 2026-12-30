'use client';
// Sites page: one card per site (domains, target, WAF mode, certificate, API ingest, applied or pending), certificate
// requests with their job status, and deletion. A new site opens the wizard above the cards; an existing one is edited
// in a view of its own (/sites?site=<id>, components/SiteForm.tsx), so "back" and a reload do what they should. Every change asks for the password;
// the server checks the permission "sites" again. Dates and times come formatted from the server (no Intl here).
import { useCallback, useEffect, useRef, useState, type ReactNode } from 'react';
import Link from 'next/link';
import { useRouter, useSearchParams } from 'next/navigation';
import type { Site } from '@/lib/sites';
import type { JobView, SiteState } from '@/lib/sites-client';
import type { BotState } from '@/lib/ua-rules-run';
import { coversOf } from '@/lib/site-login';
import { siteHref } from '@/lib/site-href';
import { SECTIONS, type SectionKey } from '@/lib/site-sections';
import { pickTab } from '@/lib/tabs';
import { useT } from '@/lib/i18n/client';
import { StepUpButton, send } from './StepUp';
import { SiteForm } from './SiteForm';
import { SiteWizard } from './SiteWizard';
import { LoginAddressForm } from './LoginAddressForm';
import type { LoginHint } from './site-form/fields';
import { SoftwareHead, SoftwareInfo } from './SoftwareInfo';
import type { SoftwareView } from '@/lib/vulns-view';

export interface SiteCardView {
  site: Site;
  state: SiteState | null;
  cert: { mode: Site['cert']; ownPresent: boolean; expires: string | null; days: number | null; selfSigned: boolean | null };
  /** renewal of an own certificate, text formatted on the server (null: shared certificate or agent state unknown) */
  renewal: { tone: 'ok' | 'info' | 'warn' | 'bad'; text: string } | null;
  /** the installed ingest server certificate runs out within 30 days or has expired (text formatted on the server) */
  ingestCert: { tone: 'warn' | 'bad'; text: string } | null;
  /** host name of the legacy ingest host (INGEST_DOMAIN from .env) nginx serves for this site's application; null = none */
  legacyIngest: string | null;
  updated: string | null;
  /** target health from the agent (time formatted on the server); null = not checked yet */
  health: { state: 'up' | 'down' | 'unknown'; ms: number | null; since: string | null } | null;
  /** whole days left on the certificate in use (negative = expired); null = unknown */
  certDaysLeft: number | null;
  /** bot check of the last 24 hours, numbers formatted on the server; null = the site has no bot check */
  bot: { checked: string; passed: string; notSolved: string } | null;
  /** PUT, PATCH, DELETE requests the firewall refused lately (text formatted on the server); null = none */
  methodsRefused: string | null;
  /** known vulnerabilities in the app behind the site (texts formatted on the server) */
  software: SoftwareView;
}
export type { JobView };
interface Props {
  sites: SiteCardView[]; jobs: JobView[]; jobsRunning: boolean; canEdit: boolean; agentOk: boolean; managed: boolean;
  /** legacy ingest files are on the server (agent GET /sites legacyIngest) – only then can a site adopt them */
  legacyIngest: boolean;
  /** Let's Encrypt e-mail and ACME alias set (null = not known) */
  acmeReady: boolean | null;
  /** the global ModSecurity engine only logs (DetectionOnly): a site's "on" logs only too */
  wafTrial: boolean;
  /** certificate days at or below this are shown in amber (the notification threshold) */
  certWarnDays: number;
  /** can nginx run the bot check (script module and signing key)? */
  botState: BotState;
  /** app sign-in (Settings › App sign-in): what the site form offers; null = not available */
  login?: LoginHint | null;
  /** messages of the page, shown below its heading */
  notes?: ReactNode;
}

const WAF_TONE = { on: 'ok', detect: 'warn', off: 'bad' } as const;
const RENEW_TONE = { ok: '', info: 'muted', warn: 'c-warn', bad: 'c-bad' } as const;
const JOB_TONE = { running: 'info', ok: 'ok', failed: 'bad', timeout: 'bad' } as const;

/** state of the API ingest host for the badge */
export function ingestStatus(s: Site, st: SiteState | null): 'off' | 'active' | 'incomplete' | 'disabled' {
  if (!s.ingest) return 'off';
  if (st?.ingest?.active) return 'active';
  if (!s.ingest.enabled || !s.enabled) return 'disabled';
  return 'incomplete';
}

export function CertRequest({ id, disabled }: { id: string; disabled: boolean }) {
  const router = useRouter();
  const { t } = useT();
  const [staging, setStaging] = useState(false);
  const run = async (password: string) => {
    const r = await send('/api/sites', 'POST', { action: 'cert', id, staging, password });
    if (!r.ok) return r.error;
    window.dispatchEvent(new Event('cordon-cert-job'));
    router.refresh();
    return null;
  };
  return (
    <StepUpButton area="sites" label={t('sites.certRequest')} buttonClass="btn sm" disabled={disabled} hint={disabled ? t('sites.certNeedsAcme') : undefined}
      title={t('sites.certTitle', { id })}
      description={<>
        <span style={{ display: 'block', marginBottom: 10 }}>{t('sites.certDesc')}</span>
        <label className="toggle-row" style={{ borderTop: 0, padding: 0 }}>
          <input type="checkbox" role="switch" className="switch" checked={staging} onChange={() => setStaging((s) => !s)} />
          <span className="perm-t"><span>{t('sites.staging')}</span><span className="small faint">{t('sites.stagingHelp')}</span></span>
        </label>
      </>}
      confirmLabel={t('sites.certStart')} onConfirm={run} />
  );
}

/** one line under the card head: is the target reachable (with response time), and how long the certificate lasts */
function HealthLine({ v, enabled, warnDays }: { v: SiteCardView; enabled: boolean; warnDays: number }) {
  const { t } = useT();
  const h = v.health;
  const d = v.certDaysLeft;
  const tone = d === null ? '' : d < 0 ? ' bad' : d <= warnDays ? ' warn' : '';
  return (
    <div className="site-health">
      {!enabled ? <span /> : h?.state === 'up' ? (
        <span className="stat ok"><i className="dot" /><span>{t('sites.health.up')}{h.ms !== null ? <span className="ms"> · {t('sites.health.ms', { ms: h.ms })}</span> : null}</span></span>
      ) : h?.state === 'down' ? (
        <span className="stat bad"><i className="dot" />{h.since ? t('sites.health.downSince', { time: h.since }) : t('sites.health.down')}</span>
      ) : (
        <span className="stat unknown"><i className="dot" /><span>{t('sites.health.unknown')}{h && h.since ? null
          : <span className="faint"> · {t(h ? 'sites.health.stale' : 'sites.health.notChecked')}</span>}</span></span>
      )}
      <span className={`cert-days${tone}`}>{t('sites.certDays.label')} <b>{d === null ? t('sites.certDays.unknown') : d < 0 ? t('sites.certDays.expired') : t('sites.certDays.n', { n: d })}</b></span>
    </div>
  );
}

function SiteCard({ v, canEdit, agentOk, acmeReady, wafTrial, certWarnDays, onEdit }: { v: SiteCardView; canEdit: boolean; agentOk: boolean; acmeReady: boolean | null; wafTrial: boolean; certWarnDays: number; onEdit: (section?: SectionKey) => void }) {
  const router = useRouter();
  const { t } = useT();
  const s = v.site;
  const isLogin = s.kind === 'login', isDash = s.kind === 'dashboard', plain = !s.kind;
  const ing = ingestStatus(s, v.state);
  const applied = v.state ? (s.enabled ? v.state.rendered : !v.state.rendered) : null;
  const del = async (password: string) => {
    const r = await send('/api/sites', 'POST', { action: 'delete', id: s.id, password });
    if (!r.ok) return r.error;
    router.refresh();
    return null;
  };
  const certText = v.cert.mode === 'shared'
    ? t('sites.certShared')
    : v.cert.ownPresent ? t('sites.certOwn') : t('sites.certOwnMissing');
  const expiry = v.cert.expires === null ? t('sites.certUnknown')
    : v.cert.days !== null && v.cert.days < 0 ? t('sites.certExpired', { date: v.cert.expires })
      : t('sites.certExpires', { date: v.cert.expires, days: v.cert.days ?? 0 });
  return (
    <section className="card site-card" aria-labelledby={`site-${s.id}`}>
      <div className="card-head">
        <h2 id={`site-${s.id}`} className="ellipsis" style={{ maxWidth: '100%' }}>{s.domains[0]}</h2>
        <span className="site-badges">
          {v.software.badge && plain ? <span className={`badge ${v.software.badge.tone}`} title={v.software.badge.title}>{v.software.badge.text}</span> : null}
          {!s.enabled ? <span className="badge neutral">{t('sites.disabled')}</span> : null}
          {s.kind === 'login' ? <span className="badge info">{t('sites.loginAddressBadge')}</span> : null}
          {isDash ? <span className="badge info">{t('sites.dashboardBadge')}</span> : null}
          {s.login ? <span className="badge ok">{t('sites.loginBadge')}</span> : null}
          {s.enabled && s.lanOnly ? <span className="badge info">{t('sites.lanOnlyBadge')}</span> : null}
          {applied === null ? null : applied ? <span className="badge ok">{t('sites.applied')}</span> : <span className="badge warn">{t('sites.pending')}</span>}
          <span className={`badge ${s.waf === 'on' && wafTrial ? 'warn' : WAF_TONE[s.waf]}`}>{t(`sites.waf.${s.waf}`)}</span>
        </span>
      </div>
      <HealthLine v={v} enabled={s.enabled} warnDays={certWarnDays} />
      <div className="list site-facts">
        <div className="li"><span className="muted">{t('sites.id')}</span><span className="mono">{s.id}</span></div>
        <div className="li"><span className="muted">{t('sites.domains')}</span><span className="site-val">{s.domains.join(', ')}</span></div>
        {isLogin ? (
          <div className="li"><span className="muted">{t('appLogin.forDomain')}</span><span className="site-val">{coversOf(s.domains[0])}</span></div>
        ) : isDash ? (
          <div className="li"><span className="muted">{t('access.device')}</span><span className="site-val">{t(s.deviceCert ? 'access.on' : 'access.off')}</span></div>
        ) : <>
          <div className="li"><span className="muted">{t('sites.upstream')}</span><span className="mono site-val">{s.upstream}</span></div>
          <div className="li"><span className="muted">{t('sites.profile')}</span><span>{t(`sites.profile.${s.profile}`)} · {t('sites.maxBodyShort', { n: s.maxBodyMB })}</span></div>
        </>}
        {s.waf === 'on' && wafTrial ? (
          <div className="li"><span className="muted">{t('sites.wafMode')}</span><span className="site-val small c-warn">{t('sites.wafTrial')}</span></div>
        ) : null}
        <div className="li"><span className="muted">{t('sites.cert')}</span>
          <span className="site-val">{certText}<span className="faint small" style={{ display: 'block' }}>{expiry}</span></span></div>
        {v.renewal ? (
          <div className="li"><span className="muted">{t('sites.renew')}</span>
            <span className={`site-val small ${RENEW_TONE[v.renewal.tone]}`}>{v.renewal.text}</span></div>
        ) : null}
        {s.login ? (
          <div className="li"><span className="muted">{t('sites.login')}</span>
            <span className="site-val">{t(`sites.login.${s.login.mode}`)}</span></div>
        ) : null}
        {!plain ? null : <><div className="li"><span className="muted">{t('sites.paths')}</span>
          <span className="site-val">{t('sites.pathsSummary', { auth: s.authPaths.length, hidden: s.hiddenPaths.length, special: s.special.length })}</span></div>
        {v.bot ? (
          <div className="li"><span className="muted">{t('sites.botLine')}</span>
            <span className="site-val">{t('sites.botStats', v.bot)}</span></div>
        ) : null}
        <div className="li"><span className="muted">{t('sites.ingest')}</span>
          <span className="site-val">
            {ing === 'off' && v.legacyIngest ? <>
              <span className="badge ok">{t('sites.ingest.active')}</span>
              <span className="mono small" style={{ marginLeft: 8 }}>{v.legacyIngest}</span>
              <span className="small faint" style={{ display: 'block' }}>{t('sites.ingestLegacy')}</span>
            </> : ing === 'off' ? <span className="faint">{t('sites.ingestOff')}</span> : <>
              <span className={`badge ${ing === 'active' ? 'ok' : ing === 'incomplete' ? 'warn' : 'neutral'}`}>{t(`sites.ingest.${ing}`)}</span>
              <span className="mono small" style={{ marginLeft: 8 }}>{s.ingest?.hostname}</span>
              {v.ingestCert ? <span className={`small ${RENEW_TONE[v.ingestCert.tone]}`} style={{ display: 'block' }}>{v.ingestCert.text}</span> : null}
              {v.legacyIngest ? <span className="small faint" style={{ display: 'block' }}>{t('sites.ingestLegacyStill', { host: v.legacyIngest })}</span> : null}
            </>}
          </span></div></>}
      </div>
      {!plain ? null : (
        <details className="vl-card">
          <summary><span className="muted">{t('vuln.title')}</span><SoftwareHead v={v.software} short /></summary>
          <SoftwareInfo v={v.software} inCard onEdit={canEdit && agentOk ? () => onEdit('software') : undefined} />
        </details>
      )}
      {canEdit && agentOk ? (
        <div className="site-acts">
          {isDash ? <Link href="/settings?tab=access" className="btn sm">{t('sites.dashboardEdit')}</Link> : <button type="button" className="btn sm" onClick={() => onEdit()}>{t('sites.edit')}</button>}
          {s.cert === 'own' ? <CertRequest id={s.id} disabled={acmeReady === false} /> : null}
          {isDash ? null : <StepUpButton area="sites" label={t('sites.delete')} buttonClass="btn sm danger" title={t('sites.deleteTitle', { domain: s.domains[0] })}
            description={t(isLogin ? 'appLogin.deleteAddressDesc' : 'sites.deleteDesc')} confirmLabel={t('sites.delete')} variant="danger" onConfirm={del} />}
        </div>
      ) : null}
      <p className="card-foot">{v.updated ?? t('sites.notSaved')}</p>
    </section>
  );
}

/** site: only the requests of this one */
export function Jobs({ initial, initialRunning, site }: { initial: JobView[]; initialRunning: boolean; site?: string }) {
  const router = useRouter();
  const { t } = useT();
  const [all, setJobs] = useState(initial);
  const jobs = site ? all.filter((j) => j.site === site) : all;
  const [running, setRunning] = useState(initialRunning);
  useEffect(() => { setJobs(initial); setRunning(initialRunning); }, [initial, initialRunning]);
  useEffect(() => {
    const on = () => setRunning(true);
    window.addEventListener('cordon-cert-job', on);
    return () => window.removeEventListener('cordon-cert-job', on);
  }, []);
  // while a job runs: ask every 4 s (the server formats the times and translates the errors); when it ends, reload
  // the page for the certificate dates
  useEffect(() => {
    if (!running) return;
    const id = window.setInterval(async () => {
      try {
        const res = await fetch('/api/sites?jobs=1', { cache: 'no-store' });
        const d = await res.json();
        if (!res.ok || !Array.isArray(d.jobs)) return;
        setJobs(d.jobs as JobView[]);
        if (!d.running) { setRunning(false); router.refresh(); }
      } catch { /* next try */ }
    }, 4000);
    return () => window.clearInterval(id);
  }, [running, router]);
  if (!jobs.length) return null;
  return (
    <section className="card" aria-labelledby="jobs-h">
      <div className="card-head"><h2 id="jobs-h">{t('sites.jobs')}</h2>{running ? <span className="badge info">{t('sites.job.running')}</span> : null}</div>
      <div className="list">
        {jobs.slice(0, 5).map((j) => (
          <details key={j.id} className="li site-job">
            <summary>
              <span className={`badge ${JOB_TONE[j.state]}`}>{t(`sites.job.${j.state}`)}</span>
              <span className="ellipsis">{j.domains.join(', ')}</span>
              {j.staging ? <span className="badge neutral">{t('sites.stagingShort')}</span> : null}
              <span className="faint small">{j.when}</span>
            </summary>
            {j.error ? <p className="error small">{j.error}</p> : null}
            {j.log ? <pre className="pre">{j.log}</pre> : null}
          </details>
        ))}
      </div>
      <p className="card-foot">{t('sites.jobsFoot')}</p>
    </section>
  );
}

/** the heading of a site's edit view: back to the list, the domain, and the state badges of the card */
function EditHead({ v, onBack }: { v: SiteCardView; onBack: () => void }) {
  const { t } = useT();
  const ref = useRef<HTMLHeadingElement>(null);
  const s = v.site;
  const applied = v.state ? (s.enabled ? v.state.rendered : !v.state.rendered) : null;
  useEffect(() => { window.scrollTo(0, 0); ref.current?.focus({ preventScroll: true }); }, []);
  return (
    <div className="page-head site-edit-head">
      <div>
        <a href="/sites" className="site-back" data-site-back="" onClick={(e) => { if (e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return; e.preventDefault(); onBack(); }}>
          <span aria-hidden="true">←</span> {t('sites.back')}
        </a>
        <h1 ref={ref} tabIndex={-1}>{s.domains[0]}</h1>
        <p className="lead">{v.updated ?? t('sites.notSaved')}</p>
      </div>
      <span className="site-badges">
        {!s.enabled ? <span className="badge neutral">{t('sites.disabled')}</span> : null}
        {applied === null ? null : applied ? <span className="badge ok">{t('sites.applied')}</span> : <span className="badge warn">{t('sites.pending')}</span>}
      </span>
    </div>
  );
}

export function SitesAdmin({ sites, jobs, jobsRunning, canEdit, agentOk, managed, acmeReady, legacyIngest, wafTrial, certWarnDays, botState, login = null, notes = null }: Props) {
  const { t } = useT();
  const sp = useSearchParams();
  const [adding, setAdding] = useState(false);
  const mayAdd = canEdit && agentOk;
  // the site from the address – while its form holds unsaved input it stays open, whatever the address says ("back" in
  // the browser asks first) and also when the agent does not answer for a moment
  const wanted = sp.get('site');
  const [locked, setLocked] = useState<string | null>(null);
  const last = useRef<SiteCardView | null>(null);
  const id = locked ?? wanted;
  const found = id ? sites.find((x) => x.site.id === id && x.site.kind !== 'dashboard') ?? null : null; // the dashboard's own domain: Settings › Access
  if (found) last.current = found;
  const current = locked ? found ?? last.current : mayAdd ? found : null;
  const currentId = current?.site.id ?? null;
  const onDirty = useCallback((dirty: boolean) => setLocked(dirty ? currentId : null), [currentId]);
  const edit = (x: string, section?: SectionKey) => { setAdding(false); window.history.pushState(null, '', siteHref(x, section)); };
  const close = () => window.history.pushState(null, '', '/sites');

  if (current) {
    const s = current.site;
    return (
      <>
        <EditHead key={`h-${s.id}`} v={current} onBack={close} />
        {notes}
        {s.kind === 'login' ? (
          <>
          <section className="card site-form"><LoginAddressForm key={s.id} initial={s} ids={[]} acmeReady={acmeReady} wafTrial={wafTrial} onDone={close} /></section>
          <Jobs initial={jobs} initialRunning={jobsRunning} site={s.id} />
          </>
        ) : (
          <SiteForm key={s.id} initial={s} state={current.state ?? null} section={pickTab(sp.get('tab') ?? undefined, SECTIONS)}
            login={login} legacyIngest={legacyIngest} wafTrial={wafTrial} botState={botState} software={current.software} methodsRefused={current.methodsRefused}
            certAction={<CertRequest id={s.id} disabled={acmeReady === false} />} certJobs={<Jobs initial={jobs} initialRunning={jobsRunning} site={s.id} />} leaving={locked !== null && wanted !== locked} onDirty={onDirty} onDone={close} />
        )}
      </>
    );
  }
  return (
    <>
      <div className="page-head">
        <div><h1>{t('nav.sites')}</h1><p className="lead">{t('sites.lead')}</p></div>
      </div>
      {notes}
      {mayAdd && !adding ? (
        <div className="site-top">
          <button type="button" className="btn primary" onClick={() => setAdding(true)}>{t('sites.add')}</button>
          {acmeReady === false ? <span className="hint">{t('sites.acmeHint')}</span> : null}
        </div>
      ) : null}
      {adding ? <SiteWizard login={login} ids={sites.map((x) => x.site.id)} wafTrial={wafTrial} botState={botState} acmeReady={acmeReady} onDone={() => setAdding(false)} /> : null}
      {sites.length === 0 ? (
        <section className="card site-empty" aria-labelledby="sites-empty-h">
          <h2 id="sites-empty-h">{managed ? t('sites.emptyTitle') : t('sites.fallbackTitle')}</h2>
          <p className="muted">{t('sites.emptyText')}</p>
          <p className="muted">{managed ? t('sites.emptyNext') : t('sites.fallbackText')}</p>
          {mayAdd && !adding ? <div><button type="button" className="btn primary lg" onClick={() => setAdding(true)}>{t('sites.add')}</button></div> : null}
          {!canEdit ? <p className="note">{t('sites.noRole')}</p> : null}
          <p className="card-foot">{t('sites.emptyFoot')}</p>
        </section>
      ) : (
        <div className="row site-grid">
          {sites.map((v) => <SiteCard key={v.site.id} v={v} canEdit={canEdit} agentOk={agentOk} acmeReady={acmeReady} wafTrial={wafTrial} certWarnDays={certWarnDays} onEdit={(section) => edit(v.site.id, section)} />)}
        </div>
      )}
      {sites.length > 0 && !canEdit ? <p className="note">{t('sites.noRole')}</p> : null}
      <Jobs initial={jobs} initialRunning={jobsRunning} />
    </>
  );
}
