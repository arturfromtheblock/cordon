'use client';
// Sites page: the list of sites (components/SiteList.tsx) and the certificate requests with their job status. A new site
// opens the wizard in a dialog; an existing one is edited
// in a view of its own (/sites?site=<id>, components/SiteForm.tsx), so "back" and a reload do what they should. Every change asks for the password;
// the server checks the permission "sites" again. Dates and times come formatted from the server (no Intl here).
import { useCallback, useEffect, useRef, useState, type ReactNode } from 'react';
import { useRouter, useSearchParams } from 'next/navigation';
import type { Site } from '@/lib/sites';
import type { JobView, SiteState } from '@/lib/sites-client';
import type { BotState } from '@/lib/ua-rules-run';
import type { SiteView } from '@/lib/appearance';
import { siteHref } from '@/lib/site-href';
import { SECTIONS, type SectionKey } from '@/lib/site-sections';
import { pickTab } from '@/lib/tabs';
import { useT } from '@/lib/i18n/client';
import { CertRequest } from './CertRequest';
import { SiteForm } from './SiteForm';
import { SiteList } from './SiteList';
import { SiteWizard } from './SiteWizard';
import { LoginAddressForm } from './LoginAddressForm';
import type { LoginHint } from './site-form/fields';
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
  /** how this person lists the sites */
  view: SiteView;
  /** messages of the page, shown below its heading */
  notes?: ReactNode;
}

const JOB_TONE = { running: 'info', ok: 'ok', failed: 'bad', timeout: 'bad' } as const;

/** site: only the requests of this one; brief: only what needs a look – a running request, one that ran while the page was
 *  open, or a site whose latest request failed (the finished ones stand in the edit view, under Certificate) */
export function Jobs({ initial, initialRunning, site, brief = false }: { initial: JobView[]; initialRunning: boolean; site?: string; brief?: boolean }) {
  const router = useRouter();
  const { t } = useT();
  const [all, setJobs] = useState(initial);
  const [running, setRunning] = useState(initialRunning);
  const [ran, setRan] = useState(initialRunning);
  if (running && !ran) setRan(true);
  const jobs = site ? all.filter((j) => j.site === site)
    : brief ? all.filter((j, i) => all.findIndex((x) => x.site === j.site) === i && (j.state !== 'ok' || (ran && i === 0))) : all;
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
      {brief ? null : <p className="card-foot">{t('sites.jobsFoot')}</p>}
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

export function SitesAdmin({ sites, jobs, jobsRunning, canEdit, agentOk, managed, acmeReady, legacyIngest, wafTrial, certWarnDays, botState, login = null, view, notes = null }: Props) {
  const { t } = useT();
  const sp = useSearchParams();
  const [adding, setAdding] = useState(false);
  const addRef = useRef<HTMLButtonElement>(null);
  const added = () => { setAdding(false); addRef.current?.focus(); };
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
      {mayAdd && sites.length > 0 ? (
        <div className="site-top">
          <button ref={addRef} type="button" className="btn primary" onClick={() => setAdding(true)}>{t('sites.add')}</button>
          {acmeReady === false ? <span className="hint">{t('sites.acmeHint')}</span> : null}
        </div>
      ) : null}
      {adding ? <SiteWizard login={login} ids={sites.map((x) => x.site.id)} wafTrial={wafTrial} botState={botState} acmeReady={acmeReady} onDone={added} modal /> : null}
      {sites.length === 0 ? (
        <section className="card site-empty" aria-labelledby="sites-empty-h">
          <h2 id="sites-empty-h">{managed ? t('sites.emptyTitle') : t('sites.fallbackTitle')}</h2>
          <p className="muted">{t('sites.emptyText')}</p>
          <p className="muted">{managed ? t('sites.emptyNext') : t('sites.fallbackText')}</p>
          {mayAdd ? <div><button ref={addRef} type="button" className="btn primary lg" onClick={() => setAdding(true)}>{t('sites.add')}</button></div> : null}
          {!canEdit ? <p className="note">{t('sites.noRole')}</p> : null}
          <p className="card-foot">{t('sites.emptyFoot')}</p>
        </section>
      ) : (
        <SiteList sites={sites} view={view} canEdit={canEdit} agentOk={agentOk} acmeReady={acmeReady} wafTrial={wafTrial} certWarnDays={certWarnDays} onEdit={edit} />
      )}
      {sites.length > 0 && !canEdit ? <p className="note">{t('sites.noRole')}</p> : null}
      <Jobs initial={jobs} initialRunning={jobsRunning} brief />
    </>
  );
}
