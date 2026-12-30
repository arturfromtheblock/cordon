'use client';
// Edit one site (spec §1), a view of its own: an overview of every value, one section per topic (lib/site-sections.ts)
// and a bar that saves all sections together. New sites are created in the wizard (SiteWizard.tsx); both use the fields
// of site-form/fields.tsx. The server checks everything (lib/sites.ts) and again the agent; a rule violation comes back
// with the field, whose section opens. Saving asks for the password. Leaving with unsaved input asks first.
import { useCallback, useEffect, useId, useRef, useState } from 'react';
import { useRouter } from 'next/navigation';
import type { Site } from '@/lib/sites';
import type { SiteState } from '@/lib/sites-client';
import type { BotState } from '@/lib/ua-rules-run';
import { clean, toDraft, toSite, type Draft } from '@/lib/site-draft';
import { SITE_FIELDS } from '@/lib/site-steps';
import { SECTIONS, changedSections, fieldSection, type SectionKey } from '@/lib/site-sections';
import { protectionNotes, siteSummary } from '@/lib/site-summary';
import { siteHref } from '@/lib/site-href';
import { useT } from '@/lib/i18n/client';
import { StepUpButton, send } from './StepUp';
import { IngestFields, IngestFiles } from './IngestForm';
import type { FieldError } from './FormBits';
import { SoftwareHead, SoftwareInfo } from './SoftwareInfo';
import { SoftwareUpload } from './SoftwareUpload';
import { DiscardDialog } from './DiscardDialog';
import { useScrollRow } from './useScrollRow';
import { Summary } from './site-form/Summary';
import type { SoftwareView } from '@/lib/vulns-view';
import {
  AuthFailField, AuthPathsField, BotModeField, BotSkipField, BotTtlField, BotWarn, CertField, DomainsField, EnabledSwitch, FrameField, HeaderToggles,
  HeadersIntro, HealthPathField, HiddenPathsField, IdField, LanOnlyField, LoginField, MaxBodyField, MethodsField, ProfileField, SpecialTable, UaRulesField, UpstreamField,
  WafExceptionsField, WafField, WafRawBodyField, WafSetsField, WafTextArgsField, type FP, type LoginHint,
} from './site-form/fields';

/** fields whose error text is shown next to them – any other field's message goes into the save bar */
const SHOWN = [...SITE_FIELDS, 'ingest.hostname', 'ingest.bodyMB', 'ingest.rate', 'ingest.paths', 'ingest.allow'];

const smooth = (): ScrollBehavior => (matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth');

interface Props {
  initial: Site; state: SiteState | null; legacyIngest: boolean; wafTrial?: boolean; botState?: BotState; software: SoftwareView; methodsRefused?: string | null; login?: LoginHint | null;
  /** the section to open with */
  section: SectionKey;
  /** the request button of an own certificate (SitesAdmin.tsx) */
  certAction?: React.ReactNode;
  /** its requests so far, shown below the certificate section */
  certJobs?: React.ReactNode;
  /** the browser went back while something is unsaved: ask */
  leaving: boolean;
  onDirty: (dirty: boolean) => void;
  onDone: () => void;
}

export function SiteForm({ initial, state, legacyIngest, wafTrial = false, botState = 'unknown', software, methodsRefused = null, login = null, section, certAction, certJobs, leaving, onDirty, onDone }: Props) {
  const router = useRouter();
  const T = useT();
  const { t } = T;
  const uid = useId();
  const [saved, setSaved] = useState<Draft>(() => toDraft(initial));
  const [d, setD] = useState<Draft>(saved);
  const [err, setErr] = useState<FieldError>(null);
  const [done, setDone] = useState(false);
  const [sec, setSec] = useState<SectionKey>(section);
  /** where to go once the changes are discarded: an address, or null for the list */
  const [ask, setAsk] = useState<{ to: string | null } | null>(null);
  const rootRef = useRef<HTMLDivElement>(null);
  const { ref: navRef, more } = useScrollRow(sec);
  const set = (p: Partial<Draft>) => { setDone(false); setD((x) => ({ ...x, ...p })); };
  const f = (k: string) => `${uid}-${k}`;
  const fp: FP = { d, set, err, f };
  const changed = changedSections(d, saved);
  const dirty = changed.length > 0;
  const names = changed.map((k) => t(`siteSec.${k}`)).join(', ');
  const errSec = err ? fieldSection(err.field) : null;
  // an own certificate is issued for exactly the saved domains: after a change it is no longer renewed
  const domainsChanged = saved.cert === 'own' && clean(d.domains).map((x) => x.toLowerCase()).join(',') !== clean(saved.domains).join(',');

  // the saved site changed (this save, or somebody else's): take it over, unless something is being edited here
  const incoming = JSON.stringify(toSite(toDraft(initial)));
  const dirtyRef = useRef(dirty);
  dirtyRef.current = dirty;
  const latest = useRef(initial);
  latest.current = initial;
  useEffect(() => {
    if (dirtyRef.current) return;
    const n = toDraft(latest.current);
    setSaved(n); setD(n);
  }, [incoming]);

  useEffect(() => { onDirty(dirty); }, [dirty, onDirty]);
  useEffect(() => () => onDirty(false), [onDirty]);
  // unsaved input: closing the tab and every link of the page ask first
  useEffect(() => {
    if (!dirty) return;
    const onUnload = (e: BeforeUnloadEvent) => e.preventDefault();
    const onClick = (e: MouseEvent) => {
      if (e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
      const a = (e.target as Element | null)?.closest?.<HTMLAnchorElement>('a[href]');
      if (!a || a.target === '_blank' || a.hasAttribute('download') || a.origin !== location.origin || a.closest('[data-site-nav]')) return;
      e.preventDefault(); e.stopPropagation();
      setAsk({ to: a.closest('[data-site-back]') ? null : a.pathname + a.search + a.hash });
    };
    window.addEventListener('beforeunload', onUnload);
    document.addEventListener('click', onClick, true);
    return () => { window.removeEventListener('beforeunload', onUnload); document.removeEventListener('click', onClick, true); };
  }, [dirty]);

  /** open a section; the address follows, so a reload and a copied link stay there */
  const go = (k: SectionKey, focus = false) => {
    setSec(k);
    window.history.replaceState(null, '', siteHref(initial.id, k));
    requestAnimationFrame(() => {
      const root = rootRef.current;
      if (root && root.getBoundingClientRect().top < 0) root.scrollIntoView({ block: 'start', behavior: 'auto' });
      if (focus) root?.querySelector<HTMLElement>('.site-sec:not([hidden]) [data-sec-h]')?.focus({ preventScroll: true });
    });
  };

  const save = async (password: string) => {
    const r = await send('/api/sites', 'POST', { action: 'save', isNew: false, site: toSite(d), password });
    if (!r.ok) {
      const field = typeof r.data.field === 'string' ? r.data.field : null;
      if (field && field !== 'isNew') { // close the dialog, show it at the field
        setErr({ field, message: r.error ?? '' });
        const k = fieldSection(field);
        if (k && k !== sec) go(k);
        return null;
      }
      return r.error;
    }
    setErr(null); setSaved(d); setDone(true);
    router.refresh();
    return null;
  };
  // after a failed save: bring the first marked field (or its message) into view
  useEffect(() => {
    if (!err) return;
    const id = requestAnimationFrame(() => {
      const el = rootRef.current?.querySelector<HTMLElement>(".site-sec:not([hidden]) :is([aria-invalid='true'], .error[role='alert'])");
      if (!el) return;
      el.scrollIntoView({ block: 'center', behavior: smooth() });
      if (el.matches('input, select, textarea')) el.focus({ preventScroll: true });
    });
    return () => cancelAnimationFrame(id);
  }, [err]);

  const reset = () => { setD(saved); setErr(null); setDone(false); };
  const keep = useCallback(() => {
    setAsk(null);
    if (leaving) window.history.pushState(null, '', siteHref(initial.id, sec)); // back to this view's address
  }, [leaving, initial.id, sec]);
  const discard = () => {
    const to = ask?.to ?? null;
    setAsk(null); reset();
    if (ask) { if (to) router.push(to); else onDone(); }
  };

  const known = ['enabled', ...SITE_FIELDS.filter((x) => x !== 'ingest')];
  const otherErr = err && !known.includes(err.field) && !err.field.startsWith('ingest') ? err : null;

  /** all sections stay mounted: a chosen file or an open list survives a look at another one */
  const panel = (k: SectionKey, lead: string | null, children: React.ReactNode) => (
    <section key={k} className="card site-form site-sec" hidden={sec !== k} aria-labelledby={f(`h-${k}`)}>
      {/* no lead: the content brings its own heading (ingest host) */}
      <div className={lead ? 'wiz-head' : 'sr-only'}>
        <h2 id={f(`h-${k}`)} tabIndex={-1} data-sec-h="">{t(`siteSec.${k}`)}</h2>
        {lead ? <p className="small faint">{lead}</p> : null}
      </div>
      {children}
    </section>
  );
  const mark = (k: SectionKey) => (errSec === k ? <span className="badge bad">{t('sites.secError')}</span> : changed.includes(k) ? <span className="badge neutral">{t('sites.secChanged')}</span> : null);
  const v = siteSummary(d, T);
  const box = (k: Exclude<SectionKey, 'overview'>, rows: typeof v.basics, extra?: React.ReactNode) => ({ key: k, title: t(`siteSec.${k}`), rows, mark: mark(k), extra, onEdit: () => go(k, true) });

  return (
    <>
      <div ref={rootRef} className="settings site-edit">
        <nav ref={navRef} className="settings-nav" data-more={more} data-site-nav="" aria-label={t('sites.sections')}>
          {SECTIONS.map((k) => (
            <a key={k} href={siteHref(initial.id, k)} aria-current={k === sec ? 'page' : undefined}
              onClick={(e) => { if (e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return; e.preventDefault(); go(k); }}>
              <span>{t(`siteSec.${k}`)}</span>
              {errSec === k ? <i className="sec-mark err" title={t('sites.secError')}><span className="sr-only">{t('sites.secError')}</span></i>
                : changed.includes(k) ? <i className="sec-mark" title={t('sites.secChanged')}><span className="sr-only">{t('sites.secChanged')}</span></i> : null}
            </a>
          ))}
        </nav>

        <div className="settings-body">
          {panel('overview', t('siteSec.lead.overview'), (
            <Summary f={f} notes={[...(d.enabled ? [] : [{ warn: true, text: t('sites.disabledNote') }]), ...(d.waf === 'on' && wafTrial ? [{ warn: true, text: t('sites.wafTrial') }] : []), ...protectionNotes(d, t, botState)]}
              boxes={[
                box('basics', [[t('sites.enabled'), t(d.enabled ? 'wizard.on' : 'wizard.off')], ...v.basics]),
                box('firewall', v.app), box('login', v.login), box('bots', v.bots), box('paths', v.paths), box('cert', v.cert), box('ingest', v.ingest),
                { ...box('software', [], <SoftwareHead v={software} />), action: t('sites.look') },
              ]} />
          ))}

          {panel('basics', t('siteSec.lead.basics'), (
            <>
              <EnabledSwitch {...fp} />
              <DomainsField {...fp} />
              <div className="form-grid">
                <UpstreamField {...fp} />
                <IdField {...fp} isNew={false} />
              </div>
              <LanOnlyField {...fp} />
            </>
          ))}

          {panel('firewall', t('siteSec.lead.firewall'), (
            <>
              <div className="form-grid">
                <WafField {...fp} wafTrial={wafTrial} />
                <ProfileField {...fp} isNew={false} />
              </div>
              <MethodsField {...fp} refused={methodsRefused} />
              <div className="site-sub">
                <h3>{t('sites.excHead')}</h3>
                <p className="small faint">{t('sites.excLead')}</p>
                <WafSetsField {...fp} />
                <div className="form-grid">
                  <WafTextArgsField {...fp} />
                  <WafRawBodyField {...fp} />
                </div>
                <WafExceptionsField {...fp} />
              </div>
            </>
          ))}

          {panel('login', t('siteSec.lead.login'), (
            <>
              <AuthPathsField {...fp} />
              <AuthFailField {...fp} />
              <div className="site-sub"><LoginField {...fp} login={login} /></div>
            </>
          ))}

          {panel('bots', t('sites.botHelp'), (
            <>
              <BotWarn d={d} botState={botState} />
              <BotModeField {...fp} />
              <UaRulesField {...fp} />
              <div className="form-grid">
                <BotTtlField {...fp} />
                <BotSkipField {...fp} />
              </div>
            </>
          ))}

          {panel('paths', t('siteSec.lead.paths'), (
            <>
              <div className="form-grid">
                <MaxBodyField {...fp} />
                <HealthPathField {...fp} />
              </div>
              <HiddenPathsField {...fp} />
              <SpecialTable {...fp} />
            </>
          ))}

          {panel('cert', t('siteSec.lead.cert'), (
            <>
              <CertField {...fp} domainsChanged={domainsChanged} />
              {saved.cert === 'own' && d.cert === 'own' && !domainsChanged && certAction ? <div>{certAction}</div> : null}
              <div className="site-sub">
                <HeadersIntro f={f} />
                <div className="form-grid">
                  <FrameField {...fp} />
                  <HeaderToggles {...fp} />
                </div>
              </div>
            </>
          ))}

          <div hidden={sec !== 'cert'}>{certJobs}</div>

          {panel('ingest', null, (
            <>
              <IngestFields value={d.ingest} onChange={(x) => set({ ingest: x })} err={err} afterSave={initial.ingest && state?.ingest ? false : 'here'} />
              {initial.ingest && state?.ingest ? <IngestFiles id={initial.id} state={state.ingest} legacyIngest={legacyIngest} /> : null}
            </>
          ))}

          {panel('software', `${t('vuln.lead')} ${t('vuln.limits')}`, (
            <>
              <SoftwareInfo v={software} inForm />
              <SoftwareUpload site={initial.id} upload={software.upload} />
            </>
          ))}

          {dirty || err || done ? (
            <div className="site-bar" role="region" aria-label={t('sites.barLabel')}>
              <div className="site-bar-t" role="status">
                {otherErr ? <span className="error small">{otherErr.message}</span>
                  : err ? <span className="error small">{SHOWN.includes(err.field) ? t('sites.fixFields') : t('sites.fixField', { message: err.message })}</span> : null}
                {dirty ? <span className="small">{t('sites.unsaved', { list: names })}</span> : done ? <span className="success small">{t('sites.savedNow')}</span> : null}
              </div>
              {dirty || err ? (
                <div className="site-acts">
                  <button type="button" className="btn" onClick={reset}>{t('wizard.discard')}</button>
                  <StepUpButton area="sites" label={t('sites.saveButton')} buttonClass="btn primary"
                    title={t('sites.saveDialog', { id: d.id })} description={t('sites.saveDesc')}
                    confirmLabel={t('ui.save')} onConfirm={save} />
                </div>
              ) : null}
            </div>
          ) : null}
        </div>
      </div>
      {ask || leaving ? <DiscardDialog title={t('sites.leaveTitle')} text={t('sites.leaveText', { list: names })} onKeep={keep} onDiscard={discard} /> : null}
    </>
  );
}
