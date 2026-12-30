'use client';
// New site, step by step (spec: notes/specs/2026-11-25-site-wizard-design.md): basics, application and firewall,
// sign-in and bots, paths and sizes, certificate and headers, ingest host, review. Every value starts as for a new site
// in the edit form, rarely needed settings sit folded under "More settings". "Next" lets the server check the whole
// site without saving (action "check"); an error in this or an earlier step stops there, one in a later step does not.
// On the Sites page it opens in a dialog (modal), in the setup assistant it stands on the page.
// "Add site" saves with the password like the edit form; a field error leads back to its step.
import { useCallback, useEffect, useId, useRef, useState } from 'react';
import { useRouter } from 'next/navigation';
import type { BotState } from '@/lib/ua-rules-run';
import { isDirty, newDraft, siteIdFrom, toSite, type Draft } from '@/lib/site-draft';
import { STEPS, advancedOpen, fieldStep, upToStep, type StepKey } from '@/lib/site-steps';
import { protectionNotes, siteSummary, type SummaryNote } from '@/lib/site-summary';
import type { FallbackSite } from '@/lib/sites-client';
import { useT } from '@/lib/i18n/client';
import { StepUpButton, send } from './StepUp';
import { IngestFields } from './IngestForm';
import { NavIcon } from './NavIcon';
import { DiscardDialog } from './DiscardDialog';
import { Portal } from './Portal';
import { useDialogKeys } from './useDialogKeys';
import { Summary } from './site-form/Summary';
import type { FieldError } from './FormBits';
import {
  AuthFailField, AuthPathsField, BotIntro, BotModeField, BotSkipField, BotTtlField, CertField, DomainsField, EnabledSwitch, FrameField, HeaderToggles,
  HeadersIntro, HealthPathField, HiddenPathsField, IdField, LanOnlyField, LoginField, MaxBodyField, MethodsField, ProfileField, SpecialTable, UaRulesField, UpstreamField,
  WafField, WafRawBodyField, WafSetsField, WafTextArgsField, type FP, type LoginHint,
} from './site-form/fields';

interface Props { ids: string[]; wafTrial: boolean; botState: BotState; acmeReady: boolean | null; login?: LoginHint | null; onDone: () => void;
  /** start with a certificate of its own (setup assistant: the shared one is self-signed) */
  ownCert?: boolean;
  /** filled in at the start: the site from .env that is taken over */
  from?: FallbackSite | null;
  /** in a dialog over the page: head and buttons stay in view, the step scrolls between them */
  modal?: boolean }

/** the portal renders its content a moment later than the wizard itself: runs once it is there */
function OnOpen({ run }: { run: () => void }) {
  useEffect(run, [run]);
  return null;
}

export function SiteWizard({ ids, wafTrial, botState, acmeReady, login = null, onDone, ownCert, from = null, modal = false }: Props) {
  const router = useRouter();
  const { t } = useT();
  const uid = useId();
  const [start] = useState<Draft>(() => ({ ...newDraft(siteIdFrom(from?.domains ?? [], ids)), ...(from ? { domains: [...from.domains], upstream: from.upstream ?? '' } : {}), ...(ownCert ? { cert: 'own' as const } : {}) }));
  const [d, setD] = useState<Draft>(start);
  const [err, setErr] = useState<FieldError>(null);
  const [general, setGeneral] = useState<string | null>(null);
  const [at, setAt] = useState(0);
  const [reached, setReached] = useState(0);
  const [busy, setBusy] = useState(false);
  const [asking, setAsking] = useState(false);
  const [opened, setOpened] = useState<Partial<Record<StepKey, boolean>>>({});
  const headRef = useRef<HTMLHeadingElement>(null);
  const bodyRef = useRef<HTMLDivElement>(null);
  const scrollRef = useRef<HTMLDivElement>(null);
  const overRef = useRef<HTMLDivElement>(null);
  const moved = useRef(false);
  const ownId = useRef(false); // the id follows the first domain until somebody types one
  const set = (p: Partial<Draft>) => {
    if (p.id !== undefined) ownId.current = p.id !== '';
    else if (p.domains && !ownId.current) p = { ...p, id: siteIdFrom(p.domains, ids) };
    setD((x) => ({ ...x, ...p }));
  };
  const f = (k: string) => `${uid}-${k}`;
  const fp: FP = { d, set, err, f };
  const step = STEPS[at];
  const last = STEPS.length - 1;

  const go = (i: number) => {
    moved.current = true;
    setAt(i);
    setReached((r) => Math.max(r, i));
  };

  // a new step: its heading gets the focus (screen readers announce it), the card's top comes into view
  useEffect(() => {
    if (!moved.current) return;
    moved.current = false;
    const reduce = matchMedia('(prefers-reduced-motion: reduce)').matches;
    if (modal && scrollRef.current) scrollRef.current.scrollTop = 0;
    const card = modal ? null : bodyRef.current?.closest('.site-wiz');
    if (card && card.getBoundingClientRect().top < 0) card.scrollIntoView({ block: 'start', behavior: reduce ? 'auto' : 'smooth' });
    const bad = err && fieldStep(err.field) === step ? bodyRef.current?.querySelector<HTMLElement>("[aria-invalid='true'], .error[role='alert']") : null;
    if (bad) {
      bad.scrollIntoView({ block: 'center', behavior: reduce ? 'auto' : 'smooth' });
      if (bad.matches('input, select, textarea')) bad.focus({ preventScroll: true });
    } else headRef.current?.focus({ preventScroll: true });
  }, [at, err, step, modal]);

  /** a field error from the server: show it at its step */
  const showError = (field: string, message: string) => {
    setErr({ field, message });
    setOpened((o) => ({ ...o, [fieldStep(field)]: true }));
    go(STEPS.indexOf(fieldStep(field)));
  };

  async function next() {
    setBusy(true); setGeneral(null);
    try {
      const r = await send('/api/sites', 'POST', { action: 'check', isNew: true, site: toSite(upToStep(d, step)) });
      if (r.ok) { setErr(null); go(at + 1); return; }
      const field = typeof r.data.field === 'string' && r.data.field !== 'isNew' ? r.data.field : null;
      if (!field) { setGeneral(r.error); return; }
      // later steps were sent with new-site values (upToStep), so an error there is not expected; should one come, it
      // does not stop here – the save checks everything again
      if (STEPS.indexOf(fieldStep(field)) <= at) showError(field, r.error ?? '');
      else { setErr(null); go(at + 1); }
    } finally {
      setBusy(false);
    }
  }

  const save = async (password: string) => {
    const r = await send('/api/sites', 'POST', { action: 'save', isNew: true, site: toSite(d), password });
    if (!r.ok) {
      const field = typeof r.data.field === 'string' && r.data.field !== 'isNew' ? r.data.field : null;
      if (field) { showError(field, r.error ?? ''); return null; } // close the dialog, show it at the field
      return r.error;
    }
    setErr(null);
    router.refresh();
    onDone();
    return null;
  };

  const cancelRef = useRef<HTMLButtonElement>(null);
  const cancel = () => { if (isDirty(d, start)) setAsking(true); else onDone(); };
  const focusHead = useCallback(() => headRef.current?.focus({ preventScroll: true }), []);
  const keep = useCallback(() => { setAsking(false); cancelRef.current?.focus(); }, []);

  // as a dialog: Esc closes (asks first when something was entered), Tab stays inside
  useDialogKeys(overRef, cancel, modal);

  const more = (k: StepKey, children: React.ReactNode) => {
    const open = opened[k] ?? advancedOpen(k, d, err?.field ?? null);
    return (
      <details className="wiz-more" open={open} onToggle={(e) => { const o = e.currentTarget.open; if (o !== open) setOpened((x) => ({ ...x, [k]: o })); }}>
        <summary>{t('wizard.more')}</summary>
        <div className="wiz-more-body">{children}</div>
      </details>
    );
  };

  const forward = at === last ? (
    <StepUpButton area="sites" label={t('sites.addButton')} buttonClass="btn primary lg"
      title={t('sites.addDialog')} description={t('sites.saveDesc')} confirmLabel={t('ui.save')} onConfirm={save} />
  ) : (
    <button type="button" className="btn primary lg" disabled={busy} aria-busy={busy || undefined} onClick={next}>{busy ? t('wizard.checking') : t('wizard.next')}</button>
  );
  const back = at > 0 ? <button type="button" className="btn lg" disabled={busy} onClick={() => { setGeneral(null); go(at - 1); }}>{t('wizard.back')}</button> : null;

  const inner = (
    <>
      <div className="card-head">
        <h2 id={f('h')}>{t('sites.addTitle')}</h2>
        <button ref={cancelRef} type="button" className="btn sm ghost" onClick={cancel}>{t('ui.cancel')}</button>
      </div>

      <nav aria-label={t('wizard.steps')}>
        <ol className="wiz-steps">
          {STEPS.map((k, i) => (
            <li key={k} className={i === at ? 'cur' : i < at ? 'done' : undefined}>
              <button type="button" disabled={i > reached || busy} aria-current={i === at ? 'step' : undefined} onClick={() => go(i)}>
                <span className="wiz-n" aria-hidden="true">{i < at ? <NavIcon name="check" size={14} /> : i + 1}</span>
                <span className="wiz-l">{t(`wizard.short.${k}`)}</span>
              </button>
            </li>
          ))}
        </ol>
        <div className="wiz-mobile" aria-hidden="true">
          <span className="small">{t('wizard.stepOf', { n: at + 1, total: STEPS.length })} · {t(`wizard.step.${step}`)}</span>
          <span className="wiz-bar"><span style={{ width: `${((at + 1) / STEPS.length) * 100}%` }} /></span>
        </div>
      </nav>

      <div ref={scrollRef} className="wiz-scroll">
      <div ref={bodyRef} className="wiz-body">
        <div className="wiz-head">
          <h3 ref={headRef} tabIndex={-1}>{t(`wizard.step.${step}`)}</h3>
          <p className="small faint">{t(`wizard.lead.${step}`)}</p>
        </div>

        {step === 'basics' ? (
          <>
            <DomainsField {...fp} />
            <div className="form-grid">
              <UpstreamField {...fp} />
              <IdField {...fp} isNew />
            </div>
            <LanOnlyField {...fp} />
          </>
        ) : null}

        {step === 'app' ? (
          <>
            <div className="form-grid">
              <ProfileField {...fp} isNew />
              <WafField {...fp} wafTrial={wafTrial} />
            </div>
            <MethodsField {...fp} />
            <WafSetsField {...fp} />
            {more('app', <div className="form-grid"><WafTextArgsField {...fp} /><WafRawBodyField {...fp} /></div>)}
          </>
        ) : null}

        {step === 'login' ? (
          <>
            <LoginField {...fp} login={login} />
            <AuthPathsField {...fp} />
            <AuthFailField {...fp} />
            <BotIntro {...fp} botState={botState} />
            <div className="form-grid">
              <BotModeField {...fp} />
              <UaRulesField {...fp} />
            </div>
            {more('login', <div className="form-grid"><BotTtlField {...fp} /><BotSkipField {...fp} /></div>)}
          </>
        ) : null}

        {step === 'paths' ? (
          <>
            <div className="form-grid">
              <MaxBodyField {...fp} />
              <HealthPathField {...fp} />
            </div>
            {more('paths', <><HiddenPathsField {...fp} /><SpecialTable {...fp} /></>)}
          </>
        ) : null}

        {step === 'cert' ? (
          <>
            <CertField {...fp} />
            {d.cert === 'own' && acmeReady === false ? <p className="note small" role="status">{t('wizard.note.certAcme')}</p> : null}
            <HeadersIntro f={f} />
            <div className="form-grid">
              <FrameField {...fp} />
              <HeaderToggles {...fp} />
            </div>
          </>
        ) : null}

        {step === 'ingest' ? <IngestFields value={d.ingest} onChange={(v) => set({ ingest: v })} err={err} afterSave /> : null}

        {step === 'review' ? <Review d={d} fp={fp} botState={botState} acmeReady={acmeReady} onEdit={(k) => go(STEPS.indexOf(k))} /> : null}
      </div>

      {general ? <p className="error" role="alert">{general}</p> : null}
      {err && fieldStep(err.field) === step && step === 'review' ? <p className="error" role="alert">{err.message}</p> : null}
      {err && fieldStep(err.field) === step && step !== 'review' ? <p className="error small" role="status">{t('wizard.fixHere')}</p> : null}
      </div>

      <div className="site-save wiz-nav">{modal ? <>{back}{forward}</> : <>{forward}{back}</>}</div>

      {asking ? <DiscardDialog title={t('wizard.discardTitle')} text={t('wizard.discardText')} onKeep={keep} onDiscard={onDone} /> : null}
    </>
  );
  if (!modal) return <section className="card site-form site-wiz" aria-labelledby={f('h')}>{inner}</section>;
  return (
    <Portal><div ref={overRef} className="overlay wiz-over" data-dialog-open onMouseDown={(e) => { if (e.target === e.currentTarget) cancel(); }}>
      <section role="dialog" aria-modal="true" className="dialog site-form site-wiz wiz-dialog" aria-labelledby={f('h')}>{inner}</section>
      <OnOpen run={focusHead} />
    </div></Portal>
  );
}

/** the review: every value by step, each group with "Change", warnings and notes below */
function Review({ d, fp, botState, acmeReady, onEdit }: { d: Draft; fp: FP; botState: BotState; acmeReady: boolean | null; onEdit: (k: StepKey) => void }) {
  const T = useT();
  const { t } = T;
  const v = siteSummary(d, T);
  const rows = { basics: v.basics, app: v.app, login: [...v.login, ...v.bots], paths: v.paths, cert: v.cert, ingest: v.ingest };
  const notes: SummaryNote[] = [
    ...protectionNotes(d, t, botState),
    ...(d.cert === 'own' ? [{ warn: false, text: t(acmeReady === false ? 'wizard.note.certAcme' : 'wizard.note.certOwn') }] : []),
    ...(d.lanOnly ? [{ warn: false, text: t('wizard.note.lanOnly') }] : []),
    ...(d.ingest ? [{ warn: false, text: t('wizard.note.ingest') }] : []),
  ];
  return (
    <>
      <Summary f={fp.f} notes={notes} boxes={(Object.keys(rows) as (keyof typeof rows)[]).map((k) => ({ key: k, title: t(`wizard.step.${k}`), rows: rows[k], onEdit: () => onEdit(k) }))} />
      <div className="field hdr-toggles"><EnabledSwitch {...fp} /></div>
    </>
  );
}
