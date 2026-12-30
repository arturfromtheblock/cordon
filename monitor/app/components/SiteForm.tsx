'use client';
// Edit one site (spec §1): domains, target, profile, WAF mode, body limit, certificate, login/hidden/special paths and
// the API ingest settings (§3). New sites are created in the wizard (SiteWizard.tsx); both use the fields of
// site-form/fields.tsx. The server checks everything (lib/sites.ts) and again the agent; a rule violation comes back
// with the field and is shown next to it. Saving asks for the password.
import { useEffect, useId, useRef, useState } from 'react';
import { useRouter } from 'next/navigation';
import type { Site } from '@/lib/sites';
import type { SiteState } from '@/lib/sites-client';
import type { BotState } from '@/lib/ua-rules-run';
import { clean, toDraft, toSite, type Draft } from '@/lib/site-draft';
import { SITE_FIELDS } from '@/lib/site-steps';
import { useT } from '@/lib/i18n/client';
import { StepUpButton, send } from './StepUp';
import { IngestFields, IngestFiles } from './IngestForm';
import type { FieldError } from './FormBits';
import { SoftwareInfo } from './SoftwareInfo';
import { SoftwareUpload } from './SoftwareUpload';
import type { SoftwareView } from '@/lib/vulns-view';
import {
  AuthFailField, AuthPathsField, BotIntro, BotModeField, BotSkipField, BotTtlField, CertField, DomainsField, EnabledSwitch, FrameField, HeaderToggles,
  HeadersIntro, HealthPathField, HiddenPathsField, IdField, LanOnlyField, LoginField, MaxBodyField, MethodsField, ProfileField, SpecialTable, UaRulesField, UpstreamField,
  WafExceptionsField, WafField, WafRawBodyField, WafSetsField, WafTextArgsField, type FP, type LoginHint,
} from './site-form/fields';

/** fields whose error text is shown next to them – any other field's message goes into the line above "Save" */
const SHOWN = [...SITE_FIELDS, 'ingest.hostname', 'ingest.bodyMB', 'ingest.rate', 'ingest.paths', 'ingest.allow'];

export function SiteForm({ initial, state, legacyIngest, wafTrial = false, botState = 'unknown', software, methodsRefused = null, login = null, onDone }: { initial: Site; state: SiteState | null; legacyIngest: boolean; wafTrial?: boolean; botState?: BotState; software?: SoftwareView; methodsRefused?: string | null; login?: LoginHint | null; onDone: () => void }) {
  const router = useRouter();
  const { t } = useT();
  const uid = useId();
  const [d, setD] = useState<Draft>(() => toDraft(initial));
  const [err, setErr] = useState<FieldError>(null);
  const formRef = useRef<HTMLElement>(null);
  const set = (p: Partial<Draft>) => setD((x) => ({ ...x, ...p }));
  const f = (k: string) => `${uid}-${k}`;
  const fp: FP = { d, set, err, f };
  // an own certificate is issued for exactly the saved domains: after a change it is no longer renewed
  const domainsChanged = initial.cert === 'own' && clean(d.domains).map((x) => x.toLowerCase()).join(',') !== initial.domains.join(',');

  const save = async (password: string) => {
    const r = await send('/api/sites', 'POST', { action: 'save', isNew: false, site: toSite(d), password });
    if (!r.ok) {
      const field = typeof r.data.field === 'string' ? r.data.field : null;
      if (field && field !== 'isNew') { setErr({ field, message: r.error ?? '' }); return null; } // close the dialog, show it at the field
      return r.error;
    }
    setErr(null);
    router.refresh();
    onDone();
    return null;
  };
  // after a failed save: bring the first marked field (or its message) into view
  useEffect(() => {
    if (!err) return;
    const root = formRef.current;
    const el = root?.querySelector<HTMLElement>("[aria-invalid='true'], .error[role='alert']");
    if (!el) return;
    el.scrollIntoView({ block: 'center', behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth' });
    if (el.matches('input, select, textarea')) el.focus({ preventScroll: true });
  }, [err]);
  const known = ['enabled', ...SITE_FIELDS.filter((x) => x !== 'ingest')];
  const otherErr = err && !known.includes(err.field) && !err.field.startsWith('ingest') ? err : null;

  return (
    <section ref={formRef} className="card site-form" aria-labelledby={f('h')}>
      <div className="card-head">
        <h2 id={f('h')}>{t('sites.editTitle', { domain: initial.domains[0] })}</h2>
        <EnabledSwitch {...fp} />
      </div>

      <div className="form-grid">
        <IdField {...fp} isNew={false} />
        <UpstreamField {...fp} />
      </div>
      <DomainsField {...fp} />
      <LanOnlyField {...fp} />

      <div className="form-grid">
        <ProfileField {...fp} isNew={false} />
        <WafField {...fp} wafTrial={wafTrial} />
      </div>
      <div className="form-grid">
        <MaxBodyField {...fp} />
        <CertField {...fp} domainsChanged={domainsChanged} />
      </div>
      <div className="form-grid">
        <AuthPathsField {...fp} />
        <HiddenPathsField {...fp} />
      </div>
      <div className="form-grid">
        <HealthPathField {...fp} />
      </div>
      <AuthFailField {...fp} />
      <LoginField {...fp} login={login} />

      <HeadersIntro f={f} />
      <div className="form-grid">
        <FrameField {...fp} />
        <HeaderToggles {...fp} />
      </div>

      <MethodsField {...fp} refused={methodsRefused} />
      <WafSetsField {...fp} />
      <div className="form-grid">
        <WafTextArgsField {...fp} />
        <WafRawBodyField {...fp} />
      </div>
      <WafExceptionsField {...fp} />

      <BotIntro {...fp} botState={botState} />
      <div className="form-grid">
        <BotModeField {...fp} />
        <BotTtlField {...fp} />
      </div>
      <div className="form-grid">
        <BotSkipField {...fp} />
        <UaRulesField {...fp} />
      </div>

      <SpecialTable {...fp} />

      <IngestFields value={d.ingest} onChange={(v) => set({ ingest: v })} err={err} afterSave={!(initial.ingest && state?.ingest)} />
      {initial.ingest && state?.ingest ? <IngestFiles id={initial.id} state={state.ingest} legacyIngest={legacyIngest} /> : null}

      {software ? (
        <div className="vl-form">
          <h3>{t('vuln.title')}</h3>
          <p className="hint">{t('vuln.lead')} {t('vuln.limits')}</p>
          <SoftwareInfo v={software} inForm />
          <SoftwareUpload site={initial.id} upload={software.upload} />
        </div>
      ) : null}

      {otherErr ? <p className="error" role="alert">{otherErr.message}</p> : null}
      {err && !otherErr ? <p className="error small" role="status">{SHOWN.includes(err.field) ? t('sites.fixFields') : t('sites.fixField', { message: err.message })}</p> : null}
      <div className="site-save">
        <StepUpButton area="sites" label={t('sites.saveButton')} buttonClass="btn primary lg"
          title={t('sites.saveDialog', { id: d.id })} description={t('sites.saveDesc')}
          confirmLabel={t('ui.save')} onConfirm={save} />
        <button type="button" className="btn lg" onClick={onDone}>{t('ui.cancel')}</button>
      </div>
    </section>
  );
}
