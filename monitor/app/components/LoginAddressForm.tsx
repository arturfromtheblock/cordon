'use client';
// A login address of the app sign-in: a short form of its own, because such a site has no target and few settings. Used
// in Settings › App sign-in and, for an existing one, on the Sites page. Saved like every site (/api/sites).
import { useId, useState } from 'react';
import { useRouter } from 'next/navigation';
import type { Site } from '@/lib/sites';
import { newLoginDraft, toDraft, toLoginSite, type Draft } from '@/lib/site-draft';
import { coversOf } from '@/lib/site-login';
import { useT } from '@/lib/i18n/client';
import { StepUpButton, send } from './StepUp';
import { FieldErr, type FieldError } from './FormBits';
import { CertField, EnabledSwitch, LanOnlyField, WafField, type FP } from './site-form/fields';

/** initial: the address to change, null = a new one. ids: the ids in use. */
export function LoginAddressForm({ initial, ids, acmeReady, wafTrial = false, onDone }: { initial: Site | null; ids: string[]; acmeReady: boolean | null; wafTrial?: boolean; onDone: () => void }) {
  const router = useRouter();
  const { t } = useT();
  const uid = useId();
  const [d, setD] = useState<Draft>(() => (initial ? toDraft(initial) : newLoginDraft(ids)));
  const [err, setErr] = useState<FieldError>(null);
  const f = (k: string) => `${uid}-${k}`;
  const fp: FP = { d, set: (p) => setD((x) => ({ ...x, ...p })), err, f };
  const host = (d.domains[0] ?? '').trim().toLowerCase();
  const covers = coversOf(host);
  const save = async (password: string) => {
    const r = await send('/api/sites', 'POST', { action: 'save', isNew: !initial, site: toLoginSite(d), password });
    if (!r.ok) {
      const field = typeof r.data.field === 'string' ? r.data.field : null;
      if (field) { setErr({ field, message: r.error ?? '' }); return null; }
      return r.error;
    }
    setErr(null);
    router.refresh();
    onDone();
    return null;
  };
  const shown = ['domains', 'cert', 'lanOnly', 'waf'];
  return (
    <div className="al-form" role="group" aria-labelledby={f('h')}>
      <div className="card-head">
        <h4 id={f('h')}>{initial ? t('sites.editTitle', { domain: initial.domains[0] }) : t('appLogin.addAddress')}</h4>
        {initial ? <EnabledSwitch {...fp} /> : null}
      </div>
      <div className="form-grid">
        <div className="field">
          <label htmlFor={f('host')}>{t('appLogin.address')}</label>
          <input id={f('host')} className="input mono" value={d.domains[0] ?? ''} maxLength={253} placeholder="login.example.com" autoComplete="off" autoCapitalize="off" spellCheck={false}
            aria-invalid={err?.field === 'domains' || undefined} aria-describedby={f('host-h')} onChange={(e) => fp.set({ domains: [e.target.value] })} />
          <span id={f('host-h')} className="small faint">{covers ? t('appLogin.covers', { domain: covers }) : t('appLogin.addressHelp')}</span>
          <FieldErr err={err} field="domains" />
        </div>
        <CertField {...fp} domainsChanged={!!initial && initial.cert === 'own' && host !== initial.domains[0]} />
      </div>
      {d.cert === 'own' && acmeReady === false ? <p className="note small" role="status">{t('wizard.note.certAcme')}</p> : null}
      <LanOnlyField {...fp} />
      {initial ? <WafField {...fp} wafTrial={wafTrial} /> : null}
      {err && !shown.includes(err.field) ? <p className="error" role="alert">{err.message}</p> : null}
      <div className="site-acts">
        <StepUpButton area="sites" label={initial ? t('sites.saveButton') : t('appLogin.addAddressButton')} buttonClass="btn primary" disabled={!host}
          title={initial ? t('sites.saveDialog', { id: d.id }) : t('appLogin.addAddress')} description={t('appLogin.addressSaveDesc')} confirmLabel={t('ui.save')} onConfirm={save} />
        <button type="button" className="btn" onClick={onDone}>{t('ui.cancel')}</button>
      </div>
    </div>
  );
}
