'use client';
// Button and dialog that request a certificate for one site from Let's Encrypt (site list and edit view).
import { useState } from 'react';
import { useRouter } from 'next/navigation';
import { useT } from '@/lib/i18n/client';
import { StepUpButton, send } from './StepUp';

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
