'use client';
// Settings › System › Regular checks: new versions (kept by the control agent) and known vulnerabilities in the apps (kept
// here). One Save with the password (area "system"); only what changed is sent.
import { useId, useState } from 'react';
import { useRouter } from 'next/navigation';
import { useT } from '@/lib/i18n/client';
import { StepUpButton, send } from './StepUp';

/** updates = null: the agent does not answer or is older than this dashboard; wafAuto: the nightly firewall update needs the check */
export function ChecksSettings({ updates, vulns, wafAuto }: { updates: boolean | null; vulns: boolean; wafAuto: boolean }) {
  const { t } = useT();
  const router = useRouter();
  const uid = useId();
  const [on, setOn] = useState({ updates: updates ?? false, vulns });
  const [saved, setSaved] = useState(false);
  const was = { updates: updates ?? false, vulns };
  const changed = (['updates', 'vulns'] as const).filter((k) => on[k] !== was[k]);
  const save = async (password: string) => {
    for (const check of changed) {
      const r = await send('/api/checks', 'POST', { check, enabled: on[check], password });
      if (!r.ok) { router.refresh(); return r.error; }
    }
    setSaved(true);
    router.refresh();
    return null;
  };
  const row = (k: 'updates' | 'vulns', help: string, disabled = false) => (
    <label className="toggle-row" htmlFor={`${uid}-${k}`}>
      <input id={`${uid}-${k}`} type="checkbox" role="switch" className="switch" checked={on[k]} disabled={disabled} onChange={() => { setOn({ ...on, [k]: !on[k] }); setSaved(false); }} />
      <span className="perm-t"><span>{t(`checks.${k}`)}</span><span className="small faint">{help}</span></span>
    </label>
  );
  return (
    <section className="card" id="checks" aria-labelledby={`${uid}-h`}>
      <h3 id={`${uid}-h`}>{t('checks.title')}</h3>
      <p className="muted small" style={{ margin: 0 }}>{t('checks.lead')}</p>
      <div>
        {row('updates', updates === null ? t('checks.unavailable') : !on.updates && wafAuto ? t('checks.updatesWaf') : t('checks.updatesHelp'), updates === null)}
        {row('vulns', t('checks.vulnsHelp'))}
      </div>
      <div className="site-acts">
        <StepUpButton area="system" label={t('sys.save')} buttonClass="btn primary" disabled={!changed.length} title={t('checks.saveTitle')} description={t('checks.saveDesc')}
          confirmLabel={t('ui.save')} onConfirm={save} />
        {saved ? <span className="success" role="status">{t('sys.savedNow')}</span> : null}
      </div>
    </section>
  );
}
