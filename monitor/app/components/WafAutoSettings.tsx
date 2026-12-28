'use client';
// Settings › System › Nightly firewall update: switch, hour, last result. Times come formatted from the server
// (lib/waf-auto.ts). Saving asks for the password (area "system").
import { useId, useState } from 'react';
import { useRouter } from 'next/navigation';
import { useT } from '@/lib/i18n/client';
import type { WafAutoView } from '@/lib/waf-auto';
import { StepUpButton, send } from './StepUp';

const HOURS = Array.from({ length: 24 }, (_, h) => h);

/** v = null: the agent does not answer or is older than this dashboard */
export function WafAutoSettings({ v }: { v: WafAutoView | null }) {
  const { t } = useT();
  const router = useRouter();
  const uid = useId();
  const [enabled, setEnabled] = useState(v?.enabled ?? false);
  const [hour, setHour] = useState(v?.hour ?? 4);
  const [saved, setSaved] = useState(false);
  const changed = !!v && (enabled !== v.enabled || hour !== v.hour);

  async function save(password: string) {
    const r = await send('/api/waf-auto', 'POST', { enabled, hour, password });
    if (!r.ok) return r.error;
    setSaved(true);
    router.refresh();
    return null;
  }

  return (
    <section className="card" id="firewall-update" aria-labelledby={`${uid}-h`}>
      <div className="card-head"><h3 id={`${uid}-h`}>{t('waf.title')}</h3>{v ? <span className={`badge ${v.enabled ? 'ok' : 'neutral'}`}>{v.state}</span> : null}</div>
      <p className="muted small" style={{ margin: 0 }}>{t('waf.lead')}</p>
      {!v ? <p className="note">{t('waf.unavailable')}</p> : (
        <>
          <label className="toggle-row" htmlFor={`${uid}-on`}>
            <input id={`${uid}-on`} type="checkbox" role="switch" className="switch" checked={enabled} onChange={() => { setEnabled(!enabled); setSaved(false); }} />
            <span className="perm-t"><span>{t('waf.enabled')}</span><span className="small faint">{t('waf.enabledHelp')}</span></span>
          </label>
          <div className="field">
            <label htmlFor={`${uid}-hour`}>{t('waf.hour')}</label>
            <div className="site-acts">
              <select id={`${uid}-hour`} className="input sm fo-mode" value={hour} disabled={!enabled} onChange={(e) => { setHour(Number(e.target.value)); setSaved(false); }}>
                {HOURS.map((h) => <option key={h} value={h}>{`${String(h).padStart(2, '0')}:00`}</option>)}
              </select>
            </div>
            <span className="small faint">{t('waf.hourHelp')}</span>
          </div>
          {v.last ? <p className={v.failed ? 'note bad' : 'muted small'} style={{ margin: 0 }}>{v.last}</p> : null}
          <div className="site-acts">
            <StepUpButton area="system" label={t('sys.save')} buttonClass="btn primary" disabled={!changed} title={t('waf.saveTitle')}
              description={t(enabled ? 'waf.saveOn' : 'waf.saveOff')} confirmLabel={t('ui.save')} onConfirm={save} />
            {saved ? <span className="success" role="status">{t('sys.savedNow')}</span> : null}
          </div>
        </>
      )}
    </section>
  );
}
