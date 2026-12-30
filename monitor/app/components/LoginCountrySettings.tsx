'use client';
// Settings › Notifications › Sign-in from a new country: switch and what is known per site. Names and times come formatted
// from the server. Saving asks for the password (area "system").
import { useId, useState } from 'react';
import { useRouter } from 'next/navigation';
import { useT } from '@/lib/i18n/client';
import { StepUpButton, send } from './StepUp';

export interface LoginCountryView { enabled: boolean; channel: boolean; sites: { site: string; countries: string; learning: string | null }[] }

export function LoginCountrySettings({ v }: { v: LoginCountryView }) {
  const { t } = useT();
  const router = useRouter();
  const uid = useId();
  const [enabled, setEnabled] = useState(v.enabled);
  const [saved, setSaved] = useState(false);
  async function save(password: string) {
    const r = await send('/api/login-country', 'POST', { enabled, password });
    if (!r.ok) return r.error;
    setSaved(true);
    router.refresh();
    return null;
  }
  return (
    <section className="card" id="login-country" aria-labelledby={`${uid}-h`}>
      <div className="card-head"><h3 id={`${uid}-h`}>{t('login.countryTitle')}</h3><span className={`badge ${v.enabled ? 'ok' : 'neutral'}`}>{t(v.enabled ? 'login.stateOn' : 'login.stateOff')}</span></div>
      <p className="muted small" style={{ margin: 0 }}>{t('login.countryLead')}</p>
      <label className="toggle-row" htmlFor={`${uid}-on`}>
        <input id={`${uid}-on`} type="checkbox" role="switch" className="switch" checked={enabled} onChange={() => { setEnabled(!enabled); setSaved(false); }} />
        <span className="perm-t"><span>{t('login.enabled')}</span><span className="small faint">{t('login.enabledHelp')}</span></span>
      </label>
      {v.enabled ? (
        <div className="field">
          <span className="lbl">{t('login.known')}</span>
          {v.sites.length ? (
            <dl className="fo-status">
              {v.sites.map((s) => <div key={s.site}><dt>{s.site}</dt><dd>{s.countries}{s.learning ? <span className="faint"> · {s.learning}</span> : null}</dd></div>)}
            </dl>
          ) : <span className="muted small">{t('login.none')}</span>}
        </div>
      ) : null}
      {v.enabled && !v.channel ? <p className="note">{t('login.noChannel')}</p> : null}
      <div className="site-acts">
        <StepUpButton area="system" label={t('sys.save')} buttonClass="btn primary" disabled={enabled === v.enabled} title={t('login.saveTitle')}
          description={t(enabled ? 'login.saveOn' : 'login.saveOff')} confirmLabel={t('ui.save')} onConfirm={save} />
        {saved ? <span className="success" role="status">{t('sys.savedNow')}</span> : null}
      </div>
    </section>
  );
}
