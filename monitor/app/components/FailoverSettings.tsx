'use client';
// Settings › System › DNS failover: values, the deSEC token (write-only), the mode and the status. Times come formatted
// from the server (lib/failover-view.ts). Saving and the mode ask for the password (area "system"); "Check now" does not.
import { useId, useState } from 'react';
import { useRouter } from 'next/navigation';
import { useT } from '@/lib/i18n/client';
import type { FailoverMode } from '@/lib/failover';
import type { FailoverView } from '@/lib/failover-view';
import { StepUpButton, send } from './StepUp';

const MODES: FailoverMode[] = ['auto', 'main', 'failover'];
const MODE_KEY = { auto: 'fo.mode.auto', main: 'fo.mode.main', failover: 'fo.mode.failover' } as const;

export function FailoverSettings({ v }: { v: FailoverView }) {
  const { t } = useT();
  const router = useRouter();
  const uid = useId();
  const c = v.config;
  const [val, setVal] = useState({ enabled: c.enabled, mainIp: c.mainIp, failoverIp: c.failoverIp, domain: c.domain, subname: c.subname || 'edge', token: '' });
  const [mode, setMode] = useState<FailoverMode>(c.mode);
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const [busy, setBusy] = useState(false);
  type K = 'mainIp' | 'failoverIp' | 'domain' | 'subname' | 'token';
  const set = (k: K, x: string) => { setVal((o) => ({ ...o, [k]: x })); setMsg(null); };
  const changed = val.enabled !== c.enabled || val.mainIp.trim() !== c.mainIp || val.failoverIp.trim() !== c.failoverIp
    || val.domain.trim() !== c.domain || val.subname.trim() !== c.subname || val.token.trim() !== '';

  async function save(password: string) {
    const r = await send('/api/failover', 'POST', {
      action: 'save', enabled: val.enabled, mode: c.mode, mainIp: val.mainIp.trim(), failoverIp: val.failoverIp.trim(),
      domain: val.domain.trim(), subname: val.subname.trim(), ...(val.token.trim() ? { token: val.token.trim() } : {}), password,
    });
    if (!r.ok) return r.error;
    setVal((o) => ({ ...o, token: '' }));
    setMsg({ ok: true, text: t('fo.saved') });
    router.refresh();
    return null;
  }
  async function saveMode(password: string) {
    const r = await send('/api/failover', 'POST', { action: 'mode', mode, password });
    if (!r.ok) return r.error;
    setMsg({ ok: true, text: t('fo.saved') });
    router.refresh();
    return null;
  }
  async function check() {
    setBusy(true); setMsg(null);
    const r = await send('/api/failover', 'POST', { action: 'check' });
    setBusy(false);
    setMsg(r.ok ? { ok: true, text: t('fo.checked') } : { ok: false, text: r.error ?? '' });
    router.refresh();
  }

  const s = v.status;
  const field = (k: Exclude<K, 'token'>, label: string, help: string, ph: string, mono = true) => (
    <div className="field">
      <label htmlFor={`${uid}-${k}`}>{label}</label>
      <input id={`${uid}-${k}`} className={`input sm${mono ? ' mono' : ''}`} value={val[k]} maxLength={253} placeholder={ph}
        autoComplete="off" spellCheck={false} onChange={(e) => set(k, e.target.value)} />
      <span className="small faint">{help}</span>
    </div>
  );
  return (
    <section className="card" id="dns-failover" aria-labelledby={`${uid}-h`}>
      <div className="card-head"><h3 id={`${uid}-h`}>{t('fo.title')}</h3><span className={`badge ${s.tone}`}>{s.line}</span></div>
      <p className="muted small" style={{ margin: 0 }}>{t('fo.lead')}</p>

      {c.enabled ? (
        <dl className="fo-status" aria-label={t('fo.status.title')}>
          <div><dt>{t('fo.status.record')}</dt><dd>{s.line}{s.dnsIp ? <span className="mono faint"> · {s.dnsIp}</span> : null}</dd></div>
          <div><dt>{t('fo.status.lastCheck')}</dt><dd>{s.lastCheck}{s.streak ? <span className="faint"> · {s.streak}</span> : null}</dd></div>
          <div><dt>{t('fo.status.lastSwitch')}</dt><dd>{s.lastSwitch ?? t('fo.status.never')}</dd></div>
          {s.error ? <div className="fo-err"><dt className="sr-only">{t('fo.status.title')}</dt><dd className="error" role="status">{s.error}</dd></div> : null}
        </dl>
      ) : null}

      <label className="toggle-row" htmlFor={`${uid}-on`}>
        <input id={`${uid}-on`} type="checkbox" role="switch" className="switch" checked={val.enabled}
          onChange={() => { setVal((o) => ({ ...o, enabled: !o.enabled })); setMsg(null); }} />
        <span className="perm-t"><span>{t('fo.enabled')}</span><span className="small faint">{t('fo.enabledHelp')}</span></span>
      </label>
      <div className="form-grid">
        {field('mainIp', t('fo.mainIp'), t('fo.ipHelp'), '203.0.113.10')}
        {field('failoverIp', t('fo.failoverIp'), t('fo.ipHelp'), '198.51.100.20')}
        {field('domain', t('fo.domain'), t('fo.domainHelp'), 'acme.example.com')}
        {field('subname', t('fo.subname'), val.domain.trim() && val.subname.trim() ? `${t('fo.subnameHelp')} ${t('fo.record', { name: `${val.subname.trim()}.${val.domain.trim()}` })}` : t('fo.subnameHelp'), 'edge')}
        <div className="field">
          <label htmlFor={`${uid}-token`}>{t('fo.token')}</label>
          <input id={`${uid}-token`} className="input sm mono" type="password" value={val.token} maxLength={128}
            placeholder={v.hasToken ? t('fo.tokenSet') : ''} autoComplete="new-password" spellCheck={false}
            disabled={!v.secretOk} onChange={(e) => set('token', e.target.value)} />
          <span className="small faint">{v.secretOk ? t('fo.tokenHelp') : t('fo.noSecret')}</span>
        </div>
      </div>
      <div className="site-acts">
        <StepUpButton area="system" label={t('sys.save')} buttonClass="btn primary" disabled={!changed} title={t('fo.saveTitle')}
          description={t('fo.saveDesc')} confirmLabel={t('ui.save')} onConfirm={save} />
        {c.enabled ? <button type="button" className="btn" disabled={busy} onClick={check}>{t('fo.check')}</button> : null}
        {msg ? <span className={msg.ok ? 'success' : 'error'} role="status">{msg.text}</span> : null}
      </div>

      {c.enabled ? (
        <div className="field">
          <label htmlFor={`${uid}-mode`}>{t('fo.mode')}</label>
          <div className="site-acts">
            <select id={`${uid}-mode`} className="input sm fo-mode" value={mode} onChange={(e) => { setMode(e.target.value as FailoverMode); setMsg(null); }}>
              {MODES.map((m) => <option key={m} value={m}>{t(MODE_KEY[m])}</option>)}
            </select>
            <StepUpButton area="system" label={t('ui.save')} buttonClass="btn" disabled={mode === c.mode} title={t('fo.modeTitle')}
              description={t('fo.modeDesc')} confirmLabel={t('ui.save')} onConfirm={saveMode} />
          </div>
          <span className="small faint">{t('fo.modeHelp')}</span>
        </div>
      ) : null}
    </section>
  );
}
