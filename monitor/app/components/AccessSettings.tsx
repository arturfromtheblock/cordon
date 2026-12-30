'use client';
// Settings › Access (admins only): every way to reach the dashboard with its state, the dashboard's own domain and the device
// certificates. Everything comes ready from the server (lib/access-view.ts); changes go through /api/access.
import { useId, useState } from 'react';
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import type { AccessView } from '@/lib/access-view';
import { newDraft, toDashboardSite, toDraft, type Draft } from '@/lib/site-draft';
import { useT } from '@/lib/i18n/client';
import { DomainPasskey } from './DomainPasskey';
import { FieldErr, type FieldError } from './FormBits';
import { CopyField } from './IngestForm';
import { StepUpButton, send } from './StepUp';
import { CertField, LanOnlyField, WafField, type FP } from './site-form/fields';

type Tone = 'ok' | 'neutral' | 'warn';
const post = (action: string, extra: Record<string, unknown>) => send('/api/access', 'POST', { action, ...extra });

export function AccessSettings({ v, passkeys }: { v: AccessView; passkeys: number }) {
  const { t } = useT();
  return (
    <>
      <Ways v={v} />
      {v.error ? <p className="note bad" role="status">{v.error}</p> : <>
        <Domain key={v.dash?.id ?? 'new'} v={v} />
        {v.dash?.enabled ? (
          <section className="card" id="access-passkey" aria-labelledby="ac-pk-h">
            <h3 id="ac-pk-h">{t('access.key.title')}</h3>
            <DomainPasskey host={v.dash.domains[0]} count={passkeys} />
          </section>
        ) : null}
        <Devices v={v} />
      </>}
    </>
  );
}

function Way({ name, tone, state, children }: { name: string; tone: Tone; state: string; children: React.ReactNode }) {
  return (
    <div className="li access-way">
      <span className="access-head"><b>{name}</b><span className={`badge ${tone}`}>{state}</span></span>
      <span className="small muted">{children}</span>
    </div>
  );
}

function Ways({ v }: { v: AccessView }) {
  const { t } = useT();
  const on = t('access.on'), off = t('access.off'), dash = v.dash;
  return (
    <section className="card" aria-labelledby="ac-h">
      <h3 id="ac-h">{t('access.title')}</h3>
      <p className="muted" style={{ margin: 0 }}>{t('access.lead')}</p>
      <div className="list">
        {v.hosted ? <>
          <Way name={t('access.tunnel')} tone="ok" state={on}>{t('access.tunnelText')}
            <CopyField value={v.command ?? ''} label={t('access.tunnelCommand')} />
            <span className="access-sub">{t('access.tunnelOpen', { url: v.tunnelUrl ?? '' })}</span></Way>
          <Way name={t('access.vpn')} tone={v.tunnel ? 'neutral' : 'ok'} state={v.tunnel ? off : on}>
            {v.tunnel ? <>{t('access.vpnOff')} <Link href="/settings?tab=system">{t('access.toSystem')}</Link></> : t('access.vpnOn', { url: v.address })}</Way>
        </> : <>
          <Way name={t('access.lan')} tone="ok" state={on}>{t('access.lanText', { url: v.address })}</Way>
          <Way name={t('access.vpn')} tone="ok" state={t('access.sameAsLan')}>{t('access.vpnLan')}</Way>
        </>}
        <Way name={t('access.domain')} tone={dash?.enabled ? (v.live && !v.certMissing ? 'ok' : 'warn') : 'neutral'} state={dash?.enabled ? (v.live && !v.certMissing ? on : t('access.notReady')) : off}>
          {dash?.enabled ? t(dash.lanOnly ? 'access.domainLan' : 'access.domainOn', { url: `https://${dash.domains[0]}` }) : t('access.domainOff')}</Way>
        <Way name={t('access.device')} tone={dash?.enabled && dash.deviceCert ? 'ok' : 'neutral'} state={dash?.enabled && dash.deviceCert ? on : off}>{t('access.deviceText')}</Way>
      </div>
      <p className="card-foot">{t(v.hosted ? 'access.footHosted' : 'access.footLan')}</p>
    </section>
  );
}

function Domain({ v }: { v: AccessView }) {
  const router = useRouter();
  const { t } = useT();
  const uid = useId(), f = (k: string) => `${uid}-${k}`;
  const first = (): Draft => {
    if (v.dash) return toDraft(v.dash);
    let id = 'dashboard';
    for (let i = 2; v.ids.includes(id); i++) id = `dashboard-${i}`;
    return newDraft(id);
  };
  const [d, setD] = useState<Draft>(first);
  const [device, setDevice] = useState(v.dash?.deviceCert === true);
  const [err, setErr] = useState<FieldError>(null);
  const [saved, setSaved] = useState(false);
  const fp: FP = { d, set: (p) => { setSaved(false); setD((x) => ({ ...x, ...p })); }, err, f };
  const host = (d.domains[0] ?? '').trim().toLowerCase();
  const none = !v.devices.length;
  const save = async (password: string) => {
    setSaved(false);
    const r = await post('save', { isNew: !v.dash, site: toDashboardSite(d, device), password });
    if (!r.ok) {
      if (typeof r.data.field === 'string') { setErr({ field: r.data.field, message: r.error ?? '' }); return null; }
      return r.error;
    }
    setErr(null); setSaved(true); router.refresh();
    return null;
  };
  const del = async (password: string) => {
    const r = await post('delete', { password });
    if (!r.ok) return r.error;
    router.refresh();
    return null;
  };
  const shown = ['domains', 'cert', 'lanOnly', 'waf', 'deviceCert'];
  return (
    <section className="card" id="access-domain" aria-labelledby="ac-dom-h">
      <div className="card-head"><h3 id="ac-dom-h">{t('access.domain')}</h3>
        {v.dash ? (
          <label className="toggle-row site-enable" htmlFor={f('en')}>
            <input id={f('en')} type="checkbox" role="switch" className="switch" checked={d.enabled} onChange={() => fp.set({ enabled: !d.enabled })} />
            <span className="perm-t"><span>{t('access.switch')}</span></span>
          </label>
        ) : null}</div>
      <p className="muted" style={{ margin: 0 }}>{t('access.domainLead')}</p>
      {v.certMissing ? <p className="note" role="status"><span>{t('access.certMissing')} <Link href="/sites">{t('nav.sites')}</Link></span></p> : null}
      <div className="form-grid">
        <div className="field">
          <label htmlFor={f('host')}>{t('access.host')}</label>
          <input id={f('host')} className="input mono" value={d.domains[0] ?? ''} maxLength={253} placeholder="cordon.example.com" autoComplete="off" autoCapitalize="off" spellCheck={false}
            aria-invalid={err?.field === 'domains' || undefined} aria-describedby={f('host-h')} onChange={(e) => fp.set({ domains: [e.target.value] })} />
          <span id={f('host-h')} className="small faint">{t('access.hostHelp')}</span>
          {v.dash && host !== v.dash.domains[0] ? <span className="note small" role="status">{t('access.hostChange')}</span> : null}
          <FieldErr err={err} field="domains" />
        </div>
        <CertField {...fp} domainsChanged={!!v.dash && v.dash.cert === 'own' && host !== v.dash.domains[0]} />
      </div>
      {d.cert === 'own' && v.acmeReady === false ? <p className="note small" role="status">{t('wizard.note.certAcme')}</p> : null}
      <LanOnlyField {...fp} />
      <div className="field">
        <label className="toggle-row" htmlFor={f('dev')} style={{ borderTop: 0, padding: 0 }}>
          <input id={f('dev')} type="checkbox" role="switch" className="switch" checked={device} disabled={none && !device} aria-describedby={f('dev-h')} onChange={() => { setSaved(false); setDevice((x) => !x); }} />
          <span className="perm-t"><span>{t('access.requireDevice')}</span><span id={f('dev-h')} className="small faint">{t(none ? 'access.requireNone' : 'access.requireHelp')}</span></span>
        </label>
        <FieldErr err={err} field="deviceCert" />
      </div>
      {v.dash ? <WafField {...fp} wafTrial={false} /> : null}
      {err && !shown.includes(err.field) ? <p className="error" role="alert">{err.message}</p> : null}
      <div className="site-acts">
        <StepUpButton label={v.dash ? t('ui.save') : t('access.add')} buttonClass="btn primary" disabled={!host} title={v.dash ? t('access.saveTitle') : t('access.addTitle')}
          description={t(v.via ? 'access.saveDescVia' : 'access.saveDesc')} confirmLabel={v.dash ? t('ui.save') : t('access.addConfirm')} onConfirm={save} />
        {v.dash ? <StepUpButton label={t('access.delete')} buttonClass="btn danger" title={t('access.deleteTitle')} description={t('access.deleteDesc')} confirmLabel={t('access.deleteConfirm')} variant="danger" onConfirm={del} /> : null}
        {saved ? <span className="success small" role="status">{t('access.saved')}</span> : null}
      </div>
    </section>
  );
}

function Devices({ v }: { v: AccessView }) {
  const router = useRouter();
  const { t } = useT();
  const uid = useId();
  const [name, setName] = useState('');
  const [made, setMade] = useState<{ name: string; p12: string; password: string } | null>(null);
  const asks = v.dash?.enabled === true && v.dash.deviceCert === true;
  const add = async (password: string) => {
    const r = await post('deviceAdd', { name, password });
    if (!r.ok) return r.error;
    const m = { name: String(r.data.name), p12: String(r.data.p12), password: String(r.data.password) };
    setMade(m); setName(''); router.refresh();
    return null;
  };
  const remove = (serial: string) => async (password: string) => {
    const r = await post('deviceRemove', { serial, password });
    if (!r.ok) return r.error;
    router.refresh();
    return null;
  };
  function saveFile() {
    if (!made) return;
    const bytes = Uint8Array.from(atob(made.p12), (c) => c.charCodeAt(0));
    const url = URL.createObjectURL(new Blob([bytes], { type: 'application/x-pkcs12' }));
    const a = document.createElement('a');
    a.href = url; a.download = `cordon-${made.name.normalize('NFKD').replace(/[^A-Za-z0-9]+/g, '-').replace(/^-|-$/g, '').toLowerCase() || 'device'}.p12`;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 10000);
  }
  return (
    <section className="card" id="access-devices" aria-labelledby="ac-dev-h">
      <h3 id="ac-dev-h">{t('access.devices')}</h3>
      <p className="muted" style={{ margin: 0 }}>{t('access.devicesLead')}</p>
      {v.devices.length ? (
        <div className="list">
          {v.devices.map((d) => (
            <div key={d.serial} className="li access-dev">
              <span className="grow"><span className="ellipsis">{d.name}</span><span className={`small ${d.expired ? 'c-bad' : 'faint'}`}>{d.line}</span></span>
              <StepUpButton label={t('ui.remove')} buttonClass="btn sm danger" title={t('access.device.removeTitle', { name: d.name })}
                description={t(asks && v.devices.length === 1 ? 'access.device.removeLast' : 'access.device.removeDesc')} confirmLabel={t('ui.remove')} variant="danger" onConfirm={remove(d.serial)} />
            </div>
          ))}
        </div>
      ) : <p className="empty">{t('access.device.none')}</p>}
      {made ? (
        <div className="note access-made" role="status">
          <b>{t('access.device.made', { name: made.name })}</b>
          <ol>
            <li>{t('access.device.step.file')} <button type="button" className="btn sm" onClick={saveFile}>{t('access.device.download')}</button></li>
            <li>{t('access.device.step.password')} <CopyField value={made.password} label={t('access.device.password')} /></li>
            <li>{t('access.device.step.install')}</li>
          </ol>
          <span className="small muted">{t('access.device.once')}</span>
          <div><button type="button" className="btn sm" onClick={() => setMade(null)}>{t('access.device.done')}</button></div>
        </div>
      ) : (
        <div className="toolbar">
          <div className="field" style={{ flex: '1 1 220px' }}><label htmlFor={`${uid}-n`}>{t('access.device.name')}</label>
            <input id={`${uid}-n`} className="input sm" maxLength={60} placeholder={t('access.device.namePlaceholder')} value={name} onChange={(e) => setName(e.target.value)} /></div>
          <StepUpButton label={t('access.device.add')} buttonClass="btn" disabled={!name.trim()} title={t('access.device.addTitle')} description={t('access.device.addDesc')} confirmLabel={t('access.device.addConfirm')} onConfirm={add} />
        </div>
      )}
    </section>
  );
}
