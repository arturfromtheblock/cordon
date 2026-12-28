'use client';
// Settings › System › Log forwarding: receiver, transport, what is sent, state and test. Times and figures come formatted from
// the server (lib/forward-view.ts). Saving and testing ask for the password (area "system").
import { useId, useState } from 'react';
import { useRouter } from 'next/navigation';
import { useT } from '@/lib/i18n/client';
import type { ForwardKind, Transport } from '@/lib/forward';
import type { ForwardView } from '@/lib/forward-view';
import { StepUpButton, send } from './StepUp';

const TRANSPORTS: Transport[] = ['tls', 'tcp', 'udp'];
const PORT: Record<Transport, string> = { tls: '6514', tcp: '514', udp: '514' };
const KINDS: ForwardKind[] = ['bans', 'waf', 'signins', 'actions'];

export function ForwardSettings({ v }: { v: ForwardView }) {
  const { t } = useT();
  const router = useRouter();
  const uid = useId();
  const c = v.config;
  const [val, setVal] = useState({ enabled: c.enabled, host: c.host, port: String(c.port), transport: c.transport, kinds: c.kinds, ca: c.ca ?? '' });
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const set = (x: Partial<typeof val>) => { setVal((o) => ({ ...o, ...x })); setMsg(null); };
  const changed = val.enabled !== c.enabled || val.host.trim() !== c.host || val.port.trim() !== String(c.port) || val.transport !== c.transport
    || val.ca.trim() !== (c.ca ?? '').trim() || KINDS.some((k) => val.kinds[k] !== c.kinds[k]);

  // another transport brings its usual port along, unless a port of one's own is entered
  const transport = (x: Transport) => set({ transport: x, ...(val.port.trim() === PORT[val.transport] ? { port: PORT[x] } : {}) });

  async function save(password: string) {
    const r = await send('/api/forward', 'POST', { action: 'save', enabled: val.enabled, host: val.host.trim(), port: /^\d{1,5}$/.test(val.port.trim()) ? Number(val.port) : null,
      transport: val.transport, kinds: val.kinds, ca: val.ca, password });
    if (!r.ok) return r.error;
    setMsg({ ok: true, text: t('fwd.saved') });
    router.refresh();
    return null;
  }
  async function test(password: string) {
    setMsg(null);
    const r = await send('/api/forward', 'POST', { action: 'test', password });
    router.refresh();
    if (!r.ok) return r.error;
    setMsg({ ok: true, text: t(c.transport === 'udp' ? 'fwd.testUdp' : 'fwd.testOk') });
    return null;
  }

  return (
    <section className="card" id="log-forwarding" aria-labelledby={`${uid}-h`}>
      <div className="card-head"><h3 id={`${uid}-h`}>{t('fwd.title')}</h3><span className={`badge ${v.tone}`}>{v.state}</span></div>
      <p className="muted small" style={{ margin: 0 }}>{t('fwd.lead')} {t('fwd.privacy')}</p>
      {c.enabled ? (
        <dl className="fo-status">
          <div><dt>{t('fwd.host')}</dt><dd className="mono">{c.host}:{c.port}</dd></div>
          <div><dt>{t('fwd.lastOk')}</dt><dd>{v.lastOk}</dd></div>
          <div><dt>{t('fwd.backlog')}</dt><dd>{v.backlog}</dd></div>
          {v.error ? <div className="fo-err"><dt className="sr-only">{v.state}</dt><dd className="error" role="status">{v.error}</dd></div> : null}
        </dl>
      ) : null}
      <label className="toggle-row" htmlFor={`${uid}-on`}>
        <input id={`${uid}-on`} type="checkbox" role="switch" className="switch" checked={val.enabled} onChange={() => set({ enabled: !val.enabled })} />
        <span className="perm-t"><span>{t('fwd.enabled')}</span><span className="small faint">{t('fwd.enabledHelp')}</span></span>
      </label>
      <div className="form-grid">
        <div className="field">
          <label htmlFor={`${uid}-host`}>{t('fwd.host')}</label>
          <input id={`${uid}-host`} className="input sm mono" value={val.host} maxLength={253} placeholder="logs.example.com" autoComplete="off" spellCheck={false} onChange={(e) => set({ host: e.target.value })} />
          <span className="small faint">{t('fwd.hostHelp')}</span>
        </div>
        <div className="field">
          <label htmlFor={`${uid}-transport`}>{t('fwd.transport')}</label>
          <select id={`${uid}-transport`} className="input sm" value={val.transport} onChange={(e) => transport(e.target.value as Transport)}>
            {TRANSPORTS.map((x) => <option key={x} value={x}>{t(`fwd.transport.${x}`)}</option>)}
          </select>
          <span className="small faint">{t(`fwd.transportHelp.${val.transport}`)}</span>
        </div>
        <div className="field">
          <label htmlFor={`${uid}-port`}>{t('fwd.port')}</label>
          <input id={`${uid}-port`} className="input sm mono" value={val.port} maxLength={5} inputMode="numeric" autoComplete="off" onChange={(e) => set({ port: e.target.value })} />
          <span className="small faint">{t('fwd.portHelp')}</span>
        </div>
      </div>
      {val.transport === 'tls' ? (
        <div className="field">
          <label htmlFor={`${uid}-ca`}>{t('fwd.ca')}</label>
          <textarea id={`${uid}-ca`} className="input mono fwd-ca" rows={3} value={val.ca} maxLength={65536} placeholder="-----BEGIN CERTIFICATE-----" autoComplete="off" spellCheck={false} onChange={(e) => set({ ca: e.target.value })} />
          <span className="small faint">{t('fwd.caHelp')}</span>
        </div>
      ) : null}
      <fieldset className="site-sub">
        <div className="site-sub-h"><h3>{t('fwd.kinds')}</h3></div>
        <div className="ev-pick perms">
          {KINDS.map((k) => (
            <label key={k} className="toggle-row" htmlFor={`${uid}-${k}`}>
              <input id={`${uid}-${k}`} type="checkbox" role="switch" className="switch" checked={val.kinds[k]} onChange={() => set({ kinds: { ...val.kinds, [k]: !val.kinds[k] } })} />
              <span className="perm-t"><span>{t(`fwd.kind.${k}`)}</span><span className="small faint">{t(`fwd.kind.${k}Help`)}</span></span>
            </label>
          ))}
        </div>
      </fieldset>
      <div className="site-acts">
        <StepUpButton area="system" label={t('sys.save')} buttonClass="btn primary" disabled={!changed} title={t('fwd.saveTitle')}
          description={val.enabled ? t('fwd.saveOn', { host: val.host.trim() || '–' }) : t('fwd.saveOff')} confirmLabel={t('ui.save')} onConfirm={save} />
        {c.host ? <StepUpButton area="system" label={t('fwd.test')} buttonClass="btn" disabled={changed} title={t('fwd.test')}
          description={`${c.host}:${c.port} · ${t(`fwd.transport.${c.transport}`)}`} confirmLabel={t('fwd.test')} onConfirm={test} /> : null}
        {msg ? <span className={msg.ok ? 'success' : 'error'} role="status">{msg.text}</span> : c.host && changed ? <span className="hint">{t('fwd.testSave')}</span> : null}
      </div>
    </section>
  );
}
