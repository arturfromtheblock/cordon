'use client';
// Settings › System (admin): values of the stack that only the host can apply (network, firewall defaults, time zone,
// deSEC token) are saved as pending and applied with `sudo ./setup.sh --apply`; certificate settings and the monitor
// settings apply at once. Every save asks for the password. The deSEC token is write-only: only "set"/"not set".
import { Fragment, useId, useState } from 'react';
import { useRouter } from 'next/navigation';
import type { StackKey } from '@/lib/sites';
import { stackKeyFits } from '@/lib/stack-mode';
import type { AcmeReport, StackReport, StackValue } from '@/lib/sites-client';
import { DNS_IDS, DNS_PROVIDERS, isDnsId, type DnsId } from '@/lib/dns-providers';
import { useT } from '@/lib/i18n/client';
import type { TKey } from '@/lib/i18n';
import { Seg } from './Seg';
import { StepUpButton, send } from './StepUp';
import { FieldErr, type FieldError } from './FormBits';
import { ISO_COUNTRIES } from '@/lib/iso-countries';
import { countryName } from '@/lib/country';
import type { LogFile, LogPolicy } from '@/lib/logs';
import { CopyField, TokenInput } from './IngestForm';
import { DnsAccess, DnsStored, useDnsDraft } from './DnsAccess';

export interface MonitorView {
  keepRequestsDays: number; keepEventsDays: number; homeCountry: string | null;
  /** own public addresses (main and failover line …), dashboard only */
  ownAddresses: string[];
  defaults: { keepRequestsDays: number; keepEventsDays: number; homeCountry: string | null };
  /** which values are saved in the dashboard (the others are the .env defaults) */
  stored: { keepRequestsDays: boolean; keepEventsDays: boolean; homeCountry: boolean; ownAddresses: boolean };
  /** the country "Automatic" resolves to now (lib/worldmap homeCountry without a setting); null = none yet */
  homeAuto: string | null;
}
export interface LogsView { policy: LogPolicy; stored: boolean; files: LogFile[] | null }
interface Props { stack: StackReport | null; stackError: string | null; acme: AcmeReport | null; acmeError: string | null; monitor: MonitorView; logs: LogsView }

type Kind = { type: 'text'; placeholder?: string; mono?: boolean } | { type: 'choice'; options: { v: string; label: TKey | null }[] } | { type: 'secret' };
const TEXT = (placeholder?: string): Kind => ({ type: 'text', placeholder, mono: true });
const KIND: Record<StackKey, Kind> = {
  CORDON_IP: TEXT('192.0.2.11'), LAN_PARENT: TEXT('eth0'), LAN_SUBNET: TEXT('192.0.2.0/24'), LAN_GATEWAY: TEXT('192.0.2.1'),
  LAN_DNS_1: TEXT('192.0.2.1'), LAN_DNS_2: TEXT(''),
  MONITOR_IP: TEXT('192.0.2.60'), MONITOR_PARENT: TEXT('eth0'), MONITOR_SUBNET: TEXT('192.0.2.0/24'), MONITOR_GATEWAY: TEXT('192.0.2.1'),
  MONITOR_HOSTNAME: TEXT('edge.example.com'),
  MONITOR_BIND: TEXT('127.0.0.1'), MONITOR_PORT: TEXT('8080'), MONITOR_HTTPS_PORT: TEXT('8443'),
  MODSEC_RULE_ENGINE: { type: 'choice', options: [{ v: 'On', label: 'sys.engine.on' }, { v: 'DetectionOnly', label: 'sys.engine.detect' }] },
  MODSEC_PARANOIA: { type: 'choice', options: ['1', '2', '3', '4'].map((v) => ({ v, label: null })) },
  MODSEC_ANOMALY_INBOUND: TEXT('5'), MODSEC_ANOMALY_OUTBOUND: TEXT('4'),
  F2B_IGNORE_IP: TEXT('127.0.0.1/8 ::1 192.0.2.0/24'), LOCAL_NETS: TEXT('100.64.0.0/10'),
  GEO_FAIL_OPEN: { type: 'choice', options: [{ v: '1', label: 'sys.geoOpen.yes' }, { v: '0', label: 'sys.geoOpen.no' }] },
  TZ: TEXT('Europe/Berlin'),
  DESEC_TOKEN: { type: 'secret' },
  COMPOSE_PROFILES: { type: 'choice', options: [] }, // no field: Settings › App sign-in
};
// LOCAL_NETS has no field: the table of local networks (LocalNetsSettings) stands in its place
const SECTIONS: { key: string; title: TKey; lead: TKey; hostedLead?: TKey; groups: { title?: TKey; keys: StackKey[] }[] }[] = [
  { key: 'network', title: 'sys.network', lead: 'sys.networkLead', hostedLead: 'sys.networkLead.hosted', groups: [
    { title: 'sys.edge', keys: ['CORDON_IP', 'LAN_PARENT', 'LAN_SUBNET', 'LAN_GATEWAY', 'LAN_DNS_1', 'LAN_DNS_2'] },
    { title: 'sys.dashboard', keys: ['MONITOR_IP', 'MONITOR_PARENT', 'MONITOR_SUBNET', 'MONITOR_GATEWAY', 'MONITOR_BIND', 'MONITOR_PORT', 'MONITOR_HTTPS_PORT', 'MONITOR_HOSTNAME'] },
  ] },
  { key: 'firewall', title: 'sys.firewall', lead: 'sys.firewallLead', groups: [
    { keys: ['MODSEC_RULE_ENGINE', 'MODSEC_PARANOIA', 'MODSEC_ANOMALY_INBOUND', 'MODSEC_ANOMALY_OUTBOUND', 'F2B_IGNORE_IP', 'GEO_FAIL_OPEN'] },
  ] },
  { key: 'time', title: 'sys.time', lead: 'sys.timeLead', groups: [{ keys: ['TZ'] }] },
];

/** dictionary key of a stack setting's name */
const KEY_LABEL: Record<StackKey, TKey> = {
  CORDON_IP: 'sys.key.edgeIp', LAN_PARENT: 'sys.key.lanParent', LAN_SUBNET: 'sys.key.lanSubnet', LAN_GATEWAY: 'sys.key.lanGateway',
  LAN_DNS_1: 'sys.key.lanDnsOne', LAN_DNS_2: 'sys.key.lanDnsTwo', MONITOR_IP: 'sys.key.monitorIp', MONITOR_PARENT: 'sys.key.monitorParent',
  MONITOR_SUBNET: 'sys.key.monitorSubnet', MONITOR_GATEWAY: 'sys.key.monitorGateway', MONITOR_HOSTNAME: 'sys.key.monitorHostname',
  MONITOR_BIND: 'sys.key.monitorBind', MONITOR_PORT: 'sys.key.monitorPort', MONITOR_HTTPS_PORT: 'sys.key.monitorHttpsPort',
  MODSEC_RULE_ENGINE: 'sys.key.modsecRuleEngine', MODSEC_PARANOIA: 'sys.key.modsecParanoia', MODSEC_ANOMALY_INBOUND: 'sys.key.modsecAnomalyInbound',
  MODSEC_ANOMALY_OUTBOUND: 'sys.key.modsecAnomalyOutbound', F2B_IGNORE_IP: 'sys.key.failbanIgnore', GEO_FAIL_OPEN: 'sys.key.geoFailOpen', LOCAL_NETS: 'sys.key.localNets',
  TZ: 'sys.key.tz', DESEC_TOKEN: 'sys.key.desecToken', COMPOSE_PROFILES: 'appLogin.title',
};
export const keyLabel = (k: StackKey) => KEY_LABEL[k];
/** settings with a line of explanation under the field */
const KEY_HELP: Partial<Record<StackKey, TKey>> = { MONITOR_HOSTNAME: 'sys.help.monitorHostname', MODSEC_PARANOIA: 'sys.help.modsecParanoia',
  MONITOR_BIND: 'sys.help.monitorBind', MONITOR_HTTPS_PORT: 'sys.help.monitorHttpsPort' };
const str = (v: StackValue | undefined): string | null => (typeof v === 'string' ? v : null);
const isSet = (v: StackValue | undefined) => !!v && typeof v === 'object' && v.set;

function useSave() {
  const router = useRouter();
  const [err, setErr] = useState<FieldError>(null);
  const [ok, setOk] = useState<string | null>(null);
  /** several bodies are sent one after the other and stop at the first that is refused */
  const post = async (body: Record<string, unknown> | Record<string, unknown>[], success: string) => {
    for (const b of Array.isArray(body) ? body : [body]) {
      const r = await send('/api/system', 'POST', b);
      if (r.ok) continue;
      const field = typeof r.data.field === 'string' ? r.data.field : null;
      if (field) { setErr({ field, message: r.error ?? '' }); setOk(null); return null; }
      return r.error;
    }
    setErr(null); setOk(success);
    router.refresh();
    return null;
  };
  return { err, ok, post, clear: () => { setErr(null); setOk(null); } };
}

export function Banner({ pending }: { pending: StackKey[] }) {
  const router = useRouter();
  const { t } = useT();
  const discard = async (password: string) => {
    const r = await send('/api/system', 'POST', { action: 'stackDiscard', password });
    if (!r.ok) return r.error;
    router.refresh();
    return null;
  };
  return (
    <section className="card callout sys-banner" role="status" aria-labelledby="sys-pending-h">
      <h2 id="sys-pending-h">{t('sys.pendingTitle')}</h2>
      <p>{t('sys.pendingText', { keys: pending.map((k) => t(keyLabel(k))).join(', ') })}</p>
      <CopyField value="sudo ./setup.sh --apply" label={t('sys.applyCommand')} />
      <div>
        <StepUpButton area="system" label={t('sys.discard')} buttonClass="btn sm" title={t('sys.discardTitle')} description={t('sys.discardDesc')}
          confirmLabel={t('sys.discard')} variant="danger" onConfirm={discard} />
      </div>
    </section>
  );
}

function StackSection({ sec, stack }: { sec: (typeof SECTIONS)[number]; stack: StackReport }) {
  const { t } = useT();
  const uid = useId();
  // LAN addresses or published ports: only the settings this kind of installation has
  const groups = sec.groups.map((g) => ({ ...g, keys: g.keys.filter((k) => stackKeyFits(k, !!stack.hosted)) }));
  const keys = groups.flatMap((g) => g.keys);
  // one shared macvlan network: the dashboard's interface, subnet and gateway are the edge's (shown, not edited)
  const follows = new Set<StackKey>(stack.sharedNetwork ? ['MONITOR_PARENT', 'MONITOR_SUBNET', 'MONITOR_GATEWAY'] : []);
  const effective = (k: StackKey) => str(stack.pending[k]) ?? str(stack.current[k]) ?? '';
  const [draft, setDraft] = useState<Record<string, string>>(() => Object.fromEntries(keys.map((k) => [k, effective(k)])));
  const s = useSave();
  const changed: Record<string, string | null> = {};
  for (const k of keys) {
    if (follows.has(k) || draft[k] === effective(k)) continue;
    // back to the value in effect: drop the pending one instead of saving the same value again
    changed[k] = Object.hasOwn(stack.pending, k) && draft[k] === (str(stack.current[k]) ?? '') ? null : draft[k];
  }
  const n = Object.keys(changed).length;
  const save = (password: string) => s.post({ action: 'stack', values: changed, password }, t('sys.savedPending'));
  return (
    <section className="card" aria-labelledby={`${uid}-h`}>
      <div className="card-head"><h3 id={`${uid}-h`}>{t(sec.title)}</h3><span className="faint small">{t('sys.onHost')}</span></div>
      <p className="muted small">{t(stack.hosted && sec.hostedLead ? sec.hostedLead : sec.lead)}</p>
      {groups.map((g, gi) => (
        <div key={gi} className="sys-group">
          {g.title ? <h4 className="sub-h">{t(g.title)}</h4> : null}
          <div className="form-grid">
            {g.keys.map((k) => {
              const kind = KIND[k];
              const cur = str(stack.current[k]);
              const pend = Object.hasOwn(stack.pending, k) ? str(stack.pending[k]) : null;
              const set = (v: string) => { setDraft((d) => ({ ...d, [k]: v })); s.clear(); };
              return (
                <div key={k} className="field">
                  {kind.type === 'choice'
                    ? <span id={`${uid}-${k}-l`}>{t(keyLabel(k))}</span>
                    : <label htmlFor={`${uid}-${k}`} id={`${uid}-${k}-l`}>{t(keyLabel(k))}</label>}
                  {kind.type === 'choice' ? (
                    <Seg size="sm" label={t(keyLabel(k))} items={kind.options.map((o) => ({ key: o.v, label: o.label ? t(o.label) : o.v, current: draft[k] === o.v, onClick: () => set(o.v) }))} />
                  ) : (
                    <input id={`${uid}-${k}`} className={`input sm${kind.type === 'text' && kind.mono ? ' mono' : ''}`} value={follows.has(k) ? effective(k) : draft[k]} maxLength={1500}
                      placeholder={kind.type === 'text' ? kind.placeholder : undefined} autoComplete="off" spellCheck={false} autoCapitalize="off"
                      readOnly={follows.has(k)} aria-describedby={follows.has(k) ? `${uid}-${k}-f` : undefined}
                      aria-invalid={s.err?.field === k || undefined} onChange={(e) => set(e.target.value)} />
                  )}
                  {KEY_HELP[k] ? <span className="small faint">{t(KEY_HELP[k])}</span> : null}
                  {follows.has(k) ? <span id={`${uid}-${k}-f`} className="small faint">{t('sys.followsEdge')}</span> : (
                    <span className="small faint sys-now">
                      {t('sys.now', { value: cur === null ? t('sys.unknown') : cur === '' ? t('sys.empty') : cur })}
                      {pend !== null ? <> · <span className="badge warn">{t('sys.pending')}</span> {pend === '' ? t('sys.empty') : pend}</> : null}
                    </span>
                  )}
                  <FieldErr err={s.err} field={k} />
                </div>
              );
            })}
          </div>
        </div>
      ))}
      {s.err && !keys.includes(s.err.field as StackKey) ? <p className="error" role="alert">{s.err.message}</p> : null}
      <div className="site-acts">
        <StepUpButton area="system" label={t('sys.save')} buttonClass="btn primary" disabled={!n} title={t('sys.saveTitle', { n })}
          description={t('sys.saveDesc')} confirmLabel={t('ui.save')} onConfirm={save} />
        {n ? <button type="button" className="btn" onClick={() => { setDraft(Object.fromEntries(keys.map((k) => [k, effective(k)]))); s.clear(); }}>{t('ui.discard')}</button> : null}
        {s.ok ? <span className="success" role="status">{s.ok}</span> : null}
      </div>
    </section>
  );
}

export function CertSection({ stack, acme, acmeError }: { stack: StackReport | null; acme: AcmeReport | null; acmeError: string | null }) {
  const { t } = useT();
  const uid = useId();
  const [email, setEmail] = useState(acme?.email ?? '');
  const [alias, setAlias] = useState(acme?.alias ?? '');
  const [token, setToken] = useState('');
  const a = useSave();
  const d = useSave();
  // DNS provider: chosen here, saved with the same button. An agent from before v1.2.3 sends no `dns` and knows only deSEC
  const dns = acme?.dns ?? null;
  const [provider, setProvider] = useState<DnsId>(dns?.provider ?? 'desec');
  const draft = useDnsDraft(dns, provider);
  const desec = provider === 'desec';
  const emailChanged = !!acme && email !== (acme.email ?? '');
  const aliasChanged = !!acme && desec && alias !== (acme.alias ?? '');
  const providerChanged = !!dns && (provider !== dns.provider || draft.changed);
  const acmeChanged = emailChanged || aliasChanged || providerChanged;
  const saveAcme = (password: string) => a.post([
    ...(emailChanged || aliasChanged ? [{ action: 'acme', password, ...(emailChanged ? { email: email.trim() } : {}), ...(aliasChanged ? { alias: alias.trim().toLowerCase() } : {}) }] : []),
    ...(providerChanged ? [{ action: 'dns', password, provider, ...draft.body }] : []),
  ], t('sys.savedNow'));
  const known = ['email', 'alias', ...draft.fields];
  const saveToken = async (password: string) => { const r = await d.post({ action: 'stack', values: { DESEC_TOKEN: token.trim() }, password }, t('sys.savedPending')); if (!r) setToken(''); return r; };
  const tokCur = stack ? isSet(stack.current.DESEC_TOKEN) : null;
  const tokPend = stack ? isSet(stack.pending.DESEC_TOKEN) : false;
  return (
    <section className="card" aria-labelledby={`${uid}-h`}>
      <div className="card-head"><h3 id={`${uid}-h`}>{t('sys.certs')}</h3><span className="faint small">{t('sys.certsLive')}</span></div>
      <p className="muted small">{t(dns ? 'dns.lead' : 'sys.certsLead')}</p>
      {acmeError ? <p className="note bad">{acmeError}</p> : null}
      {acme ? (
        <>
          <div className="form-grid">
            <div className="field">
              <label htmlFor={`${uid}-em`}>{t('sys.leEmail')}</label>
              <input id={`${uid}-em`} className="input sm" type="email" value={email} maxLength={200} autoComplete="off" placeholder={acme.defaults.email ?? 'ops@example.com'}
                aria-invalid={a.err?.field === 'email' || undefined} onChange={(e) => { setEmail(e.target.value); a.clear(); }} />
              <span className="small faint">{acme.email ? t('sys.stored') : acme.defaults.email ? t('sys.fromEnv', { value: acme.defaults.email }) : t('sys.notSet')}</span>
              <FieldErr err={a.err} field="email" />
            </div>
            {dns ? (
              <div className="field">
                <label htmlFor={`${uid}-dns`}>{t('dns.provider')}</label>
                <select id={`${uid}-dns`} className="input sm" value={provider} onChange={(e) => { if (isDnsId(e.target.value)) setProvider(e.target.value); a.clear(); }}>
                  {DNS_IDS.map((id) => <option key={id} value={id}>{id === 'desec' ? t('dns.recommended', { name: DNS_PROVIDERS[id].name }) : DNS_PROVIDERS[id].name}</option>)}
                </select>
                <span className="small faint">{t(DNS_PROVIDERS[provider].help)}</span>
                <FieldErr err={a.err} field="provider" />
              </div>
            ) : null}
            {desec ? <div className="field">
              <label htmlFor={`${uid}-al`}>{t('sys.acmeAlias')}</label>
              <input id={`${uid}-al`} className="input sm mono" value={alias} maxLength={253} autoComplete="off" spellCheck={false} placeholder={acme.defaults.alias ?? 'acme.example.net'}
                aria-invalid={a.err?.field === 'alias' || undefined} onChange={(e) => { setAlias(e.target.value); a.clear(); }} />
              <span className="small faint">{acme.alias ? t('sys.stored') : acme.defaults.alias ? t('sys.fromEnv', { value: acme.defaults.alias }) : t('sys.notSet')} · {t('sys.aliasHelp')}</span>
              <FieldErr err={a.err} field="alias" />
            </div> : null}
          </div>
          {dns && desec ? <p className="muted small">{t('dns.way.desec')}</p> : null}
          {dns && !desec ? <DnsAccess dns={dns} provider={provider} draft={draft} err={a.err} onChange={a.clear} /> : null}
          {a.err && !known.includes(a.err.field) && a.err.field !== 'provider' ? <p className="error" role="alert">{a.err.message}</p> : null}
          <div className="site-acts">
            <StepUpButton area="system" label={t('sys.save')} buttonClass="btn primary" disabled={!acmeChanged || (!desec && !draft.ready)} title={t('sys.acmeTitle')} description={t(providerChanged ? 'dns.saveDesc' : 'sys.acmeDesc')}
              confirmLabel={t('ui.save')} onConfirm={saveAcme} />
            {a.ok ? <span className="success" role="status">{a.ok}</span> : null}
          </div>
          {dns ? <DnsStored dns={dns} /> : null}
        </>
      ) : null}
      {stack && desec ? (
        <div className="field sys-group">
          <label htmlFor={`${uid}-tok`}>{t('sys.key.desecToken')}</label>
          <span className="small faint">
            {t('sys.now', { value: tokCur ? t('sys.set') : t('sys.notSet') })}
            {tokPend ? <> · <span className="badge warn">{t('sys.pending')}</span> {t('sys.newToken')}</> : null}
          </span>
          <div className="link-row tok-row">
            <TokenInput id={`${uid}-tok`} value={token} placeholder={t('sys.tokenPlaceholder')} invalid={d.err?.field === 'DESEC_TOKEN'}
              onChange={(v) => { setToken(v); d.clear(); }} />
            <StepUpButton area="system" label={t('sys.saveToken')} buttonClass="btn sm" disabled={!token.trim()} title={t('sys.tokenTitle')} description={t('sys.tokenDesc')}
              confirmLabel={t('ui.save')} onConfirm={saveToken} />
          </div>
          <FieldErr err={d.err} field="DESEC_TOKEN" />
          {d.err && d.err.field !== 'DESEC_TOKEN' ? <p className="error" role="alert">{d.err.message}</p> : null}
          {d.ok ? <span className="success" role="status">{d.ok}</span> : null}
        </div>
      ) : null}
    </section>
  );
}

// the VPN prefixes have no field any more: the table of local networks (LocalNetsSettings) starts with them
type MField = 'keepRequestsDays' | 'keepEventsDays';
const M_FIELDS: MField[] = ['keepRequestsDays', 'keepEventsDays'];

function MonitorSection({ m }: { m: MonitorView }) {
  const { t, locale } = useT();
  // location on the map: '' = automatic (the setting is removed)
  const [home, setHome] = useState(m.stored.homeCountry ? m.homeCountry ?? '' : '');
  // own public addresses: '' = none (the setting is removed); compared in the same form the server stores
  const [own, setOwn] = useState(m.ownAddresses.join(', '));
  const countries = [...ISO_COUNTRIES].map((cc) => ({ cc, name: countryName(cc, locale) })).sort((a, b) => a.name.localeCompare(b.name, locale));
  const uid = useId();
  const shown = (k: MField) => String(m[k]);
  // a field without a saved value shows the .env default; "Use default" empties it and saving sends null
  const [val, setVal] = useState<Record<MField, string>>(() => ({ keepRequestsDays: shown('keepRequestsDays'), keepEventsDays: shown('keepEventsDays') }));
  const [useDef, setUseDef] = useState<Record<MField, boolean>>(() => ({ keepRequestsDays: !m.stored.keepRequestsDays, keepEventsDays: !m.stored.keepEventsDays }));
  const s = useSave();
  const values: Record<string, string | null> = {};
  for (const k of M_FIELDS) {
    // an empty field also means "default"
    const def = useDef[k] || !val[k].trim();
    if (def) { if (m.stored[k]) values[k] = null; continue; }
    const v = val[k].trim();
    if (v !== String(m[k]) || !m.stored[k]) values[k] = v;
  }
  if (home === '' ? m.stored.homeCountry : home !== m.homeCountry || !m.stored.homeCountry) values.homeCountry = home || null;
  const ownList = own.split(/[,\s]+/).map((x) => x.trim().toLowerCase()).filter(Boolean);
  if (ownList.join(',') !== m.ownAddresses.join(',')) values.ownAddresses = ownList.length ? ownList.join(',') : null;
  const n = Object.keys(values).length;
  const save = (password: string) => s.post({ action: 'monitor', values, password }, t('sys.savedNow'));
  const set = (k: MField, v: string) => { setVal((x) => ({ ...x, [k]: v })); setUseDef((x) => ({ ...x, [k]: false })); s.clear(); };
  const toDefault = (k: MField) => { setVal((x) => ({ ...x, [k]: '' })); setUseDef((x) => ({ ...x, [k]: true })); s.clear(); };
  const defText = (k: MField) => String(m.defaults[k]);
  const status = (k: MField) => (
    <span className="small faint">
      {useDef[k] ? (m.stored[k] ? t('sys.defaultNext') : t('sys.usingDefault')) : m.stored[k] ? t('sys.stored') : null}
      {useDef[k] || m.stored[k] ? ' · ' : null}{t('sys.default', { value: defText(k) })}
    </span>
  );
  const defBtn = (k: MField) => (!useDef[k] && (m.stored[k] || val[k] !== shown(k))
    ? <button type="button" className="btn xs def-btn" onClick={() => toDefault(k)}>{t('sys.useDefault')}</button> : null);
  return (
    <section className="card" aria-labelledby={`${uid}-h`}>
      <div className="card-head"><h3 id={`${uid}-h`}>{t('sys.monitor')}</h3><span className="faint small">{t('sys.certsLive')}</span></div>
      <p className="muted small">{t('sys.monitorLead')}</p>
      <div className="form-grid">
        <div className="form-grid tight">
          {(['keepRequestsDays', 'keepEventsDays'] as const).map((k) => (
            <div key={k} className="field">
              <label htmlFor={`${uid}-${k}`}>{t(k === 'keepRequestsDays' ? 'sys.keepRequests' : 'sys.keepEvents')}</label>
              <input id={`${uid}-${k}`} className="input sm" inputMode="numeric" value={val[k]} maxLength={4} placeholder={useDef[k] ? defText(k) : undefined}
                aria-invalid={s.err?.field === k || undefined} onChange={(e) => set(k, e.target.value)} />
              {status(k)}
              {defBtn(k)}
              <FieldErr err={s.err} field={k} />
            </div>
          ))}
        </div>
        <div className="field">
          <label htmlFor={`${uid}-home`}>{t('sys.home')}</label>
          <select id={`${uid}-home`} className="input sm" value={home} aria-invalid={s.err?.field === 'homeCountry' || undefined}
            onChange={(e) => { setHome(e.target.value); s.clear(); }}>
            <option value="">{m.homeAuto ? t('sys.homeAuto', { country: countryName(m.homeAuto, locale) }) : t('sys.homeAutoNone')}</option>
            {countries.map((c) => <option key={c.cc} value={c.cc}>{c.name}</option>)}
          </select>
          <span className="small faint">{t('sys.homeHelp')}</span>
          <FieldErr err={s.err} field="homeCountry" />
        </div>
        <div className="field">
          <label htmlFor={`${uid}-own`}>{t('sys.own')}</label>
          <input id={`${uid}-own`} className="input sm mono" value={own} maxLength={500} placeholder="203.0.113.10, 198.51.100.20"
            autoComplete="off" spellCheck={false} aria-invalid={s.err?.field === 'ownAddresses' || undefined}
            onChange={(e) => { setOwn(e.target.value); s.clear(); }} />
          <span className="small faint">{t('sys.ownHelp')}</span>
          <FieldErr err={s.err} field="ownAddresses" />
        </div>
      </div>
      {s.err && !([...M_FIELDS, 'homeCountry', 'ownAddresses'] as string[]).includes(s.err.field) ? <p className="error" role="alert">{s.err.message}</p> : null}
      <div className="site-acts">
        <StepUpButton area="system" label={t('sys.save')} buttonClass="btn primary" disabled={!n} title={t('sys.monitorTitle')} description={t('sys.monitorDesc')}
          confirmLabel={t('ui.save')} onConfirm={save} />
        {s.ok ? <span className="success" role="status">{s.ok}</span> : null}
      </div>
    </section>
  );
}

function LogsSection({ v }: { v: LogsView }) {
  const { t, f } = useT();
  const router = useRouter();
  const uid = useId();
  const s = useSave();
  const [val, setVal] = useState({ maxMB: String(v.policy.maxMB), keep: String(v.policy.keep) });
  const [done, setDone] = useState<string | null>(null);
  const changed = val.maxMB.trim() !== String(v.policy.maxMB) || val.keep.trim() !== String(v.policy.keep);
  const set = (k: 'maxMB' | 'keep', x: string) => { setVal((o) => ({ ...o, [k]: x })); s.clear(); setDone(null); };
  const save = (password: string) => { setDone(null); return s.post({ action: 'logs', policy: { maxMB: val.maxMB.trim(), keep: val.keep.trim() }, password }, t('sys.savedNow')); };
  const run = (action: 'logsRotate' | 'logsPurge') => async (password: string) => {
    s.clear(); setDone(null);
    const r = await send('/api/system', 'POST', { action, password });
    if (!r.ok) return r.error;
    const n = Array.isArray(r.data.files) ? r.data.files.length : 0;
    setDone(n ? t(action === 'logsRotate' ? 'logs.rotated' : 'logs.purged', { n }) : t('logs.nothing'));
    router.refresh();
    return null;
  };
  const copies = v.files ? v.files.reduce((a, x) => a + x.copies, 0) : 0;
  return (
    <section className="card" aria-labelledby={`${uid}-h`}>
      <div className="card-head"><h3 id={`${uid}-h`}>{t('logs.title')}</h3><span className="faint small">{t('sys.certsLive')}</span></div>
      <p className="muted small">{t('logs.lead')}</p>
      {v.files === null ? <p className="note" role="status">{t('logs.unreadable')}</p> : v.files.length === 0 ? <p className="empty">{t('logs.none')}</p> : (
        <div className="list site-facts">
          {v.files.map((x) => (
            <div key={x.name} className="li">
              <span className="mono small ellipsis">{x.name}</span>
              <span className="site-val small">{f.bytes(x.size)}{x.copies ? <span className="faint">{' · '}{t('logs.copies', { n: x.copies, size: f.bytes(x.copiesSize) })}</span> : null}</span>
            </div>
          ))}
        </div>
      )}
      <div className="form-grid tight">
        <div className="field">
          <label htmlFor={`${uid}-mb`}>{t('logs.maxMB')}</label>
          <input id={`${uid}-mb`} className="input sm" inputMode="numeric" maxLength={4} value={val.maxMB} aria-invalid={s.err?.field === 'maxMB' || undefined} onChange={(e) => set('maxMB', e.target.value)} />
          <FieldErr err={s.err} field="maxMB" />
        </div>
        <div className="field">
          <label htmlFor={`${uid}-keep`}>{t('logs.keep')}</label>
          <input id={`${uid}-keep`} className="input sm" inputMode="numeric" maxLength={1} value={val.keep} aria-invalid={s.err?.field === 'keep' || undefined} onChange={(e) => set('keep', e.target.value)} />
          <FieldErr err={s.err} field="keep" />
        </div>
      </div>
      <span className="small faint">{t('logs.help')}</span>
      {s.err && s.err.field !== 'maxMB' && s.err.field !== 'keep' ? <p className="error" role="alert">{s.err.message}</p> : null}
      <div className="site-acts">
        <StepUpButton area="system" label={t('sys.save')} buttonClass="btn primary" disabled={!changed} title={t('logs.saveTitle')} description={t('logs.saveDesc')}
          confirmLabel={t('ui.save')} onConfirm={save} />
        <StepUpButton area="system" label={t('logs.rotate')} buttonClass="btn" title={t('logs.rotateTitle')} description={t('logs.rotateDesc')}
          confirmLabel={t('logs.rotate')} onConfirm={run('logsRotate')} />
        <StepUpButton area="system" label={t('logs.purge')} buttonClass="btn danger" disabled={!copies} title={t('logs.purgeTitle')} description={t('logs.purgeDesc')}
          confirmLabel={t('logs.purge')} variant="danger" onConfirm={run('logsPurge')} />
        {s.ok ? <span className="success" role="status">{s.ok}</span> : done ? <span className="success" role="status">{done}</span> : null}
      </div>
    </section>
  );
}

export function SystemSettings({ stack, stackError, acme, acmeError, monitor, logs, prompt, failover, front, firewall, forward, localNets }: Props & { localNets?: React.ReactNode; forward?: React.ReactNode; firewall?: React.ReactNode; prompt?: React.ReactNode; failover?: React.ReactNode; front?: React.ReactNode }) {
  const { t } = useT();
  const pending = stack ? (Object.keys(stack.pending) as StackKey[]) : [];
  return (
    <>
      {pending.length ? <Banner pending={pending} /> : null}
      {stackError ? <p className="note bad" role="status">{t('sys.stackUnavailable', { error: stackError })}</p> : null}
      {stack ? null : localNets}
      {stack ? SECTIONS.map((sec) => (
        <Fragment key={sec.key}>
          <StackSection key={JSON.stringify(stack.pending)} sec={sec} stack={stack} />
          {sec.key === 'network' ? localNets : null}
        </Fragment>
      )) : null}
      {firewall}
      <CertSection key={`c-${acme?.email}-${acme?.alias}-${JSON.stringify(acme?.dns)}`} stack={stack} acme={acme} acmeError={acmeError} />
      <MonitorSection key={`m-${JSON.stringify(monitor)}`} m={monitor} />
      {failover}
      {front}
      {forward}
      {prompt}
      <LogsSection key={`l-${JSON.stringify(logs.policy)}`} v={logs} />
    </>
  );
}
