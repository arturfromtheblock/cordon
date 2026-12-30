'use client';
// Settings › Notifications: channels (e-mail, webhook, ntfy) with switch, inline edit, test and remove; the thresholds of
// the events (the same for every channel); the last 50 notifications. Changing anything and sending a test ask for the
// password; the server checks admin, the demo guard and every value again (lib/notify/api.ts). Secrets are write-only:
// a stored one is only reported as "stored" and can be replaced or removed, never shown. Times come formatted from the
// server (lib/notify/view.ts) – nothing here formats a date.
import { Fragment, useEffect, useId, useRef, useState, type ReactNode } from 'react';
import { useRouter } from 'next/navigation';
import type { Channel, ChannelKind, ChannelInput, EventKey, Thresholds } from '@/lib/notify/config';
import type { LastView, RecentView } from '@/lib/notify/view';
import type { TKey } from '@/lib/i18n';
import { useT } from '@/lib/i18n/client';
import { destinationMoved, secretHint } from '@/lib/notify/secret-hint';
import { Seg } from './Seg';
import { usePaged } from './ListPager';
import { StepUpButton, StepUpDialog, send, useAsksPassword } from './StepUp';
import { NavIcon } from './NavIcon';

export interface ChannelRow { channel: Channel; last: LastView }
export interface NotifyAdmin {
  channels: ChannelRow[]; thresholds: Thresholds;
  limits: { channels: number; recipients: number; thresholds: Record<keyof Thresholds, { min: number; max: number }> };
  /** the order of the events and the urgent ones (sent during quiet hours) – values of lib/notify/config.ts */
  events: EventKey[]; urgent: EventKey[];
  /** fixed window of the sign-in rule in minutes (display only) */
  loginWindow: number;
  /** MONITOR_SECRET is set: secrets can be stored */
  secretOk: boolean;
}

const API = '/api/settings/notifications';
const KINDS: ChannelKind[] = ['email', 'webhook', 'ntfy'];
const camel = (s: string) => s.replace(/_([a-z])/g, (_, c: string) => c.toUpperCase());
/** not ticked in a new channel: extras somebody switches on on purpose */
const OFF_FOR_NEW: ReadonlySet<EventKey> = new Set(['update_available', 'hook_new_sender', 'hook_refused']);
const evKey = (e: EventKey, part: 'ev' | 'evText') => `nset.${part}.${camel(e)}` as TKey;

/** a translated sentence with {slots} replaced by elements (the threshold inputs sit inside the text) */
function Tpl({ text, slots }: { text: string; slots: Record<string, ReactNode> }) {
  const parts = text.split(/\{(\w+)\}/);
  return <>{parts.map((p, i) => (i % 2 ? <Fragment key={i}>{slots[p] ?? `{${p}}`}</Fragment> : p.trim() ? <span key={i}>{p.trim()}</span> : null))}</>;
}

/** the channel as the API takes it back: secrets left out (= keep) unless given */
function toInput(c: Channel, secret?: string | null): ChannelInput {
  const base: ChannelInput = { id: c.id, kind: c.kind, name: c.name, enabled: c.enabled, lang: c.lang, events: [...c.events], quiet: c.quiet ? { ...c.quiet } : null };
  if (c.email) base.email = { to: [...c.email.to] };
  if (c.webhook) base.webhook = { url: c.webhook.url, headerName: c.webhook.headerName, ...(secret !== undefined ? { secret } : {}) };
  if (c.ntfy) base.ntfy = { url: c.ntfy.url, topic: c.ntfy.topic, ...(secret !== undefined ? { token: secret } : {}) };
  return base;
}

const hostOf = (url: string) => { try { return new URL(url).host; } catch { return url; } };

// ── one channel row ──

function ChannelLine({ row, editing, others, onEdit }: { row: ChannelRow; editing: boolean; others: Channel[]; onEdit: () => void }) {
  const router = useRouter();
  const { t } = useT();
  const c = row.channel;
  const [toggle, setToggle] = useState(false);
  const [msg, setMsg] = useState<string | null>(null);
  const dest = c.email ? t('nset.recipients', { n: c.email.to.length, list: c.email.to.join(', ') })
    : c.webhook ? hostOf(c.webhook.url) : c.ntfy ? `${hostOf(c.ntfy.url)} · ${c.ntfy.topic}` : '';
  const list = (self: ChannelInput | null) => others.map((o) => (o.id === c.id ? self : toInput(o))).filter((x): x is ChannelInput => x !== null);
  const save = (self: ChannelInput | null) => async (password: string) => {
    const r = await send(API, 'POST', { channels: list(self), password });
    if (!r.ok) return r.error;
    router.refresh();
    return null;
  };
  const test = async (password: string) => {
    const r = await send(`${API}/test`, 'POST', { channelId: c.id, password });
    if (!r.ok) return r.error;
    setMsg(t('nset.testSent', { name: c.name }));
    router.refresh();
    return null;
  };
  return (
    <>
      <div className={`nch${editing ? ' editing' : ''}`}>
        <input type="checkbox" role="switch" className="switch" checked={c.enabled} aria-label={t('nset.switchLabel', { name: c.name })} onChange={() => setToggle(true)} />
        <div className="nch-main">
          <span className="nch-name"><span>{c.name}</span><span className="badge neutral">{t(`nset.kind.${c.kind}`)}</span></span>
          <span className="nch-dest">{dest}</span>
        </div>
        <div className="nch-meta">
          <span>{t('nset.language')} <b>{c.lang.toUpperCase()}</b></span>
          <span>{c.quiet ? <>{t('nset.quietShort')} <b>{c.quiet.from}–{c.quiet.to}</b></> : <span className="faint">{t('nset.noQuiet')}</span>}</span>
        </div>
        <div className="nch-last">
          <span className={`stat ${row.last.tone}`}><i className="dot" />{row.last.text}</span>
          {row.last.when ? <span className="when">{row.last.when}</span> : null}
          {msg ? <span className="small" role="status">{msg}</span> : null}
        </div>
        <div className="nch-acts">
          <StepUpButton area="system" label={t('nset.test')} buttonClass="btn sm" title={t('nset.testTitle', { name: c.name })} description={t('nset.testDesc')}
            confirmLabel={t('nset.testSend')} onConfirm={test} />
          <button type="button" className="btn sm" onClick={onEdit}>{t('nset.edit')}</button>
          <StepUpButton area="system" label={t('nset.remove')} buttonClass="btn sm danger" variant="danger" title={t('nset.removeTitle', { name: c.name })}
            description={t('nset.removeDesc')} confirmLabel={t('nset.remove')} onConfirm={save(null)} />
        </div>
      </div>
      <StepUpDialog area="system" open={toggle} onClose={() => setToggle(false)} title={t(c.enabled ? 'nset.disableTitle' : 'nset.enableTitle', { name: c.name })}
        description={t(c.enabled ? 'nset.disableDesc' : 'nset.enableDesc')} confirmLabel={t('ui.save')} onConfirm={save({ ...toInput(c), enabled: !c.enabled })} />
    </>
  );
}

// ── the inline form of one channel (new or existing) ──

interface Draft {
  kind: ChannelKind; name: string; lang: 'en' | 'de'; events: EventKey[]; quietOn: boolean; from: string; to: string;
  emailTo: string[]; url: string; headerName: string; topic: string;
  /** typed secret ('' = keep the stored one) and whether the stored one is to be removed */
  secret: string; dropSecret: boolean;
}

function draftOf(c: Channel | null, events: EventKey[], locale: 'en' | 'de'): Draft {
  if (!c) {
    return { kind: 'email', name: '', lang: locale, events: events.filter((e) => !OFF_FOR_NEW.has(e)), quietOn: false, from: '22:00', to: '07:00',
      emailTo: [''], url: '', headerName: '', topic: '', secret: '', dropSecret: false };
  }
  return { kind: c.kind, name: c.name, lang: c.lang, events: [...c.events], quietOn: !!c.quiet, from: c.quiet?.from ?? '22:00', to: c.quiet?.to ?? '07:00',
    emailTo: c.email ? [...c.email.to] : [''], url: c.webhook?.url ?? (c.ntfy?.url ?? (c.kind === 'ntfy' ? 'https://ntfy.sh' : '')),
    headerName: c.webhook?.headerName ?? '', topic: c.ntfy?.topic ?? '', secret: '', dropSecret: false };
}

function inputOf(d: Draft, base: Channel | null, events: EventKey[]): ChannelInput {
  const secret = d.secret !== '' ? d.secret : d.dropSecret ? null : undefined;
  const out: ChannelInput = {
    ...(base ? { id: base.id } : {}), kind: d.kind, name: d.name.trim(), enabled: base ? base.enabled : true, lang: d.lang,
    events: events.filter((e) => d.events.includes(e)), quiet: d.quietOn ? { from: d.from.trim(), to: d.to.trim() } : null,
  };
  if (d.kind === 'email') out.email = { to: d.emailTo.map((x) => x.trim()).filter(Boolean) };
  // a header value without a header name is refused by the server: the field is disabled then and nothing is sent
  const headerName = d.headerName.trim() || null;
  if (d.kind === 'webhook') out.webhook = { url: d.url.trim(), headerName, ...(secret !== undefined && headerName ? { secret } : {}) };
  if (d.kind === 'ntfy') out.ntfy = { url: d.url.trim(), topic: d.topic.trim(), ...(secret !== undefined ? { token: secret } : {}) };
  return out;
}

function SecretField({ id, label, help, stored, moved, off, d, set, secretOk }: { id: string; label: string; help: string; stored: boolean; moved: boolean;
  off?: boolean; d: Draft; set: (p: Partial<Draft>) => void; secretOk: boolean }) {
  const { t } = useT();
  const hint = secretHint(stored, d.dropSecret, moved);
  return (
    <div className="field">
      <label htmlFor={id}>{label}</label>
      <div className="secret-in">
        <input id={id} className="input sm" type="password" autoComplete="new-password" value={off ? '' : d.secret} disabled={!secretOk || off}
          placeholder={hint === 'gone' ? t('nset.secretGone') : hint === 'reenter' ? t('nset.secretReenter') : hint === 'stored' ? t('nset.secretStored') : ''}
          onChange={(e) => set({ secret: e.target.value, dropSecret: false })} />
        {stored ? (
          <button type="button" className="btn sm" onClick={() => set({ dropSecret: !d.dropSecret, secret: '' })}>{d.dropSecret ? t('nset.secretKeep') : t('nset.remove')}</button>
        ) : null}
      </div>
      <span className="small faint">{!secretOk ? t('nset.secretNoKey') : hint === 'reenter' ? t('nset.secretReenterHelp') : help}</span>
    </div>
  );
}

function ChannelForm({ base, admin, list, onDone }: { base: Channel | null; admin: NotifyAdmin; list: Channel[]; onDone: () => void }) {
  const asks = useAsksPassword('system');
  const router = useRouter();
  const { t, locale } = useT();
  const uid = useId();
  const f = (k: string) => `${uid}-${k}`;
  const ref = useRef<HTMLDivElement>(null);
  const [d, setD] = useState<Draft>(() => draftOf(base, admin.events, locale));
  const set = (p: Partial<Draft>) => setD((x) => ({ ...x, ...p }));
  useEffect(() => { ref.current?.scrollIntoView({ block: 'nearest', behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth' }); }, []);
  const save = async (password: string) => {
    const self = inputOf(d, base, admin.events);
    const channels = base ? list.map((c) => (c.id === base.id ? self : toInput(c))) : [...list.map((c) => toInput(c)), self];
    const r = await send(API, 'POST', { channels, password });
    if (!r.ok) return r.error;
    router.refresh();
    onDone();
    return null;
  };
  const urgent = new Set(admin.urgent);
  const max = admin.limits.recipients;
  return (
    <div ref={ref} className="nch-edit" role="group" aria-labelledby={f('h')}>
      <div className="card-head">
        <h3 id={f('h')}>{base ? t('nset.editTitle', { name: base.name }) : t('nset.newTitle')}</h3>
        <span className="faint small">{base ? t('nset.kindFixed') : t('nset.kindNew')}</span>
      </div>
      <div className="form-grid">
        <div className="field"><label htmlFor={f('name')}>{t('nset.name')}</label>
          <input id={f('name')} className="input sm" value={d.name} maxLength={60} autoComplete="off" onChange={(e) => set({ name: e.target.value })} /></div>
        <div className="field"><span>{t('nset.kind')}</span>
          <Seg size="sm" label={t('nset.kind')} items={KINDS.map((k) => ({ key: k, label: t(`nset.kind.${k}`), current: d.kind === k, disabled: !!base && base.kind !== k,
            onClick: () => set({ kind: k, url: k === 'ntfy' && !d.url ? 'https://ntfy.sh' : d.url }) }))} /></div>
      </div>

      {d.kind === 'ntfy' ? (
        <div className="form-grid">
          <div className="field"><label htmlFor={f('url')}>{t('nset.server')}</label>
            <input id={f('url')} className="input sm" value={d.url} maxLength={500} autoComplete="off" spellCheck={false} placeholder="https://ntfy.sh" onChange={(e) => set({ url: e.target.value })} />
            <span className="small faint">{t('nset.serverHelp')}</span></div>
          <div className="field"><label htmlFor={f('topic')}>{t('nset.topic')}</label>
            <input id={f('topic')} className="input sm" value={d.topic} maxLength={64} autoComplete="off" spellCheck={false} onChange={(e) => set({ topic: e.target.value })} />
            <span className="small faint">{t('nset.topicHelp')}</span></div>
          <SecretField id={f('tok')} label={t('nset.token')} help={t('nset.tokenHelp')} stored={!!base?.ntfy?.hasToken} moved={destinationMoved(d, base)} d={d} set={set} secretOk={admin.secretOk} />
        </div>
      ) : d.kind === 'webhook' ? (
        <div className="form-grid">
          <div className="field"><label htmlFor={f('url')}>{t('nset.address')}</label>
            <input id={f('url')} className="input sm" value={d.url} maxLength={500} autoComplete="off" spellCheck={false} placeholder="https://" onChange={(e) => set({ url: e.target.value })} />
            <span className="small faint">{t('nset.addressHelp')}</span></div>
          <div className="field"><label htmlFor={f('hn')}>{t('nset.header')}</label>
            <input id={f('hn')} className="input sm" value={d.headerName} maxLength={64} autoComplete="off" spellCheck={false} onChange={(e) => set({ headerName: e.target.value })} />
            <span className="small faint">{t('nset.headerHelp')}</span></div>
          <SecretField id={f('hv')} label={t('nset.headerValue')} help={t('nset.headerValueHelp')} stored={!!base?.webhook?.hasSecret} moved={destinationMoved(d, base)}
            off={!d.headerName.trim()} d={d} set={set} secretOk={admin.secretOk} />
        </div>
      ) : (
        <div className="form-grid">
          <div className="field" role="group" aria-labelledby={f('to-l')}><span id={f('to-l')}>{t('nset.recipientsLabel')}</span>
            <span className="small faint">{t('nset.recipientsHelp', { max })}</span>
            <div className="list-in">
              {d.emailTo.map((v, i) => (
                <div key={i} className="list-in-row">
                  <input className="input sm" type="email" value={v} maxLength={254} aria-label={`${t('nset.recipientsLabel')} ${i + 1}`} autoComplete="off" spellCheck={false}
                    onChange={(e) => set({ emailTo: d.emailTo.map((x, j) => (j === i ? e.target.value : x)) })} />
                  <button type="button" className="btn icon ghost sm" aria-label={t('sites.removeEntry', { n: i + 1 })} onClick={() => set({ emailTo: d.emailTo.filter((_, j) => j !== i) })}>
                    <NavIcon name="x" size={16} />
                  </button>
                </div>
              ))}
              {d.emailTo.length < max ? <div><button type="button" className="btn xs" onClick={() => set({ emailTo: [...d.emailTo, ''] })}>{t('sites.addEntry')}</button></div> : null}
            </div></div>
        </div>
      )}

      <div className="form-grid">
        <div className="field"><span>{t('nset.msgLang')}</span>
          <Seg size="sm" label={t('nset.msgLang')} items={(['en', 'de'] as const).map((k) => ({ key: k, label: t(`nset.lang.${k}`), current: d.lang === k, onClick: () => set({ lang: k }) }))} /></div>
        <div className="field"><span>{t('nset.quiet')}</span>
          <div className="time-pair">
            <label className="toggle-row site-enable">
              <input type="checkbox" role="switch" className="switch" checked={d.quietOn} aria-label={t('nset.quiet')} onChange={() => set({ quietOn: !d.quietOn })} />
              <span className="perm-t"><span>{t('nset.quietOn')}</span></span>
            </label>
            <input className="input sm" value={d.from} inputMode="numeric" maxLength={5} placeholder="22:00" disabled={!d.quietOn} aria-label={t('nset.quietFrom')} onChange={(e) => set({ from: e.target.value })} />
            <span className="dash">{t('nset.quietDash')}</span>
            <input className="input sm" value={d.to} inputMode="numeric" maxLength={5} placeholder="07:00" disabled={!d.quietOn} aria-label={t('nset.quietTo')} onChange={(e) => set({ to: e.target.value })} />
          </div>
          <span className="small faint">{d.quietOn ? t('nset.quietHelp', { to: d.to }) : t('nset.quietOffHelp')}</span></div>
      </div>

      <fieldset className="site-sub">
        <div className="site-sub-h"><h3>{t('nset.events')}</h3><span className="small faint">{t('nset.eventsHelp')}</span></div>
        <div className="ev-pick perms">
          {admin.events.map((e) => (
            <label key={e} className="toggle-row">
              <input type="checkbox" role="switch" className="switch" checked={d.events.includes(e)} aria-label={t(evKey(e, 'ev'))}
                onChange={() => set({ events: d.events.includes(e) ? d.events.filter((x) => x !== e) : [...d.events, e] })} />
              <span className="perm-t"><span>{t(evKey(e, 'ev'))}{urgent.has(e) ? <span className="badge info">{t('nset.urgent')}</span> : null}</span></span>
            </label>
          ))}
        </div>
      </fieldset>

      <div className="site-save">
        <StepUpButton area="system" label={base ? t('nset.saveChannel') : t('nset.add')} buttonClass="btn primary lg" title={t('nset.saveTitle')} description={t('nset.saveDesc')}
          confirmLabel={t('ui.save')} onConfirm={save} />
        <button type="button" className="btn lg" onClick={onDone}>{t('ui.cancel')}</button>
        {asks ? <span className="hint">{t('nset.saveHint')}</span> : null}
      </div>
    </div>
  );
}

// ── events and thresholds ──

type ThrKey = keyof Thresholds;
function ThresholdsCard({ admin }: { admin: NotifyAdmin }) {
  const asks = useAsksPassword('system');
  const router = useRouter();
  const { t } = useT();
  const th = admin.thresholds;
  // the service threshold is stored in seconds and shown in minutes
  const [v, setV] = useState<Record<ThrKey, string>>(() => ({
    targetFails: String(th.targetFails), certDays: String(th.certDays), serviceSeconds: String(th.serviceSeconds / 60),
    wafBlocks: String(th.wafBlocks), newBans: String(th.newBans), spikeMinutes: String(th.spikeMinutes), loginFails: String(th.loginFails),
  }));
  const [err, setErr] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);
  const [open, setOpen] = useState(false);
  const label = (k: ThrKey) => t(`nset.thrLabel.${k === 'serviceSeconds' ? 'serviceMinutes' : k}` as TKey);
  const box = (k: ThrKey) => (
    <input className="input sm" value={v[k]} inputMode="numeric" maxLength={5} aria-label={label(k)} aria-invalid={err?.startsWith(label(k)) || undefined}
      onChange={(e) => { setV((x) => ({ ...x, [k]: e.target.value })); setSaved(false); }} />
  );
  /** the values to send, or an error text for the first one out of range */
  const values = (): Thresholds | string => {
    const out = {} as Thresholds;
    for (const k of Object.keys(v) as ThrKey[]) {
      const raw = v[k].trim();
      const n = /^\d{1,5}(\.\d{1,2})?$/.test(raw) ? (k === 'serviceSeconds' ? Math.round(Number(raw) * 60) : Number(raw)) : NaN;
      const lim = admin.limits.thresholds[k];
      if (!Number.isInteger(n) || n < lim.min || n > lim.max) {
        return k === 'serviceSeconds' ? t('nset.thrRange', { label: label(k), min: lim.min / 60, max: lim.max / 60 }) : t('nset.thrRange', { label: label(k), min: lim.min, max: lim.max });
      }
      out[k] = n;
    }
    return out;
  };
  const review = () => {
    const x = values();
    if (typeof x === 'string') { setErr(x); return; }
    setErr(null); setOpen(true);
  };
  const save = async (password: string) => {
    const x = values();
    if (typeof x === 'string') return x;
    const r = await send(API, 'POST', { thresholds: x, password });
    if (!r.ok) return r.error;
    setSaved(true);
    router.refresh();
    return null;
  };
  const urgent = new Set(admin.urgent);
  const when: Record<EventKey, ReactNode> = {
    target_down: <Tpl text={t('nset.thr.targetFails')} slots={{ n: box('targetFails') }} />,
    cert_expiring: <Tpl text={t('nset.thr.certDays')} slots={{ n: box('certDays') }} />,
    cert_renew_failed: t('nset.thr.atOnce'),
    service_down: <Tpl text={t('nset.thr.serviceMinutes')} slots={{ n: box('serviceSeconds') }} />,
    attack_spike: <Tpl text={t('nset.thr.spike')} slots={{ blocks: box('wafBlocks'), bans: box('newBans'), minutes: box('spikeMinutes') }} />,
    mode_changed: t('nset.thr.atOnce'),
    update_available: t('nset.thr.oncePerVersion'),
    login_failures: <Tpl text={t('nset.thr.login', { window: admin.loginWindow })} slots={{ n: box('loginFails') }} />,
    dns_failover: t('nset.thr.atOnce'),
    backup_overdue: t('nset.thr.backup'),
    waf_update_failed: t('nset.thr.atOnce'),
    app_vulnerability: t('nset.thr.vuln'),
    tripwire_hit: t('nset.thr.tripwire'),
    login_new_country: t('nset.thr.newCountry'),
    forward_failed: t('nset.thr.forward'),
    hook_new_sender: t('nset.thr.hookSender'),
    hook_refused: t('nset.thr.hookRefused'),
    attack_mode: t('nset.thr.atOnce'),
    secrets_exported: t('nset.thr.atOnce'),
  };
  return (
    <section className="card" aria-labelledby="nev-h">
      <div className="card-head"><h3 id="nev-h">{t('nset.eventsTitle')}</h3><span className="faint small">{t('nset.eventsSub')}</span></div>
      <div className="nev-list">
        <div className="nev nev-head" aria-hidden="true"><span>{t('nset.colEvent')}</span><span>{t('nset.colWhen')}</span><span /></div>
        {admin.events.map((e) => (
          <div key={e} className="nev">
            <div className="nev-t">
              <span>{t(evKey(e, 'ev'))}{OFF_FOR_NEW.has(e) ? <> <span className="badge neutral">{t('nset.offForNew')}</span></> : null}</span>
              <span>{t(evKey(e, 'evText'))}</span>
            </div>
            <span className="thr">{when[e]}</span>
            <span className="nev-u">{urgent.has(e) ? <span className="badge info">{t('nset.urgent')}</span> : null}</span>
          </div>
        ))}
      </div>
      {err ? <p className="error small" role="alert">{err}</p> : null}
      <div className="site-acts">
        <button type="button" className="btn primary" onClick={review}>{t('nset.saveThresholds')}</button>
        <span className="hint" role="status">{saved ? t('nset.saved') : asks ? t('nset.saveHint') : ''}</span>
      </div>
      <StepUpDialog area="system" open={open} onClose={() => setOpen(false)} title={t('nset.saveThresholdsTitle')} description={t('nset.saveDesc')} confirmLabel={t('ui.save')} onConfirm={save} />
      <p className="card-foot">{t('nset.eventsFoot')}</p>
    </section>
  );
}

// ── recent notifications ──

function Recent({ rows }: { rows: RecentView[] }) {
  const { t } = useT();
  const { rows: shown, bar } = usePaged(rows, t('nset.recent'));
  return (
    <section className="card" aria-labelledby="nrec-h">
      <div className="card-head"><h3 id="nrec-h">{t('nset.recent')}</h3><span className="faint small">{t('nset.recentSub')}</span></div>
      {rows.length ? (
        <div className="scroll-x">
          <table className="t stack nrec">
            <thead><tr><th>{t('nset.col.time')}</th><th>{t('nset.col.event')}</th><th>{t('nset.col.detail')}</th><th>{t('nset.col.channel')}</th><th>{t('nset.col.result')}</th></tr></thead>
            <tbody>
              {shown.map((r) => (
                <tr key={r.id}>
                  <td className="time">{r.time}</td>
                  <td className="evn"><span className="ev-name">{r.event}</span></td>
                  <td className="where">{r.detail}</td>
                  <td className="where">{r.channel}</td>
                  <td className="res"><span className={`badge ${r.tone}`}>{r.result}</span></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : <p className="muted">{t('nset.recentEmpty')}</p>}
      {bar}
      <p className="card-foot">{t('nset.recentFoot')}</p>
    </section>
  );
}

// ── the section ──

export function NotificationSettings({ admin, recent, children }: { admin: NotifyAdmin | null; recent: RecentView[]; children?: ReactNode }) {
  const { t } = useT();
  const [editing, setEditing] = useState<string | null>(null);
  if (!admin) {
    return (
      <>
        <Recent rows={recent} />
        <p className="note">{t('nset.viewerNote')}</p>
      </>
    );
  }
  const list = admin.channels.map((r) => r.channel);
  const failing = admin.channels.filter((r) => r.last.failing).map((r) => r.channel.name);
  const full = list.length >= admin.limits.channels;
  return (
    <>
      {failing.length ? (
        <p className="note bad" role="status"><span>{t('nset.failing', { names: failing.join(', ') })} <a href="#nrec-h">{t('nset.failingLink')}</a></span></p>
      ) : null}
      <section className="card" aria-labelledby="nch-h">
        <div className="card-head"><h3 id="nch-h">{t('nset.channels')}</h3><span className="faint small">{t('nset.channelsCount', { n: list.length, max: admin.limits.channels })}</span></div>
        {list.length || editing === 'new' ? (
          <div className="nch-list">
            {admin.channels.map((r) => (
              <Fragment key={r.channel.id}>
                <ChannelLine row={r} editing={editing === r.channel.id} others={list} onEdit={() => setEditing(r.channel.id)} />
                {editing === r.channel.id ? <ChannelForm base={r.channel} admin={admin} list={list} onDone={() => setEditing(null)} /> : null}
              </Fragment>
            ))}
            {editing === 'new' ? <ChannelForm base={null} admin={admin} list={list} onDone={() => setEditing(null)} /> : null}
          </div>
        ) : <p className="muted">{t('nset.empty')}</p>}
        {editing === 'new' ? null : (
          <div className="nch-foot">
            <button type="button" className="btn" disabled={full} onClick={() => setEditing('new')}>{t('nset.add')}</button>
            <span className="hint">{full ? t('nset.full', { max: admin.limits.channels }) : t('nset.addHint')}</span>
          </div>
        )}
      </section>
      <ThresholdsCard admin={admin} />
      {children}
      <Recent rows={recent} />
    </>
  );
}
