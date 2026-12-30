'use client';
// Settings › App sign-in (admins only): switching the sign-in service on with what is still missing, its state, the login
// addresses, the durations and the people who may open the protected apps. The people here are not the users of the
// dashboard. Everything comes ready from the server (lib/app-login-view.ts); every change goes through /api/app-login,
// login addresses through /api/sites. The setup assistant shows the same component.
import { useEffect, useId, useRef, useState } from 'react';
import { usePaged } from './ListPager';
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import type { AppLoginView } from '@/lib/app-login-view';
import { MAX_EXPIRATION_H, MAX_NAME, MAX_PEOPLE } from '@/lib/app-login';
import { MAX_LOGIN_SITES } from '@/lib/site-login';
import { num } from '@/lib/site-draft';
import { LOCALES, type Locale } from '@/lib/i18n';
import { useT } from '@/lib/i18n/client';
import { StepUpButton, send } from './StepUp';
import { FieldErr, type FieldError } from './FormBits';
import { LoginAddressForm } from './LoginAddressForm';
import { NavIcon } from './NavIcon';
import { Seg } from './Seg';

type Person = AppLoginView['people'][number];
const APPLY = 'sudo ./setup.sh --apply';
const TONE = { off: 'neutral', pendingOn: 'warn', pendingOff: 'warn', running: 'ok', unhealthy: 'bad', stopped: 'bad' } as const;

const post = (action: string, extra: Record<string, unknown>) => send('/api/app-login', 'POST', { action, ...extra });

export function AppLoginSettings({ v }: { v: AppLoginView }) {
  const { t } = useT();
  if (!v.available) {
    return (
      <section className="card" id="app-login">
        <h3>{t('appLogin.title')}</h3>
        <p className="muted">{t('appLogin.lead')}</p>
        <p className="note" role="status">{v.error ?? t('appLogin.unavailable')}</p>
      </section>
    );
  }
  const used = v.wanted || v.state !== 'off';
  return (
    <>
      <Service v={v} />
      <Addresses v={v} />
      {used || v.people.length ? <People v={v} /> : null}
      {used ? <Durations key={`${v.settings.expirationH}-${v.settings.inactivityH}`} v={v} /> : null}
    </>
  );
}

function Service({ v }: { v: AppLoginView }) {
  const { t } = useT();
  const router = useRouter();
  const act = (action: string, extra: Record<string, unknown> = {}) => async (password: string) => {
    const r = await post(action, { ...extra, password });
    if (!r.ok) return r.error;
    router.refresh();
    return null;
  };
  const address = v.addresses.some((a) => a.enabled);
  const using = v.apps.filter((a) => a.protected);
  const steps: { done: boolean; text: string; more?: React.ReactNode }[] = [
    { done: v.mailReady, text: t('appLogin.step.mail'), more: <Link href="/settings?tab=invitations">{t('appLogin.step.mailLink')}</Link> },
    { done: address, text: t('appLogin.step.address'), more: t('appLogin.step.addressHelp') },
    { done: v.wanted, text: t('appLogin.step.on') },
    { done: v.state !== 'pendingOn' && v.wanted, text: t('appLogin.step.apply'), more: <code className="al-cmd">{APPLY}</code> },
  ];
  const now = steps.findIndex((s) => !s.done);
  return (
    <section className="card" id="app-login" aria-labelledby="al-h">
      <div className="card-head"><h3 id="al-h">{t('appLogin.title')}</h3><span className={`badge ${TONE[v.state]}`}>{t(`appLogin.state.${v.state}`)}</span></div>
      <p className="muted">{t('appLogin.lead')}</p>
      <p className="small faint">{t('appLogin.separate')}</p>
      {v.state === 'off' || v.state === 'pendingOn' ? (
        <ol className="al-steps" aria-label={t('appLogin.steps')}>
          {steps.map((s, i) => (
            <li key={s.text} className={s.done ? 'done' : i === now ? 'cur' : undefined}>
              <span className="wiz-n" aria-hidden="true">{s.done ? <NavIcon name="check" size={14} /> : i + 1}</span>
              <span className="al-step"><span>{s.text}{s.done ? <span className="sr-only"> – {t('appLogin.done')}</span> : null}</span>{s.more && !s.done ? <span className="small faint">{s.more}</span> : null}</span>
            </li>
          ))}
        </ol>
      ) : null}
      {v.state === 'pendingOff' ? <p className="note" role="status"><span>{t('appLogin.pendingOff')} <code className="al-cmd">{APPLY}</code></span></p> : null}
      {v.state === 'stopped' || v.state === 'unhealthy' ? <p className="note bad" role="status">{t(`appLogin.${v.state}`)}</p> : null}
      {v.problems.map((p) => <p key={p} className="note bad" role="status">{p}</p>)}
      {v.wanted && v.mailPending ? <p className="note bad" role="status">{t(v.mailReady ? 'appLogin.mailPending' : 'appLogin.err.mail')}</p> : null}
      {using.length && !v.wanted ? <p className="note bad" role="status">{t('appLogin.offButUsed', { sites: using.map((a) => a.host).join(', ') })}</p> : null}
      <div className="site-acts">
        {v.wanted ? (
          <StepUpButton area="system" label={t('appLogin.switchOff')} buttonClass="btn" disabled={using.length > 0} hint={using.length ? t('appLogin.offBlocked') : undefined}
            title={t('appLogin.switchOffTitle')} description={t('appLogin.switchOffDesc')} confirmLabel={t('appLogin.switchOff')} onConfirm={act('on', { on: false })} />
        ) : (
          <StepUpButton area="system" label={t('appLogin.switchOn')} buttonClass="btn primary" disabled={!v.mailReady || !address} hint={!v.mailReady || !address ? t('appLogin.onBlocked') : undefined}
            title={t('appLogin.switchOnTitle')} description={<>{t('appLogin.switchOnDesc')} <code className="al-cmd">{APPLY}</code></>} confirmLabel={t('appLogin.switchOn')} onConfirm={act('on', { on: true })} />
        )}
        {v.wanted && v.mailPending && v.mailReady ? (
          <StepUpButton area="system" label={t('appLogin.passMail')} buttonClass="btn" title={t('appLogin.passMail')} description={t('appLogin.restartNote')} confirmLabel={t('appLogin.passMail')} onConfirm={act('mail')} />
        ) : null}
        {v.wanted && using.length ? <span className="small faint">{t('appLogin.offBlocked')}</span> : null}
      </div>
      {v.version && v.state === 'running' ? <p className="card-foot">{t('appLogin.foot', { version: v.version })}</p> : null}
    </section>
  );
}

function Addresses({ v }: { v: AppLoginView }) {
  const { t } = useT();
  const router = useRouter();
  const [edit, setEdit] = useState<string | null>(null);
  const cur = v.addresses.find((a) => a.site.id === edit) ?? null;
  const del = (id: string) => async (password: string) => {
    const r = await send('/api/sites', 'POST', { action: 'delete', id, password });
    if (!r.ok) return r.error;
    router.refresh();
    return null;
  };
  return (
    <section className="card" id="app-login-addresses" aria-labelledby="al-ad-h">
      <div className="card-head"><h3 id="al-ad-h">{t('appLogin.addresses')}</h3></div>
      <p className="muted small">{t('appLogin.addressesLead')}</p>
      {v.addresses.length ? (
        <div className="list">
          {v.addresses.map((a) => (
            <div key={a.site.id} className="li al-addr">
              <span className="grow"><span className="mono al-any">{a.host}</span><span className="small faint al-block">{t('appLogin.covers', { domain: a.covers })}</span></span>
              {a.enabled ? null : <span className="badge neutral">{t('sites.disabled')}</span>}
              <span className="al-acts">
                <button type="button" className="btn xs" aria-label={t('sites.editTitle', { domain: a.host })} onClick={() => setEdit(a.site.id)}>{t('sites.edit')}</button>
                <StepUpButton area="sites" label={t('sites.delete')} buttonClass="btn xs danger" title={t('sites.deleteTitle', { domain: a.host })} description={t('appLogin.deleteAddressDesc')}
                  confirmLabel={t('sites.delete')} variant="danger" onConfirm={del(a.site.id)} />
              </span>
            </div>
          ))}
        </div>
      ) : edit ? null : <p className="empty">{t('appLogin.noAddress')}</p>}
      {edit ? <LoginAddressForm key={edit} initial={cur?.site ?? null} ids={v.ids} acmeReady={v.acmeReady} onDone={() => setEdit(null)} />
        : v.addresses.length < MAX_LOGIN_SITES ? <div><button type="button" className="btn sm" onClick={() => setEdit('+')}>{t('appLogin.addAddress')}</button></div> : null}
      {v.addresses.length ? <p className="card-foot">{t('appLogin.certHint')} <Link href="/sites">{t('nav.sites')}</Link></p> : null}
    </section>
  );
}

function Durations({ v }: { v: AppLoginView }) {
  const { t } = useT();
  const router = useRouter();
  const uid = useId();
  const [exp, setExp] = useState(String(v.settings.expirationH));
  const [idle, setIdle] = useState(String(v.settings.inactivityH));
  const [err, setErr] = useState<FieldError>(null);
  const [saved, setSaved] = useState(false);
  const changed = exp !== String(v.settings.expirationH) || idle !== String(v.settings.inactivityH);
  const save = async (password: string) => {
    const r = await post('settings', { expirationH: num(exp), inactivityH: num(idle), password });
    if (!r.ok) {
      if (typeof r.data.field !== 'string') return r.error;
      setErr({ field: r.data.field, message: r.error ?? '' });
      return null;
    }
    setErr(null); setSaved(true);
    router.refresh();
    return null;
  };
  const field = (k: 'expirationH' | 'inactivityH', val: string, set: (x: string) => void, label: string, help: string) => (
    <div className="field">
      <label htmlFor={`${uid}-${k}`}>{label}</label>
      <input id={`${uid}-${k}`} className="input" inputMode="numeric" maxLength={3} value={val} aria-invalid={err?.field === k || undefined} aria-describedby={`${uid}-${k}-h`}
        onChange={(e) => { set(e.target.value); setSaved(false); setErr(null); }} />
      <span id={`${uid}-${k}-h`} className="small faint">{help}</span>
      <FieldErr err={err} field={k} />
    </div>
  );
  return (
    <section className="card" aria-labelledby={`${uid}-h`}>
      <h3 id={`${uid}-h`}>{t('appLogin.durations')}</h3>
      <div className="form-grid">
        {field('expirationH', exp, setExp, t('appLogin.expiration'), t('appLogin.expirationHelp', { max: MAX_EXPIRATION_H }))}
        {field('inactivityH', idle, setIdle, t('appLogin.inactivity'), t('appLogin.inactivityHelp'))}
      </div>
      <div className="site-acts">
        <StepUpButton area="system" label={t('sys.save')} buttonClass="btn primary" disabled={!changed} title={t('appLogin.durationsTitle')} description={t('appLogin.restartNote')} confirmLabel={t('ui.save')} onConfirm={save} />
        {saved && !changed ? <span className="success" role="status">{t('invs.saved')}</span> : null}
      </div>
    </section>
  );
}

// ── people ──

interface Sent { user: string; link: string | null; mailed: boolean; mailError: string | null; email: string; what: 'add' | 'invite' | 'reset' }
const sentOf = (d: Record<string, unknown>, email: string, what: Sent['what']): Sent | null => (typeof d.user !== 'string' ? null : {
  user: d.user, link: typeof d.link === 'string' ? d.link : null, mailed: d.mailed === true, mailError: typeof d.mailError === 'string' ? d.mailError : null, email, what });

/** what happened to the mail, and the address with the user name to pass on by hand */
function SentNote({ s }: { s: Sent }) {
  const { t } = useT();
  const [copied, setCopied] = useState(false);
  const text = `${s.link ?? ''}\n${t('mail.appLoginUser', { user: s.user })}`;
  async function copy(e: React.MouseEvent<HTMLButtonElement>) {
    try { await navigator.clipboard.writeText(text); setCopied(true); setTimeout(() => setCopied(false), 1800); }
    catch { (e.currentTarget.previousElementSibling as HTMLInputElement | null)?.select(); }
  }
  return (
    <div className="link-result" role="status">
      <span>{t(`appLogin.sent.${s.what}`, { user: s.user })} {s.mailed ? t('appLogin.sent.mailed', { email: s.email }) : <span className="error small">{s.mailError}</span>}</span>
      {s.link ? (
        <>
          <span className="link-row">
            <input className="input sm" readOnly value={s.link} aria-label={t('appLogin.sent.link')} onFocus={(e) => e.currentTarget.select()} />
            <button type="button" className="btn sm" onClick={copy}>{copied ? t('ui.copied') : t('ui.copy')}</button>
          </span>
          <span className="hint">{t('appLogin.sent.hint', { user: s.user })}</span>
        </>
      ) : null}
    </div>
  );
}

function People({ v }: { v: AppLoginView }) {
  const { t } = useT();
  const [edit, setEdit] = useState<string | null>(null);
  const [sent, setSent] = useState<Sent | null>(null);
  const shown = usePaged(v.people, t('appLogin.people'));
  const hosts = new Map(v.apps.map((a) => [a.id, a.host]));
  const cur = v.people.find((p) => p.id === edit) ?? null;
  const open = (id: string) => { setSent(null); setEdit(id); };
  return (
    <section className="card" id="app-login-people" aria-labelledby="al-pp-h">
      <div className="card-head"><h3 id="al-pp-h">{t('appLogin.people')}</h3><span className="faint small">{t('appLogin.peopleHint')}</span></div>
      {v.people.length ? (
        <table className="t stack al-t">
          <thead><tr><th>{t('appLogin.name')}</th><th>{t('appLogin.email')}</th><th>{t('appLogin.mayOpen')}</th><th>{t('appLogin.passkeys')}</th><th>{t('appLogin.status')}</th><th><span className="sr-only">{t('sites.edit')}</span></th></tr></thead>
          <tbody>
            {shown.rows.map((p) => (
              <tr key={p.id}>
                <td className="al-who"><span className="al-any">{p.name}</span><span className="small faint al-any al-block mono">{p.user}</span></td>
                <td className="full al-any">{p.email}</td>
                <td className="full al-any">{p.sites.length ? p.sites.map((s) => hosts.get(s) ?? s).join(', ') : <span className="faint">{t('appLogin.noSites')}</span>}</td>
                <td><span className="al-lab small faint">{t('appLogin.passkeys')} </span>{p.passkeys === null ? <span className="faint">–</span> : p.passkeys}</td>
                <td>{p.disabled ? <span className="badge ban">{t('appLogin.disabled')}</span> : !p.passwordSet ? <span className="badge warn">{t('appLogin.noPassword')}</span> : p.passkeys === 0 ? <span className="badge warn">{t('appLogin.noPasskey')}</span> : <span className="badge ok">{t('appLogin.active')}</span>}</td>
                <td className="right act"><button type="button" className="btn xs" aria-label={t('sites.editTitle', { domain: p.name })} onClick={() => open(p.id)}>{t('sites.edit')}</button></td>
              </tr>
            ))}
          </tbody>
        </table>
      ) : edit ? null : <p className="empty">{t('appLogin.noPeople')}</p>}
      {shown.bar}
      {sent ? <SentNote s={sent} /> : null}
      {edit ? <PersonForm key={edit} v={v} initial={cur} onSent={setSent} onDone={() => setEdit(null)} />
        : v.people.length < MAX_PEOPLE ? <div><button type="button" className="btn sm" onClick={() => open('+')}>{t('appLogin.addPerson')}</button></div> : null}
    </section>
  );
}

function PersonForm({ v, initial, onSent, onDone }: { v: AppLoginView; initial: Person | null; onSent: (s: Sent | null) => void; onDone: () => void }) {
  const { t, locale } = useT();
  const router = useRouter();
  const uid = useId();
  const [p, setP] = useState(() => ({ user: initial?.user ?? '', name: initial?.name ?? '', email: initial?.email ?? '', sites: initial?.sites ?? [], disabled: initial?.disabled ?? false }));
  const [lang, setLang] = useState<Locale>(locale);
  const [err, setErr] = useState<FieldError>(null);
  const root = useRef<HTMLDivElement>(null);
  const set = (x: Partial<typeof p>) => { setP((o) => ({ ...o, ...x })); setErr(null); };
  useEffect(() => { root.current?.scrollIntoView({ block: 'nearest' }); root.current?.querySelector<HTMLElement>('input:not(:disabled)')?.focus({ preventScroll: true }); }, []);

  const finish = (sent: Sent | null) => { onSent(sent); router.refresh(); onDone(); return null; };
  const save = async (password: string) => {
    const r = await post('person', { person: { ...(initial ? { id: initial.id } : {}), ...p }, lang, password });
    if (!r.ok) {
      if (typeof r.data.field !== 'string') return r.error;
      setErr({ field: r.data.field, message: r.error ?? '' });
      return null;
    }
    return finish(sentOf(r.data, p.email.trim(), 'add'));
  };
  const act = (action: 'invite' | 'reset' | 'delete') => async (password: string) => {
    const r = await post(action, { id: initial!.id, lang, password });
    return r.ok ? finish(action === 'delete' ? null : sentOf(r.data, initial!.email, action)) : r.error;
  };
  const input = (k: 'name' | 'user' | 'email', label: string, max: number, help: string | null, x: { ph: string; type?: string; off?: boolean; mono?: boolean }) => (
    <div className="field">
      <label htmlFor={`${uid}-${k}`}>{label}</label>
      <input id={`${uid}-${k}`} className={`input${x.mono ? ' mono' : ''}`} type={x.type ?? 'text'} value={p[k]} maxLength={max} disabled={x.off} placeholder={x.ph} autoComplete="off" autoCapitalize={k === 'name' ? undefined : 'off'} spellCheck={false}
        aria-invalid={err?.field === k || undefined} onChange={(e) => set({ [k]: k === 'user' ? e.target.value.toLowerCase() : e.target.value })} />
      {help ? <span className="small faint">{help}</span> : null}
      <FieldErr err={err} field={k} />
    </div>
  );
  const language = (
    <div className="field">
      <span>{t('appLogin.mailLang')}</span>
      <Seg label={t('appLogin.mailLang')} items={LOCALES.map((l) => ({ key: l, label: t(`language.${l}`), current: lang === l, onClick: () => setLang(l) }))} />
    </div>
  );
  return (
    <div ref={root} className="al-form" role="group" aria-labelledby={`${uid}-h`}>
      <h4 id={`${uid}-h`}>{initial ? t('sites.editTitle', { domain: initial.name }) : t('appLogin.newPerson')}</h4>
      <div className="form-grid">
        {input('name', t('appLogin.name'), MAX_NAME, null, { ph: 'Alex Example' })}
        {input('user', t('appLogin.user'), 32, t(initial ? 'appLogin.userFixed' : 'appLogin.userHelp'), { ph: 'alex', off: !!initial, mono: true })}
        {input('email', t('appLogin.email'), 200, t('appLogin.emailHelp'), { ph: 'alex@example.com', type: 'email' })}
      </div>
      <div className="field" role="group" aria-labelledby={`${uid}-s`}>
        <span id={`${uid}-s`}>{t('appLogin.mayOpen')}</span>
        <span className="small faint">{t('appLogin.mayOpenHelp')}</span>
        <div className="code-picks">
          {v.apps.map((a) => (
            <label key={a.id} className="code-pick" htmlFor={`${uid}-s-${a.id}`}>
              <input id={`${uid}-s-${a.id}`} type="checkbox" checked={p.sites.includes(a.id)} onChange={() => set({ sites: p.sites.includes(a.id) ? p.sites.filter((x) => x !== a.id) : [...p.sites, a.id] })} />
              <span className="al-any">{a.host}{a.protected ? null : <span className="faint small"> · {t('appLogin.notProtected')}</span>}</span>
            </label>
          ))}
          {v.apps.length ? null : <span className="small faint">{t('sites.emptyTitle')}</span>}
        </div>
        <FieldErr err={err} field="sites" />
      </div>
      {initial ? (
        <label className="toggle-row" htmlFor={`${uid}-d`}>
          <input id={`${uid}-d`} type="checkbox" role="switch" className="switch" checked={!p.disabled} onChange={() => set({ disabled: !p.disabled })} />
          <span className="perm-t"><span>{t('appLogin.enabled')}</span><span className="small faint">{t('appLogin.enabledHelp')}</span></span>
        </label>
      ) : null}
      {err?.field === 'id' ? <p className="error" role="alert">{err.message}</p> : null}
      {initial ? null : language}
      <div className="site-acts">
        <StepUpButton label={initial ? t('sys.save') : t('appLogin.addPersonButton')} buttonClass="btn primary" title={initial ? t('sites.editTitle', { domain: initial.name }) : t('appLogin.newPerson')}
          description={t(initial ? 'appLogin.savePersonDesc' : v.state === 'running' ? 'appLogin.addPersonDesc' : 'appLogin.addPersonLater')} confirmLabel={t('ui.save')} onConfirm={save} />
        <button type="button" className="btn" onClick={onDone}>{t('ui.cancel')}</button>
      </div>
      {initial ? (
        <div className="al-more">
          <span className="small faint">{initial.changed}</span>
          <div className="site-acts">
            <StepUpButton label={t('appLogin.invite')} buttonClass="btn sm" disabled={initial.disabled || v.state !== 'running'} hint={v.state !== 'running' ? t('appLogin.err.notRunning') : undefined}
              title={t('appLogin.inviteTitle', { email: initial.email })} description={<>{t('appLogin.inviteDesc')}{language}</>} confirmLabel={t('invs.testConfirm')} onConfirm={act('invite')} />
            <StepUpButton label={t('appLogin.reset')} buttonClass="btn sm" title={t('appLogin.resetTitle', { user: initial.user })} description={<>{t('appLogin.resetDesc')}{language}</>} confirmLabel={t('appLogin.reset')} variant="danger" onConfirm={act('reset')} />
            <StepUpButton label={t('sites.delete')} buttonClass="btn sm danger" title={t('sites.deleteTitle', { domain: initial.name })} description={t('appLogin.deleteDesc')} confirmLabel={t('sites.delete')} variant="danger" onConfirm={act('delete')} />
          </div>
        </div>
      ) : null}
    </div>
  );
}
