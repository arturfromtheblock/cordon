'use client';
// Settings › People (admin only): invite people, open invitations, and one card per person with role, status,
// last sign-in, passkeys, sessions, actions (reset, disable/enable, sign out, remove) and their recent activity.
// Every change asks for your password; the server enforces the rules (not on yourself, last active admin).
import { useState } from 'react';
import { useRouter } from 'next/navigation';
import { shortAgent } from '@/lib/user-agent';
import { usePaged } from './ListPager';
import { StepUpButton, StepUpDialog, send } from './StepUp';
import { useT } from '@/lib/i18n/client';
import type { TKey } from '@/lib/i18n';

export interface PersonView {
  id: number; email: string; roleId: number | null; role: string | null;
  status: 'active' | 'disabled' | 'must_change';
  lastLogin: string | null; lastIp: string | null; passkeys: number;
  /** the role allows sign-in only with a passkey: a reset removes the old ones */
  passkeyRule: boolean;
  sessions: { id: string; agent: string | null; ip: string | null; signedIn: string; active: string }[];
  activity: { when: string; action: string; target: string | null; ok: boolean }[];
}
export interface InviteView { email: string; role: string | null; expires: string }
export interface RoleOption { id: number; name: string }

const initials = (e: string) => e.split('@')[0].split(/[._-]/).map((s) => s[0]).join('').slice(0, 2).toUpperCase() || '?';
const STATUS: Record<PersonView['status'], { text: TKey; tone: string }> = {
  active: { text: 'pg.control.active', tone: 'ok' },
  disabled: { text: 'ppl.statusDisabled', tone: 'ban' },
  must_change: { text: 'ppl.statusMustChange', tone: 'warn' },
};

/** A fresh link (invitation or reset) with Copy and what happened to the e-mail */
function LinkResult({ link, email, mailError, mailed }: { link: string; email: string; mailError: string | null; mailed: boolean }) {
  const { t } = useT();
  const [copied, setCopied] = useState(false);
  async function copy(e: React.MouseEvent<HTMLButtonElement>) {
    try { await navigator.clipboard.writeText(link); setCopied(true); setTimeout(() => setCopied(false), 1800); }
    catch { (e.currentTarget.previousElementSibling as HTMLInputElement | null)?.select(); } // plain http: select for ⌘C
  }
  return (
    <div className="link-result" role="status">
      <span className="link-row">
        <input className="input sm" readOnly value={link} aria-label={t('ppl.linkAria')} onFocus={(e) => e.currentTarget.select()} />
        <button type="button" className="btn sm" onClick={copy}>{copied ? t('ui.copied') : t('ui.copy')}</button>
      </span>
      <span className={mailError ? 'error small' : 'hint'}>
        {mailError ? t('ppl.linkMailFailed', { error: mailError }) : mailed ? t('ppl.linkMailed', { email }) : t('ppl.linkCopyTo', { email })} {t('ppl.linkValid')}
      </span>
    </div>
  );
}

function InviteForm({ roles }: { roles: RoleOption[] }) {
  const router = useRouter();
  const { t } = useT();
  const [email, setEmail] = useState('');
  const [roleId, setRoleId] = useState(roles.find((r) => r.name === 'Viewer')?.id ?? roles[roles.length - 1]?.id ?? 0);
  const [pw, setPw] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<{ link: string; email: string; mailError: string | null; mailed: boolean } | null>(null);
  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true); setError(null); setResult(null);
    const r = await send('/api/users/invites', 'POST', { email, roleId, password: pw });
    setBusy(false);
    if (!r.ok) { setError(r.error); return; }
    setResult({ link: String(r.data.link), email: email.trim().toLowerCase(), mailError: r.data.mailError ? String(r.data.mailError) : null, mailed: r.data.mailed === true });
    setEmail(''); setPw('');
    router.refresh();
  }
  return (
    <>
      <form className="toolbar" onSubmit={submit}>
        <div className="field wide"><label htmlFor="inv-email">{t('link.email')}</label>
          <input id="inv-email" className="input sm" type="email" required maxLength={200} placeholder="name@example.com" autoComplete="off" value={email} onChange={(e) => setEmail(e.target.value)} /></div>
        <div className="field"><label htmlFor="inv-role">{t('link.role')}</label>
          <select id="inv-role" className="input sm" value={roleId} onChange={(e) => setRoleId(Number(e.target.value))}>
            {roles.map((r) => <option key={r.id} value={r.id}>{r.name}</option>)}
          </select></div>
        <div className="field"><label htmlFor="inv-pw">{t('ui.password')}</label>
          <input id="inv-pw" className="input sm" type="password" required autoComplete="current-password" value={pw} onChange={(e) => setPw(e.target.value)} /></div>
        <button type="submit" className="btn primary" style={{ height: 40 }} disabled={busy}>{busy ? t('ppl.inviting') : t('ppl.invite')}</button>
      </form>
      {error ? <p className="error" role="alert">{error}</p> : null}
      {result ? <LinkResult {...result} /> : null}
    </>
  );
}

function PersonCard({ p, me, roles, delivery }: { p: PersonView; me: boolean; roles: RoleOption[]; delivery: 'link' | 'link_mail' }) {
  const router = useRouter();
  const { t } = useT();
  const [pendingRole, setPendingRole] = useState<number | null>(null);
  const [reset, setReset] = useState<{ link: string; mailError: string | null; mailed: boolean } | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  const st = STATUS[p.status];
  const act = (action: string, extra: Record<string, unknown> = {}) => async (password: string) => {
    const r = await send(`/api/users/${p.id}`, 'POST', { action, password, ...extra });
    if (!r.ok) return r.error;
    if (action === 'reset') setReset({ link: String(r.data.link), mailError: r.data.mailError ? String(r.data.mailError) : null, mailed: r.data.mailed === true });
    setMsg(null);
    router.refresh();
    return null;
  };
  const sessions = usePaged(p.sessions, t('ppl.sessions', { n: p.sessions.length }));
  const signOut = (sessionId?: string) => async (password: string) => {
    const r = await send(`/api/users/${p.id}/sessions`, 'DELETE', { password, ...(sessionId ? { sessionId } : {}) });
    if (!r.ok) return r.error;
    const ended = Number(r.data.ended ?? 0);
    setMsg(ended === 1 ? t('ppl.sessionsEndedOne') : t('ppl.sessionsEnded', { n: ended }));
    router.refresh();
    return null;
  };
  const newRole = roles.find((r) => r.id === pendingRole)?.name;
  return (
    <article className="card pcard" aria-label={p.email}>
      <header className="pcard-h">
        <span className="ini" aria-hidden="true">{initials(p.email)}</span>
        <span className="pcard-who">
          <span className="ellipsis" title={p.email}>{p.email}</span>
          <span className="small faint">{me ? t('ppl.you') : ''}{p.lastLogin ? (p.lastIp ? t('ppl.lastLoginIp', { when: p.lastLogin, ip: p.lastIp }) : t('ppl.lastLogin', { when: p.lastLogin })) : t('ppl.neverLogin')}</span>
        </span>
        <span className={`badge ${st.tone}`}>{t(st.text)}</span>
      </header>
      <div className="pcard-row">
        <label className="small muted" htmlFor={`role-${p.id}`}>{t('link.role')}</label>
        <select id={`role-${p.id}`} className="input sm" disabled={me} value={pendingRole ?? p.roleId ?? ''} title={me ? t('ppl.ownRole') : undefined}
          onChange={(e) => setPendingRole(Number(e.target.value))}>
          {p.roleId === null ? <option value="">{t('settings.lead.noRole')}</option> : null}
          {roles.map((r) => <option key={r.id} value={r.id}>{r.name}</option>)}
        </select>
        <span className="small faint">{p.passkeys ? (p.passkeys === 1 ? t('ppl.passkeyOne') : t('ppl.passkeys', { n: p.passkeys })) : t('ppl.noPasskeys')}</span>
      </div>
      <StepUpDialog open={pendingRole !== null} title={t('ppl.roleTitle', { email: p.email })} confirmLabel={t('ppl.roleConfirm')}
        description={t('ppl.roleText', { role: newRole ?? '–' })}
        onClose={() => setPendingRole(null)} onConfirm={act('role', { roleId: pendingRole })} />

      <div className="pcard-sess">
        <span className="small muted">{p.sessions.length ? t('ppl.sessions', { n: p.sessions.length }) : t('ppl.noSessions')}</span>
        {sessions.rows.map((s) => (
          <div key={s.id} className="li sess">
            <span className="sess-main">
              <span title={s.agent ?? undefined}>{shortAgent(s.agent, t)}</span>
              <span className="small faint">{t('sessions.line', { ip: s.ip ?? t('sessions.unknownIp'), created: s.signedIn, seen: s.active })}</span>
            </span>
            {me ? null : (
              <StepUpButton label={t('ui.signOut')} buttonClass="btn xs" title={t('ppl.sessionTitle', { email: p.email })}
                description={s.ip ? t('ppl.sessionFrom', { agent: shortAgent(s.agent, t), ip: s.ip }) : `${shortAgent(s.agent, t)}.`} confirmLabel={t('ui.signOut')} onConfirm={signOut(s.id)} />
            )}
          </div>
        ))}
        {sessions.bar}
      </div>

      {me ? <p className="small faint">{t('ppl.ownAccount')}</p> : (
        <div className="pcard-acts">
          <StepUpButton label={t('ppl.resetButton')} buttonClass="btn sm" disabled={p.status === 'disabled'} title={t('ppl.resetTitle', { email: p.email })}
            description={t(p.passkeyRule ? 'ppl.resetRule' : delivery === 'link_mail' ? 'ppl.resetTextMail' : 'ppl.resetText')}
            confirmLabel={t('ppl.resetConfirm')} variant="danger" onConfirm={act('reset')} />
          {p.status === 'disabled' ? (
            <StepUpButton label={t('ppl.enableButton')} buttonClass="btn sm" title={t('ppl.enableTitle', { email: p.email })} description={t('ppl.enableText')} confirmLabel={t('ui.enable')} onConfirm={act('enable')} />
          ) : (
            <StepUpButton label={t('ppl.disableButton')} buttonClass="btn sm" title={t('ppl.disableTitle', { email: p.email })} variant="danger"
              description={t('ppl.disableText')} confirmLabel={t('ui.disable')} onConfirm={act('disable')} />
          )}
          {p.sessions.length ? (
            <StepUpButton label={t('ppl.signOutAllButton')} buttonClass="btn sm" title={t('ppl.signOutAllTitle', { email: p.email })} description={t('ppl.signOutAllText')} confirmLabel={t('ppl.signOutAllConfirm')} onConfirm={signOut()} />
          ) : null}
          <StepUpButton label={t('ppl.removeButton')} buttonClass="btn sm danger" title={t('ppl.removeTitle', { email: p.email })} variant="danger"
            description={t('ppl.removeText')} confirmLabel={t('ui.remove')} onConfirm={act('remove')} />
        </div>
      )}
      {msg ? <p className="success small" role="status">{msg}</p> : null}
      {reset ? <LinkResult link={reset.link} email={p.email} mailError={reset.mailError} mailed={reset.mailed} /> : null}

      <details className="pcard-log">
        <summary className="small">{t('ppl.activity')}</summary>
        {p.activity.length === 0 ? <p className="small faint">{t('pg.control.logEmpty')}</p> : (
          <ol className="list">
            {p.activity.map((a, i) => (
              <li key={i} className="li small">
                <span className="faint nowrap">{a.when}</span>
                <span className="grow">{a.ok ? null : <span className="badge ban" style={{ marginRight: 6 }}>{t('pg.control.failed')}</span>}{a.action}{a.target ? <span className="muted"> {a.target}</span> : null}</span>
              </li>
            ))}
          </ol>
        )}
      </details>
    </article>
  );
}

export function PeopleAdmin({ people, invites, roles, me, delivery }: { people: PersonView[]; invites: InviteView[]; roles: RoleOption[]; me: number; delivery: 'link' | 'link_mail' }) {
  const router = useRouter();
  const { t } = useT();
  const shown = usePaged(people, t('settings.tab.people')), open = usePaged(invites, t('settings.tab.invitations'));
  const revoke = (email: string) => async (password: string) => {
    const r = await send('/api/users/invites', 'DELETE', { email, password });
    if (!r.ok) return r.error;
    router.refresh();
    return null;
  };
  return (
    <>
      <section className="card" aria-labelledby="invite-h">
        <div className="card-head"><h3 id="invite-h">{t('ppl.inviteTitle')}</h3><span className="faint small">{delivery === 'link_mail' ? t('ppl.deliveryMail') : t('ppl.deliveryLink')} · {t('ppl.seeInvitations')}</span></div>
        <InviteForm roles={roles} />
        {invites.length ? (
          <div className="list">
            {open.rows.map((i) => (
              <div key={i.email} className="li">
                <span className="grow ellipsis" title={i.email}>{i.email}</span>
                <span className="badge info">{t('ppl.invited')}</span>
                <span className="small muted">{t('ppl.inviteLine', { role: i.role ?? t('settings.lead.noRole'), when: i.expires })}</span>
                <StepUpButton label={t('ui.revoke')} buttonClass="btn xs" title={t('ppl.revokeTitle', { email: i.email })} description={t('ppl.revokeText')}
                  confirmLabel={t('ui.revoke')} variant="danger" onConfirm={revoke(i.email)} />
              </div>
            ))}
          </div>
        ) : <p className="card-foot">{t('ppl.noInvites')}</p>}
        {open.bar}
      </section>
      <div className="pcards">
        {shown.rows.map((p) => <PersonCard key={p.id} p={p} me={p.id === me} roles={roles} delivery={delivery} />)}
      </div>
      {shown.bar ? <section className="card">{shown.bar}</section> : null}
    </>
  );
}
