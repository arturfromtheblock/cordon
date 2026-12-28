'use client';
// Settings › Roles (admin only): one card per role with a switch per permission, the number of people with it, and
// save/delete behind your password. The Admin role is built in and shown locked; other roles never get `admin`.
// Every role, Admin included, can be limited to sign-in with a passkey (lib/passkey-rule.ts).
import { useState } from 'react';
import { useRouter } from 'next/navigation';
import { PERMISSIONS, type Permission } from '@/lib/permissions';
import { StepUpButton, send, useStepUpSkip } from './StepUp';
import { useT } from '@/lib/i18n/client';

export interface RoleView { id: number; name: string; permissions: Permission[]; builtin: boolean; people: number; passkeyOnly: boolean; withoutPasskey: string[] }
/** can passkeys be used here at all, the own role, and whether the own session was opened with a passkey */
export interface PasskeyView { enabled: boolean; reason: string | null; ownRole: number | null; viaPasskey: boolean }

const EDITABLE = PERMISSIONS.filter((p) => p.key !== 'admin');

function Switches({ id, perms, locked, onToggle }: { id: string; perms: Permission[]; locked: boolean; onToggle?: (k: Permission) => void }) {
  const { t } = useT();
  const list = locked ? PERMISSIONS : EDITABLE;
  // the badge follows Settings › System › Password prompt
  const skip: readonly string[] = useStepUpSkip();
  return (
    <div className="perms">
      {list.map((p) => (
        <label key={p.key} className="toggle-row" htmlFor={`${id}-${p.key}`}>
          <input id={`${id}-${p.key}`} type="checkbox" role="switch" className="switch" checked={perms.includes(p.key)} disabled={locked}
            onChange={() => onToggle?.(p.key)} />
          <span className="perm-t">
            <span>{t(p.labelKey)}{p.password && !skip.includes(p.key) ? <span className="badge neutral" style={{ marginLeft: 8 }}>{t('rol.askPassword')}</span> : null}</span>
            <span className="small faint">{t(p.helpKey)}</span>
          </span>
        </label>
      ))}
    </div>
  );
}

/** "Sign in only with a passkey" of one role: state, what is still missing, and the switch behind the password */
function PasskeyRule({ role, pk }: { role: RoleView; pk: PasskeyView }) {
  const router = useRouter();
  const { t } = useT();
  const on = role.passkeyOnly;
  const blocked = on ? null
    : !pk.enabled ? t('rol.pkNoHttps', { reason: pk.reason ?? '' })
    : role.withoutPasskey.length ? t('rol.pkMissing', { list: role.withoutPasskey.join(', ') })
    : pk.ownRole === role.id && !pk.viaPasskey ? t('rol.pkSession') : null;
  const change = async (password: string) => {
    const r = await send('/api/roles', 'PATCH', { id: role.id, passkeyOnly: !on, password });
    if (!r.ok) return r.error;
    router.refresh();
    return null;
  };
  return (
    <div className="rcard-pk">
      <span className="perm-t">
        <span>{t('rol.pkTitle')} <span className={`badge ${on ? 'ok' : 'neutral'}`} style={{ marginLeft: 8 }}>{t(on ? 'pg.settings.on' : 'pg.settings.off')}</span></span>
        <span className="small faint">{blocked ?? t(on ? 'rol.pkHelpOn' : 'rol.pkHelp')}</span>
      </span>
      <StepUpButton label={t(on ? 'rol.pkOff' : 'rol.pkOn')} buttonClass="btn sm" disabled={!!blocked} hint={blocked ?? undefined}
        title={t(on ? 'rol.pkOffTitle' : 'rol.pkOnTitle', { name: role.name })} description={t(on ? 'rol.pkOffText' : 'rol.pkOnText')}
        confirmLabel={t(on ? 'rol.pkOffConfirm' : 'rol.pkOnConfirm')} onConfirm={change} />
    </div>
  );
}

function RoleCard({ role, pk, onCancelNew }: { role: RoleView | null; pk: PasskeyView; onCancelNew?: () => void }) {
  const router = useRouter();
  const { t } = useT();
  const isNew = role === null;
  const locked = !!role?.builtin;
  const [name, setName] = useState(role?.name ?? '');
  const [perms, setPerms] = useState<Permission[]>(role?.permissions ?? []);
  const [msg, setMsg] = useState<string | null>(null);
  const dirty = isNew || name.trim() !== role.name || perms.slice().sort().join() !== role.permissions.slice().sort().join();
  const toggle = (k: Permission) => setPerms((p) => (p.includes(k) ? p.filter((x) => x !== k) : [...p, k]));
  const save = async (password: string) => {
    const r = isNew
      ? await send('/api/roles', 'POST', { name, permissions: perms, password })
      : await send('/api/roles', 'PATCH', { id: role.id, name, permissions: perms, password });
    if (!r.ok) return r.error;
    if (isNew) onCancelNew?.(); else setMsg(t('rol.saved'));
    router.refresh();
    return null;
  };
  const remove = async (password: string) => {
    const r = await send('/api/roles', 'DELETE', { id: role!.id, password });
    if (!r.ok) return r.error;
    router.refresh();
    return null;
  };
  const cardId = `role-${role?.id ?? 'new'}`;
  return (
    <article className="card rcard" aria-label={isNew ? t('rol.newButton') : role.name}>
      <header className="rcard-h">
        {locked ? <h3>{role!.name}</h3> : (
          <span className="field" style={{ flex: '1 1 180px' }}>
            <label htmlFor={`${cardId}-name`} className="sr-only">{t('rol.nameLabel')}</label>
            <input id={`${cardId}-name`} className="input sm" maxLength={40} required placeholder={t('rol.nameLabel')} value={name} onChange={(e) => { setName(e.target.value); setMsg(null); }} />
          </span>
        )}
        {isNew ? <span className="badge info">{t('rol.new')}</span> : <span className="small muted nowrap">{role.people === 1 ? t('rol.personOne') : t('rol.people', { n: role.people })}</span>}
        {locked ? <span className="badge neutral">{t('rol.builtIn')}</span> : null}
      </header>
      <Switches id={cardId} perms={locked ? PERMISSIONS.map((p) => p.key) : perms} locked={locked} onToggle={(k) => { toggle(k); setMsg(null); }} />
      {role ? <PasskeyRule role={role} pk={pk} /> : null}
      {locked ? <p className="small faint">{t('rol.adminFixed')}</p> : (
        <div className="rcard-acts">
          <StepUpButton label={isNew ? t('rol.createButton') : t('invs.saveButton')} buttonClass="btn sm primary" disabled={!dirty || !name.trim()}
            title={isNew ? t('rol.createTitle', { name: name.trim() }) : t('rol.saveTitle', { name: name.trim() })} confirmLabel={isNew ? t('rol.createConfirm') : t('ui.save')} onConfirm={save}
            description={perms.length ? t('rol.permissions', { list: EDITABLE.filter((p) => perms.includes(p.key)).map((p) => t(p.labelKey)).join(', ') }) : t('rol.readOnly')} />
          {isNew ? <button type="button" className="btn sm ghost" onClick={onCancelNew}>{t('ui.cancel')}</button> : (
            <>
              {dirty ? <button type="button" className="btn sm ghost" onClick={() => { setName(role.name); setPerms(role.permissions); }}>{t('ui.discard')}</button> : null}
              <StepUpButton label={t('rol.deleteButton')} buttonClass="btn sm danger" title={t('rol.deleteTitle', { name: role.name })} variant="danger" confirmLabel={t('ui.delete')}
                disabled={role.people > 0} hint={role.people > 0 ? t('rol.deleteHint') : undefined}
                description={t('rol.deleteText')} onConfirm={remove} />
            </>
          )}
          {msg ? <span className="success small" role="status">{msg}</span> : null}
        </div>
      )}
    </article>
  );
}

export function RolesAdmin({ roles, passkeys }: { roles: RoleView[]; passkeys: PasskeyView }) {
  const { t } = useT();
  const [adding, setAdding] = useState(false);
  return (
    <>
      <div className="rcards">
        {roles.map((r) => <RoleCard key={r.id} role={r} pk={passkeys} />)}
        {adding ? <RoleCard role={null} pk={passkeys} onCancelNew={() => setAdding(false)} /> : null}
      </div>
      {adding ? null : <button type="button" className="btn" style={{ alignSelf: 'flex-start' }} onClick={() => setAdding(true)}>{t('rol.newButton')}</button>}
    </>
  );
}
