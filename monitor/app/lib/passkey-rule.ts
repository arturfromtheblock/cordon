// "Sign in only with a passkey" per role (Settings › Roles). Pure module: takes the database handle first.
//
// What the rule means for a person whose role has it:
//   - a session counts only when it was opened with a passkey; the right password alone is refused
//   - without any passkey (new person, after a reset) the password still opens a session, but it can do one thing only:
//     create the first passkey. That turns it into a full session.
//   - the last passkey cannot be removed; an admin's reset removes all of them (lib/tokens.ts), so a lost device leaves a
//     way in: new password by link, then a new passkey
// A passkey belongs to one address: those for the dashboard's usual one have rp NULL, those made for its own domain
// (Settings › Access) open only that one. "Without any passkey" means none for either address: whoever has one signs in with
// it, and the password alone creates none. Somebody who has only the one for the domain needs a reset for the usual address.
// Nobody can lock everybody out from the dashboard: switching on needs HTTPS, a passkey for every active person of the
// role and – for the own role – a session opened with a passkey. Way out on the server: sudo ./cordon.sh passkey-rule off
import type { DatabaseSync } from 'node:sqlite';
import { requireActiveAdmin } from './admin-rules.ts';
import { msg } from './messages.ts';
import { RoleError, withoutPasskey } from './roles.ts';
import { immediate } from './tx.ts';

export type SignInMethod = 'password' | 'passkey';
/** ok = as usual · enrol = may only create a passkey · ended = the session no longer counts */
export type SessionGate = 'ok' | 'enrol' | 'ended';

export function sessionGate(s: { rule: boolean; passkeys: number; method: string | null }): SessionGate {
  if (!s.rule) return 'ok';
  if (s.passkeys === 0) return 'enrol';
  return s.method === 'passkey' ? 'ok' : 'ended';
}

/** passkeys of this person, for whatever address */
export function passkeyCount(d: DatabaseSync, userId: number): number {
  return (d.prepare('SELECT COUNT(*) AS n FROM passkeys WHERE user_id = ?').get(userId) as { n: number }).n;
}
/** those for the dashboard's usual address */
const usualCount = (d: DatabaseSync, userId: number): number =>
  (d.prepare('SELECT COUNT(*) AS n FROM passkeys WHERE user_id = ? AND rp IS NULL').get(userId) as { n: number }).n;

const hasRule = (d: DatabaseSync, userId: number): boolean =>
  !!d.prepare('SELECT 1 FROM users u JOIN roles r ON r.id = u.role_id WHERE u.id = ? AND r.passkey_only = 1').get(userId);

/** may this person open a session with the right password */
export function passwordSignInAllowed(d: DatabaseSync, userId: number): boolean {
  return !hasRule(d, userId) || passkeyCount(d, userId) === 0;
}

/** does any role have the rule (the sign-in page explains it) */
export function anyPasskeyRule(d: DatabaseSync): boolean {
  return !!d.prepare('SELECT 1 FROM roles WHERE passkey_only = 1 LIMIT 1').get();
}

/** available: passkeys work here (HTTPS and host name); viaPasskey: the admin's own session was opened with one */
export function setPasskeyRule(d: DatabaseSync, actorId: number, roleId: number, o: { on: boolean; available: boolean; viaPasskey: boolean }): void {
  immediate(d, () => {
    requireActiveAdmin(d, actorId);
    if (!d.prepare('SELECT 1 FROM roles WHERE id = ?').get(roleId)) throw new RoleError('not_found', msg('err.role.notFound'));
    if (o.on) {
      if (!o.available) throw new RoleError('passkey_unavailable', msg('err.role.passkeyUnavailable'));
      const missing = withoutPasskey(d, roleId);
      if (missing.length) throw new RoleError('passkey_missing', msg('err.role.passkeyMissing', { list: missing.join(', ') }), missing.length);
      const own = d.prepare('SELECT 1 FROM users WHERE id = ? AND role_id = ?').get(actorId, roleId);
      if (own && !o.viaPasskey) throw new RoleError('passkey_session', msg('err.role.passkeySession'));
    }
    d.prepare('UPDATE roles SET passkey_only = ?, updated_at = ? WHERE id = ?').run(o.on ? 1 : 0, Date.now(), roleId);
    if (o.on) d.prepare("DELETE FROM sessions WHERE user_id IN (SELECT id FROM users WHERE role_id = ?) AND method IS NOT 'passkey'").run(roleId);
  });
}

/** Removes one passkey of this person; 'last' = refused, the role's rule needs it */
export function removePasskey(d: DatabaseSync, userId: number, id: string): 'removed' | 'not_found' | 'last' {
  return immediate(d, () => {
    const p = d.prepare('SELECT rp FROM passkeys WHERE id = ? AND user_id = ?').get(id, userId) as { rp: string | null } | undefined;
    if (!p) return 'not_found';
    if (hasRule(d, userId) && (passkeyCount(d, userId) <= 1 || (p.rp === null && usualCount(d, userId) <= 1))) return 'last';
    d.prepare('DELETE FROM passkeys WHERE id = ? AND user_id = ?').run(id, userId);
    return 'removed';
  });
}

/** Ends the sessions of a person that no longer count: the role needs a passkey, the person has one, and the session was
 *  opened without. Otherwise they would come back when the rule or the role changes again. Inside the caller's transaction. */
export function endPasswordSessions(d: DatabaseSync, userId: number): void {
  if (hasRule(d, userId) && passkeyCount(d, userId) > 0) d.prepare("DELETE FROM sessions WHERE user_id = ? AND method IS NOT 'passkey'").run(userId);
}

/** Stores a new passkey; the session it was created in (sessionId) proves from now on that the person holds one */
export function addPasskey(d: DatabaseSync, p: { id: string; userId: number; publicKey: Uint8Array; counter: number; transports: string | null; name: string; rp?: string | null }, sessionId: string, now: number = Date.now()): void {
  immediate(d, () => {
    const first = passkeyCount(d, p.userId) === 0, rule = hasRule(d, p.userId);
    // under the rule the password alone creates only the first one; another request may have been quicker
    const rp = p.rp ?? null;
    if (rule && !first && rp === null && !d.prepare("SELECT 1 FROM sessions WHERE id = ? AND user_id = ? AND method = 'passkey'").get(sessionId, p.userId)) {
      throw new Error('a passkey exists already; this session was not opened with it');
    }
    d.prepare('INSERT INTO passkeys(id, user_id, public_key, counter, transports, name, created_at, rp) VALUES (?,?,?,?,?,?,?,?)')
      .run(p.id, p.userId, p.publicKey, p.counter, p.transports, p.name, now, rp);
    if (first && rule && rp === null) d.prepare("UPDATE sessions SET method = 'passkey' WHERE id = ? AND user_id = ?").run(sessionId, p.userId);
  });
}
