// User administration rules: role change, disable/enable, remove, sign-out, plus the People/Invitations/activity lists.
// Every mutation checks and changes inside one BEGIN IMMEDIATE transaction, so two admins demoting each other at
// the same moment cannot both succeed (the second waits for the write lock and then sees the first change).
// Functions take the database handle first (routes pass db()); they write no audit rows – the routes do. Pure module.
import type { DatabaseSync } from 'node:sqlite';
import { AdminRuleError, requireActiveAdmin, target, type Target } from './admin-rules.ts';
import { appearanceKey } from './appearance.ts';
import { localeKey } from './i18n/index.ts';
import { endPasswordSessions } from './passkey-rule.ts';
import { ROLE_ADMIN } from './schema.ts';
import { revokeIssuedBy, revokeResets } from './tokens.ts';
import { immediate } from './tx.ts';

export { AdminRuleError, type AdminRuleCode } from './admin-rules.ts';

export interface PersonSession { id: string; agent: string | null; ip: string | null; created_at: number; last_seen: number | null }
export interface Person {
  id: number; email: string; role_id: number | null; role: string | null;
  status: 'active' | 'disabled' | 'must_change';
  last_login_at: number | null; last_login_ip: string | null;
  passkeys: number; sessions: PersonSession[];
}
export interface Invite { email: string; role: string | null; expires_at: number }
export interface ActivityRow { ts: number; action: string; target: string | null; ok: boolean }

/** Length of the session-id prefix shown in session lists: enough to address one session, useless as a cookie */
export const SESSION_PREFIX = 12;
const SESSION_PREFIX_RE = /^[0-9a-f]{12}$/;

/** true for exactly SESSION_PREFIX lowercase hex characters (no LIKE wildcards can get through) */
export function isSessionPrefix(v: unknown): v is string {
  return typeof v === 'string' && SESSION_PREFIX_RE.test(v);
}

/** Columns of a listed session; the id is cut to its prefix */
const SESSION_COLUMNS = `substr(id, 1, ${SESSION_PREFIX}) AS id, agent, ip, created_at, last_seen`;

/** Refuses a change that removes the last active admin (caller has decided the change removes t's admin rights).
 *  Defence in depth: unreachable through the public functions, because target() already requires the actor to be
 *  another active admin – so removing t always leaves at least the actor. Kept in case that rule ever changes. */
function guardLastAdmin(d: DatabaseSync, t: Target) {
  if (t.role_id !== ROLE_ADMIN || t.disabled_at !== null) return;
  const { n } = d.prepare('SELECT COUNT(*) AS n FROM users WHERE role_id = ? AND disabled_at IS NULL').get(ROLE_ADMIN) as { n: number };
  if (n <= 1) throw new AdminRuleError('last_admin');
}

export function setRole(d: DatabaseSync, actorId: number, userId: number, roleId: number, now: number = Date.now()): void {
  immediate(d, () => {
    const t = target(d, actorId, userId);
    if (!d.prepare('SELECT 1 FROM roles WHERE id = ?').get(roleId)) throw new AdminRuleError('role');
    if (roleId !== ROLE_ADMIN) guardLastAdmin(d, t);
    d.prepare('UPDATE users SET role_id = ?, updated_at = ? WHERE id = ?').run(roleId, now, userId);
    endPasswordSessions(d, userId);
    // no longer an admin: the invitation and reset links they created go too (lib/tokens.ts findOpen checks it again)
    if (roleId !== ROLE_ADMIN) revokeIssuedBy(d, t.email);
  });
}

/** Sets disabled_at (keeps an earlier one), ends all sessions, invalidates open reset and passkey links for the person and the
 *  invitation and reset links the person created */
export function disableUser(d: DatabaseSync, actorId: number, userId: number, now: number = Date.now()): void {
  immediate(d, () => {
    const t = target(d, actorId, userId);
    guardLastAdmin(d, t);
    d.prepare('UPDATE users SET disabled_at = COALESCE(disabled_at, ?), updated_at = ? WHERE id = ?').run(now, now, userId);
    d.prepare('DELETE FROM sessions WHERE user_id = ?').run(userId);
    revokeResets(d, userId);
    d.prepare('DELETE FROM access_links WHERE user_id = ?').run(userId);
    revokeIssuedBy(d, t.email);
  });
}

export function enableUser(d: DatabaseSync, actorId: number, userId: number, now: number = Date.now()): void {
  immediate(d, () => {
    target(d, actorId, userId);
    d.prepare('UPDATE users SET disabled_at = NULL, updated_at = ? WHERE id = ?').run(now, userId);
  });
}

/** Settings keys that belong to one person (appearance, language); removed together with the person */
const userSettingKeys = (userId: number) => [appearanceKey(userId), localeKey(userId)];

/** Deletes the user; sessions, passkeys and tokens go by cascade, audit rows stay; per-person settings go too, and so
 *  do the open invitation and reset links the person created (no cascade: created_by is an address) */
export function removeUser(d: DatabaseSync, actorId: number, userId: number): void {
  immediate(d, () => {
    const t = target(d, actorId, userId);
    guardLastAdmin(d, t);
    d.prepare('DELETE FROM webauthn_challenges WHERE user_id = ?').run(userId); // no FK on this table
    revokeIssuedBy(d, t.email);
    for (const k of userSettingKeys(userId)) d.prepare('DELETE FROM settings WHERE key = ?').run(k);
    d.prepare('DELETE FROM users WHERE id = ?').run(userId);
  });
}

/**
 * Ends all sessions of a person, or the one whose id starts with sessionId (the 12-hex prefix from listPeople).
 * Returns how many sessions were ended. An unknown user or a malformed prefix is 'not_found'. For the own account
 * (api/sessions); an admin ending someone else's sessions goes through adminSignOut.
 */
export function signOutUser(d: DatabaseSync, userId: number, sessionId?: string): number {
  return endSessions(d, null, userId, sessionId);
}

/** signOutUser by an admin: the actor is re-checked inside the transaction ('not_admin'), like the other admin actions */
export function adminSignOut(d: DatabaseSync, actorId: number, userId: number, sessionId?: string): number {
  return endSessions(d, actorId, userId, sessionId);
}

function endSessions(d: DatabaseSync, actorId: number | null, userId: number, sessionId?: string): number {
  if (sessionId !== undefined && !isSessionPrefix(sessionId)) {
    throw new AdminRuleError('not_found');
  }
  return immediate(d, () => {
    if (actorId !== null) requireActiveAdmin(d, actorId);
    if (!d.prepare('SELECT 1 FROM users WHERE id = ?').get(userId)) throw new AdminRuleError('not_found');
    const r = sessionId === undefined
      ? d.prepare('DELETE FROM sessions WHERE user_id = ?').run(userId)
      : d.prepare("DELETE FROM sessions WHERE user_id = ? AND id LIKE ? || '%'").run(userId, sessionId);
    return Number(r.changes);
  });
}

export function signOutOthers(d: DatabaseSync, userId: number, keepId: string): number {
  return Number(d.prepare('DELETE FROM sessions WHERE user_id = ? AND id <> ?').run(userId, keepId).changes);
}

/** One person's live sessions, newest first, in the same shape as listPeople */
export function sessionsOf(d: DatabaseSync, userId: number, now: number = Date.now()): PersonSession[] {
  const rows = d.prepare(
    `SELECT ${SESSION_COLUMNS} FROM sessions WHERE user_id = ? AND expires_at > ? ORDER BY created_at DESC, id`,
  ).all(userId, now) as unknown as PersonSession[];
  return rows.map((s) => ({ id: s.id, agent: s.agent, ip: s.ip, created_at: s.created_at, last_seen: s.last_seen }));
}

/** sessionsOf with a current flag on the session whose full id is currentId (Settings → Your sessions) */
export function ownSessions(d: DatabaseSync, userId: number, currentId: string, now: number = Date.now()): (PersonSession & { current: boolean })[] {
  const mine = currentId.slice(0, SESSION_PREFIX);
  return sessionsOf(d, userId, now).map((s) => ({ ...s, current: s.id === mine }));
}

interface PersonRow {
  id: number; email: string; role_id: number | null; role: string | null; must_change: number; disabled_at: number | null;
  last_login_at: number | null; last_login_ip: string | null; passkeys: number;
}
interface SessionRow extends PersonSession { user_id: number }

/** Everyone with role, status, last sign-in, passkey count and live sessions (newest first); never hashes or full session ids */
export function listPeople(d: DatabaseSync, now: number = Date.now()): Person[] {
  const rows = d.prepare(
    `SELECT u.id, u.email, u.role_id, r.name AS role, u.must_change, u.disabled_at, u.last_login_at, u.last_login_ip,
            (SELECT COUNT(*) FROM passkeys p WHERE p.user_id = u.id) AS passkeys
       FROM users u LEFT JOIN roles r ON r.id = u.role_id
      ORDER BY u.email COLLATE NOCASE`,
  ).all() as unknown as PersonRow[];
  const sessions = d.prepare(
    `SELECT user_id, ${SESSION_COLUMNS} FROM sessions WHERE expires_at > ? ORDER BY created_at DESC, id`,
  ).all(now) as unknown as SessionRow[];
  const byUser = new Map<number, PersonSession[]>();
  for (const s of sessions) {
    const list = byUser.get(s.user_id) ?? [];
    list.push({ id: s.id, agent: s.agent, ip: s.ip, created_at: s.created_at, last_seen: s.last_seen });
    byUser.set(s.user_id, list);
  }
  return rows.map((u) => ({
    id: u.id,
    email: u.email,
    role_id: u.role_id,
    role: u.role,
    status: u.disabled_at !== null ? 'disabled' : u.must_change ? 'must_change' : 'active',
    last_login_at: u.last_login_at,
    last_login_ip: u.last_login_ip,
    passkeys: Number(u.passkeys),
    sessions: byUser.get(u.id) ?? [],
  }));
}

/** Open invitations (unused, not expired) with the role name, soonest expiry first */
export function listInvites(d: DatabaseSync, now: number = Date.now()): Invite[] {
  const rows = d.prepare(
    `SELECT t.email, r.name AS role, t.expires_at
       FROM user_tokens t LEFT JOIN roles r ON r.id = t.role_id
      WHERE t.kind = 'invite' AND t.used_at IS NULL AND t.expires_at > ?
      ORDER BY t.expires_at, t.email`,
  ).all(now) as unknown as Invite[];
  return rows.map((r) => ({ email: r.email, role: r.role, expires_at: r.expires_at }));
}

/** The latest audit entries this person made (actor = email), newest first */
export function activity(d: DatabaseSync, email: string, limit: number = 10): ActivityRow[] {
  const max = Math.min(Math.max(Math.trunc(Number(limit)) || 10, 1), 100);
  const rows = d.prepare(
    'SELECT ts, action, target, ok FROM audit WHERE actor = ? COLLATE NOCASE ORDER BY ts DESC, id DESC LIMIT ?',
  ).all(String(email ?? ''), max) as unknown as { ts: number; action: string; target: string | null; ok: number }[];
  return rows.map((r) => ({ ts: r.ts, action: r.action, target: r.target, ok: r.ok === 1 }));
}
