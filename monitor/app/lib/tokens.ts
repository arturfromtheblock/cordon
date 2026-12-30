// One-time tokens for invitations and admin-forced password resets.
// Only the SHA-256 of a token is stored; tokens are valid 24 h and single use. All functions take the database
// handle first (routes pass db()), so tests can use a temp database. Pure modules only.
import crypto from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import { requireActiveAdmin, target } from './admin-rules.ts';
import { emailOk } from './email.ts';
import { hashPassword, passwordProblem } from './password-rules.ts';
import { immediate } from './tx.ts';
import { KeyedError } from './messages.ts';
import { ROLE_ADMIN } from './schema.ts';

export const TOKEN_TTL_MS = 24 * 3600000;

export type TokenKind = 'invite' | 'reset';
export type TokenErrorCode = 'invalid' | 'exists' | 'role' | 'email' | 'disabled';

export class TokenError extends Error {
  code: TokenErrorCode;
  constructor(code: TokenErrorCode) {
    super(code);
    this.name = 'TokenError';
    this.code = code;
  }
}

const hashToken = (t: string) => crypto.createHash('sha256').update(String(t)).digest('hex');

interface TokenRow {
  id: string; email: string; user_id: number | null; role_id: number | null; role: string | null;
  expires_at: number; used_at: number | null; disabled_at: number | null; issuer_ok: number;
}

/** The token row when it is of this kind, unused, not expired, its creator (created_by) is still an active admin and
 *  (reset) its user exists and is not disabled. The creator check covers links of an admin who was demoted, locked or
 *  removed (revokeIssuedBy withdraws those too; this also catches older rows and races). */
function findOpen(d: DatabaseSync, kind: TokenKind, token: string, now: number): TokenRow | null {
  if (typeof token !== 'string' || token.length === 0 || token.length > 200) return null;
  const r = d.prepare(
    `SELECT t.id, t.email, t.user_id, t.role_id, t.expires_at, t.used_at, u.disabled_at,
            CASE t.kind WHEN 'reset' THEN ur.name ELSE ir.name END AS role,
            EXISTS (SELECT 1 FROM users i WHERE i.email = t.created_by AND i.role_id = ? AND i.disabled_at IS NULL) AS issuer_ok
       FROM user_tokens t
       LEFT JOIN users u ON u.id = t.user_id
       LEFT JOIN roles ur ON ur.id = u.role_id
       LEFT JOIN roles ir ON ir.id = t.role_id
      WHERE t.id = ? AND t.kind = ?`,
  ).get(ROLE_ADMIN, hashToken(token), kind) as TokenRow | undefined;
  if (!r || r.used_at !== null || r.expires_at < now || !r.issuer_ok) return null;
  if (kind === 'reset' && (r.user_id === null || r.disabled_at !== null)) return null;
  return r;
}

/** Inside the caller's transaction, after requireActiveAdmin: created_by is the actor's stored address, so the
 *  creator check of findOpen and revokeIssuedBy match it */
function insertToken(d: DatabaseSync, kind: TokenKind, f: { email: string; userId: number | null; roleId: number | null; actorId: number }, now: number) {
  const token = crypto.randomBytes(32).toString('base64url');
  const expiresAt = now + TOKEN_TTL_MS;
  const by = (d.prepare('SELECT email FROM users WHERE id = ?').get(f.actorId) as { email: string }).email;
  d.prepare('INSERT INTO user_tokens(id, kind, email, user_id, role_id, created_by, created_at, expires_at) VALUES (?,?,?,?,?,?,?,?)')
    .run(hashToken(token), kind, f.email, f.userId, f.roleId, by, now, expiresAt);
  return { token, expiresAt };
}

/** Invitation by an admin. The actor is checked again inside the transaction ('not_admin'), like every admin action. */
export function createInvite(d: DatabaseSync, a: { actorId: number; email: string; roleId: number }, now: number = Date.now()): { token: string; expiresAt: number } {
  const email = String(a.email ?? '').trim().toLowerCase();
  if (!emailOk(email)) throw new TokenError('email');
  return immediate(d, () => {
    requireActiveAdmin(d, a.actorId);
    if (d.prepare('SELECT 1 FROM users WHERE email = ?').get(email)) throw new TokenError('exists');
    if (!d.prepare('SELECT 1 FROM roles WHERE id = ?').get(a.roleId)) throw new TokenError('role');
    d.prepare("DELETE FROM user_tokens WHERE kind = 'invite' AND email = ? AND used_at IS NULL").run(email);
    return insertToken(d, 'invite', { email, userId: null, roleId: a.roleId, actorId: a.actorId }, now);
  });
}

/** Admin-forced reset. The same in-transaction checks as the other admin actions (lib/admin-rules.ts): not on
 *  yourself ('self'), only by an active admin ('not_admin'), unknown person 'not_found' – then 'disabled'. */
export function createReset(d: DatabaseSync, a: { actorId: number; userId: number }, now: number = Date.now()): { token: string; expiresAt: number } {
  return immediate(d, () => {
    const u = target(d, a.actorId, a.userId);
    // a disabled person's reset link would be unusable anyway (findOpen); refuse before touching the password
    if (u.disabled_at !== null) throw new TokenError('disabled');
    d.prepare("UPDATE users SET pw_hash = 'disabled$', must_change = 1, updated_at = ? WHERE id = ?").run(now, a.userId);
    d.prepare('DELETE FROM sessions WHERE user_id = ?').run(a.userId);
    d.prepare("DELETE FROM user_tokens WHERE kind = 'reset' AND user_id = ? AND used_at IS NULL").run(a.userId);
    // role with "only with a passkey" (lib/passkey-rule.ts): as long as an old passkey exists the new password would be
    // refused, and the usual reason for a reset there is a lost device – the person creates a new one after the link
    d.prepare('DELETE FROM passkeys WHERE user_id = ? AND EXISTS (SELECT 1 FROM roles r WHERE r.id = ? AND r.passkey_only = 1)').run(a.userId, u.role_id);
    // the dashboard's own domain opens with a passkey alone: whoever holds the old device must not come in there after a reset
    d.prepare('DELETE FROM passkeys WHERE user_id = ? AND rp IS NOT NULL').run(a.userId);
    d.prepare('DELETE FROM access_links WHERE user_id = ?').run(a.userId);
    return insertToken(d, 'reset', { email: u.email.toLowerCase(), userId: a.userId, roleId: null, actorId: a.actorId }, now);
  });
}

/** Sets a person's own password (the route checks the rules) and invalidates their open reset links, so a reset
 *  link cannot be used after the password was set another way (e.g. passkey sign-in, then the must_change dialog). */
export function setUserPassword(d: DatabaseSync, userId: number, password: string, now: number = Date.now()): void {
  immediate(d, () => {
    d.prepare('UPDATE users SET pw_hash = ?, must_change = 0, updated_at = ? WHERE id = ?').run(hashPassword(password), now, userId);
    d.prepare('DELETE FROM access_links WHERE user_id = ?').run(userId);
    revokeResets(d, userId);
  });
}

/** What the link page shows before the password is set; null when the token is not (or no longer) usable */
export function peekToken(d: DatabaseSync, kind: TokenKind, token: string, now: number = Date.now()): { email: string; role: string | null } | null {
  const r = findOpen(d, kind, token, now);
  return r ? { email: r.email, role: r.role } : null;
}

export function redeemInvite(d: DatabaseSync, token: string, password: string, now: number = Date.now()): { userId: number } {
  return immediate(d, () => {
    const t = findOpen(d, 'invite', token, now);
    if (!t) throw new TokenError('invalid');
    const problem = passwordProblem(password, t.email);
    if (problem) throw new KeyedError(problem.key, problem.vars);
    if (d.prepare('SELECT 1 FROM users WHERE email = ?').get(t.email)) throw new TokenError('exists');
    if (t.role_id !== null && !d.prepare('SELECT 1 FROM roles WHERE id = ?').get(t.role_id)) throw new TokenError('role');
    const r = d.prepare('INSERT INTO users(email, pw_hash, must_change, created_at, updated_at, role_id) VALUES (?,?,0,?,?,?)')
      .run(t.email, hashPassword(password), now, now, t.role_id);
    d.prepare('UPDATE user_tokens SET used_at = ? WHERE id = ?').run(now, t.id);
    return { userId: Number(r.lastInsertRowid) };
  });
}

export function redeemReset(d: DatabaseSync, token: string, password: string, now: number = Date.now()): { userId: number } {
  return immediate(d, () => {
    const t = findOpen(d, 'reset', token, now);
    if (!t || t.user_id === null) throw new TokenError('invalid');
    const problem = passwordProblem(password, t.email);
    if (problem) throw new KeyedError(problem.key, problem.vars);
    d.prepare('UPDATE users SET pw_hash = ?, must_change = 0, updated_at = ? WHERE id = ?').run(hashPassword(password), now, t.user_id);
    d.prepare('DELETE FROM sessions WHERE user_id = ?').run(t.user_id);
    d.prepare('UPDATE user_tokens SET used_at = ? WHERE id = ?').run(now, t.id);
    return { userId: t.user_id };
  });
}

/** Withdraws the open invitation for this address; true when there was one */
export function revokeInvite(d: DatabaseSync, email: string): boolean {
  const r = d.prepare("DELETE FROM user_tokens WHERE kind = 'invite' AND email = ? AND used_at IS NULL")
    .run(String(email ?? '').trim().toLowerCase());
  return Number(r.changes) > 0;
}

/** Invalidates the open reset tokens of a person (when they are disabled or set a password); returns how many were removed */
export function revokeResets(d: DatabaseSync, userId: number): number {
  const r = d.prepare("DELETE FROM user_tokens WHERE kind = 'reset' AND user_id = ? AND used_at IS NULL").run(userId);
  return Number(r.changes);
}

/** Withdraws the open invitation and reset links a person created (when they stop being an active admin: demoted,
 *  locked or removed); returns how many were removed. Runs inside the caller's transaction. */
export function revokeIssuedBy(d: DatabaseSync, email: string): number {
  const r = d.prepare('DELETE FROM user_tokens WHERE created_by = ? COLLATE NOCASE AND used_at IS NULL').run(email);
  return Number(r.changes);
}
