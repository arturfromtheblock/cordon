// Loading a signed-in person with role and permissions. Pure SQL on a given handle (no framework imports),
// so tests can use it directly; lib/auth.ts wraps it for requests.
import crypto from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import { parsePermissions, PERMISSIONS, type Permission } from './permissions.ts';

/** The stored session id for a session cookie value: its SHA-256 as hex (the cookie itself is never stored) */
export function sessionIdOf(token: string): string {
  return crypto.createHash('sha256').update(token).digest('hex');
}

/** Sessions end 12 h after sign-in (no sliding expiry, see currentUser in lib/auth.ts) */
export const SESSION_MS = 12 * 3600000;

/** Options of the session cookie. SameSite=Lax, not Strict: Strict withholds the cookie when the dashboard is opened
 *  from a link, a home-screen icon or another app – Safari keeps that cross-site state even across reloads, so a valid
 *  session ended on the sign-in page. Lax still keeps the cookie off cross-site POSTs, and every change is guarded by
 *  the Origin check (originOk) anyway. */
export function sessionCookieOptions(secure: boolean) {
  return { httpOnly: true, sameSite: 'lax' as const, path: '/', secure, maxAge: SESSION_MS / 1000 };
}

/** The text login_failures stores for a failed sign-in, passkey or link attempt (lib/auth.ts recordFailure):
 *  trimmed, lower-case, at most 200 characters. */
export function failureKey(email: string): string {
  return email.trim().toLowerCase().slice(0, 200);
}

/** The key of a person's failed password prompts (step-up) in login_failures. It contains capital letters, which
 *  failureKey never leaves, and the column compares case-sensitively: no sign-in attempt, whatever email text an
 *  anonymous client sends, can add to this count and so lock a person out of every password-confirmed action. */
export function stepUpFailKey(userId: number): string {
  return `STEP-UP:${userId}`;
}

export interface User {
  id: number;
  email: string;
  must_change: number;
  role_id: number | null;
  role: string | null;           // role name; null = no role (no permissions)
  perms: Set<Permission>;
  passkeyOnly: boolean;          // the role allows sign-in only with a passkey (lib/passkey-rule.ts)
}

/** The person with their current role and permissions, read fresh on every call (a role change applies to the
 *  next request). null when unknown or blocked (disabled_at set). */
export function loadUser(d: DatabaseSync, id: number): User | null {
  const r = d.prepare(
    `SELECT u.id, u.email, u.must_change, u.role_id, r.name AS role, r.permissions, r.builtin, r.passkey_only
       FROM users u LEFT JOIN roles r ON r.id = u.role_id
      WHERE u.id = ? AND u.disabled_at IS NULL`,
  ).get(id) as { id: number; email: string; must_change: number; role_id: number | null; role: string | null; permissions: string | null; builtin: number | null; passkey_only: number | null } | undefined;
  if (!r) return null;
  // the built-in Admin role always has the whole catalogue, whatever its stored JSON says
  const perms = r.builtin === 1 ? new Set(PERMISSIONS.map((p) => p.key)) : parsePermissions(r.permissions);
  return { id: r.id, email: r.email, must_change: r.must_change, role_id: r.role_id, role: r.role, perms, passkeyOnly: r.passkey_only === 1 };
}
