// Failed password sign-ins per account, counted across all client addresses (lib/auth.ts tooManyFailures). Without it a
// client that rotates addresses could guess one account's password without bound: the other limits count per
// (account, address) and per address. A paused account refuses password sign-in (429) until its failures age out of
// the window, but never from the address of its last successful sign-in, and passkey sign-in is counted per address
// only – so an attacker cannot lock the person out of every way in. Unknown accounts are paused the same way.
import type { DatabaseSync } from 'node:sqlite';

export const MAX_FAILS_ACCOUNT = 20;
export const ACCOUNT_WINDOW_MS = 15 * 60000;

const keyOf = (email: string) => email.trim().toLowerCase().slice(0, 200); // as recordFailure stores it

/** failed sign-ins for this email text within the window, from any address */
export function accountFailures(d: DatabaseSync, email: string, now = Date.now()): number {
  return (d.prepare('SELECT COUNT(*) AS n FROM login_failures WHERE ts > ? AND email = ?').get(now - ACCOUNT_WINDOW_MS, keyOf(email)) as { n: number }).n;
}

/** true: password sign-in for this email is paused for a client at `ip` */
export function accountPaused(d: DatabaseSync, email: string, ip: string, now = Date.now()): boolean {
  if (accountFailures(d, email, now) < MAX_FAILS_ACCOUNT) return false;
  if (ip === '-') return true;
  const u = d.prepare('SELECT last_login_ip FROM users WHERE email = ?').get(keyOf(email)) as { last_login_ip: string | null } | undefined;
  return !(u && u.last_login_ip === ip);
}
