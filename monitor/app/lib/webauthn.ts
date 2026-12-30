// Passkeys (WebAuthn). Only available over HTTPS with a host name (MONITOR_HOSTNAME + certificate, see launch.mjs):
// browsers refuse passkeys on plain HTTP and on bare IP addresses.
import crypto from 'node:crypto';
import { cookies } from 'next/headers';
import { all, db, get, run } from './db';
import { AuthChallengePool } from './challenge-pool';
import { portSuffix } from './hosted.ts';
import type { TKey } from './i18n';

const CHALLENGE_COOKIE = 'cordon_wa';
const CHALLENGE_MS = 5 * 60000;

/** via: the dashboard's own domain when the request came through it (lib/access.ts), else null = the usual address.
 *  `reasonKey`: dictionary key of the reason, for screens and API answers */
export function passkeyConfig(via: string | null = null): { enabled: boolean; rpID: string; origin: string; reasonKey: TKey | null } {
  if (via) return { enabled: true, rpID: via, origin: `https://${via}`, reasonKey: null };
  const host = (process.env.MONITOR_HOSTNAME || '').trim().toLowerCase();
  if (process.env.CORDON_TLS !== '1' || !host) {
    return host
      ? { enabled: false, rpID: '', origin: '', reasonKey: 'passkey.noHttps' }
      : { enabled: false, rpID: '', origin: '', reasonKey: 'passkey.noHost' };
  }
  return { enabled: true, rpID: host, origin: `https://${host}${portSuffix(true)}`, reasonKey: null };
}

export interface PasskeyRow { id: string; user_id: number; public_key: Uint8Array; counter: number; transports: string | null; name: string; created_at: number; last_used: number | null; rp: string | null }
export function userPasskeys(userId: number) {
  return all<PasskeyRow>('SELECT id, name, created_at, last_used, rp FROM passkeys WHERE user_id = ? ORDER BY created_at', userId)
    .map((p) => ({ id: p.id, name: p.name, created_at: p.created_at, last_used: p.last_used, rp: p.rp }));
}
/** a passkey opens only the address it was made for */
export function passkeyById(id: string, via: string | null = null) {
  return get<PasskeyRow>('SELECT * FROM passkeys WHERE id = ? AND rp IS ?', id, via);
}

const authPool = new AuthChallengePool();

/** Stores a challenge for 5 minutes; the browser only gets a random handle in an httpOnly cookie.
 *  `ip`: client address of an anonymous sign-in challenge (kind 'auth'), for the room rule of lib/challenge-pool.ts */
export async function saveChallenge(kind: 'reg' | 'auth', challenge: string, userId: number | null, ip = '-') {
  const now = Date.now();
  run('DELETE FROM webauthn_challenges WHERE expires_at < ?', now);
  // per kind: anonymous sign-in challenges must not use up the pool for (signed-in) passkey registration.
  // A full sign-in pool makes room (the largest holder loses its oldest) instead of refusing everybody.
  if (kind === 'auth') authPool.makeRoom(db());
  else {
    // one open registration per person: starting again replaces the last one, so nobody fills the pool for the others
    run('DELETE FROM webauthn_challenges WHERE kind = ? AND user_id IS ?', kind, userId);
    const open = get<{ n: number }>('SELECT COUNT(*) AS n FROM webauthn_challenges WHERE kind = ?', kind)!.n;
    if (open > 500) throw new Error('Too many sign-in attempts at the moment – please wait a few minutes');
  }
  const token = crypto.randomBytes(32).toString('base64url');
  const id = crypto.createHash('sha256').update(token).digest('hex');
  run('INSERT INTO webauthn_challenges(id, kind, user_id, challenge, expires_at) VALUES (?,?,?,?,?)',
    id, kind, userId, challenge, now + CHALLENGE_MS);
  if (kind === 'auth') authPool.add(id, ip);
  (await cookies()).set(CHALLENGE_COOKIE, token, { httpOnly: true, sameSite: 'strict', secure: true, path: '/api', maxAge: CHALLENGE_MS / 1000 });
}

/**
 * Anonymous sign-in challenges per client address: at most ANON_PER_IP within the challenge lifetime. Without it a
 * single client could fill the shared pool (above) with its own challenges.
 * In memory is enough – one process, and the window is only 5 minutes.
 */
const ANON_PER_IP = 20;
const anon = new Map<string, number[]>();
export function anonChallengeAllowed(ip: string, now = Date.now()): boolean {
  const recent = (anon.get(ip) ?? []).filter((t) => now - t < CHALLENGE_MS);
  if (recent.length >= ANON_PER_IP) { anon.set(ip, recent); return false; }
  recent.push(now); anon.set(ip, recent);
  if (anon.size > 5000) for (const [k, v] of anon) if (!v.some((t) => now - t < CHALLENGE_MS)) anon.delete(k);
  return true;
}

/** Takes the challenge once (deleted on read) */
export async function takeChallenge(kind: 'reg' | 'auth'): Promise<{ challenge: string; user_id: number | null } | null> {
  const c = await cookies();
  const token = c.get(CHALLENGE_COOKIE)?.value;
  c.delete(CHALLENGE_COOKIE);
  if (!token) return null;
  const id = crypto.createHash('sha256').update(token).digest('hex');
  const row = get<{ kind: string; user_id: number | null; challenge: string; expires_at: number }>('SELECT * FROM webauthn_challenges WHERE id = ?', id);
  run('DELETE FROM webauthn_challenges WHERE id = ?', id);
  if (!row || row.kind !== kind || row.expires_at < Date.now()) return null;
  return { challenge: row.challenge, user_id: row.user_id };
}

/** Stable, non-personal WebAuthn user handle */
export const userHandle = (userId: number) => new Uint8Array(crypto.createHash('sha256').update(`edge-monitor-user-${userId}`).digest()).slice(0, 16);
