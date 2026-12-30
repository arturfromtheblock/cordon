// A fresh confirmation with one of the person's own passkeys, on top of the password, for what gives secrets away (the
// complete export, app/api/transfer). Whoever has a passkey has to use it: under an address where theirs does not work the
// action is refused, so a stolen password alone is not enough by taking another way in. Somebody without a passkey
// confirms with the password only. Adding and removing passkeys takes no more than the password, so root confirms on the server
// which ones count (cordon.sh secrets); with any other set the export is refused.
import { createHash } from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import { generateAuthenticationOptions, verifyAuthenticationResponse, type AuthenticationResponseJSON } from '@simplewebauthn/server';
import type { TKey } from './i18n/index.ts';

export interface Credential { id: string; public_key: Uint8Array; counter: number; transports: string | null }
export type Need = { kind: 'none' } | { kind: 'elsewhere' } | { kind: 'passkey'; list: Credential[] };
/** via: the dashboard's own domain when the request came through it, else null; a passkey opens only the address it was made for */
export function passkeyNeed(d: DatabaseSync, userId: number, via: string | null, enabled: boolean): Need {
  const all = d.prepare('SELECT id, public_key, counter, transports, rp FROM passkeys WHERE user_id = ?').all(userId) as unknown as (Credential & { rp: string | null })[];
  if (!all.length) return { kind: 'none' };
  const list = enabled ? all.filter((p) => p.rp === via) : [];
  return list.length ? { kind: 'passkey', list } : { kind: 'elsewhere' };
}

/** are the person's passkeys, for whatever address, and the password exactly those root confirmed with the release? An
 *  account that was no admin then is not in it at all. The entry for the password is written the same way in cordon.sh. */
export function samePasskeys(d: DatabaseSync, userId: number, released: readonly (readonly [number, string])[]): boolean {
  const u = d.prepare('SELECT pw_hash FROM users WHERE id = ?').get(userId) as { pw_hash: string } | undefined;
  if (!u) return false;
  const keys = (d.prepare('SELECT id FROM passkeys WHERE user_id = ?').all(userId) as { id: string }[]).map((p) => p.id);
  const now = [`.${createHash('sha256').update(u.pw_hash).digest('hex').slice(0, 16)}`, ...keys].sort();
  const then = released.filter(([p]) => p === userId).map(([, id]) => id).sort();
  return now.length === then.length && now.every((id, n) => id === then[n]);
}

const transports = (p: Credential) => (p.transports ? JSON.parse(p.transports) : undefined);
export const confirmOptions = (rpID: string, list: readonly Credential[]) =>
  generateAuthenticationOptions({ rpID, userVerification: 'required', allowCredentials: list.map((p) => ({ id: p.id, transports: transports(p) })) });

/** null = confirmed (and the passkey's counter is stored), otherwise the text to show */
export async function confirmProblem(d: DatabaseSync, userId: number, list: readonly Credential[], cfg: { rpID: string; origin: string }, taken: { challenge: string; user_id: number | null } | null, response: unknown): Promise<TKey | null> {
  // a challenge of the sign-in page belongs to nobody and does not count here
  if (!taken || taken.user_id !== userId) return 'err.passkey.expired';
  const r = response as AuthenticationResponseJSON | null, pk = list.find((p) => p.id === r?.id);
  if (!pk) return 'err.passkey.unknown';
  try {
    const v = await verifyAuthenticationResponse({
      response: r!, expectedChallenge: taken.challenge, expectedOrigin: cfg.origin, expectedRPID: cfg.rpID, requireUserVerification: true,
      credential: { id: pk.id, publicKey: new Uint8Array(pk.public_key), counter: pk.counter, transports: transports(pk) },
    });
    if (!v.verified) return 'err.passkey.verify';
    d.prepare('UPDATE passkeys SET counter = ?, last_used = ? WHERE id = ?').run(v.authenticationInfo.newCounter, Date.now(), pk.id);
    return null;
  } catch { return 'err.passkey.verify'; }
}
