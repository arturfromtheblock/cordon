// Password hashing and rules. Pure (node:crypto only), so tests and lib/tokens.ts can use it;
// lib/auth.ts re-exports everything here.
import crypto from 'node:crypto';
import { msg, type Msg } from './messages.ts';

export const MIN_PASSWORD = 12;

const N = 16384, R = 8, P = 1, KEYLEN = 64;
export function hashPassword(pw: string): string {
  const salt = crypto.randomBytes(16);
  const hash = crypto.scryptSync(pw, salt, KEYLEN, { N, r: R, p: P, maxmem: 64 * 1024 * 1024 });
  return `scrypt$${N}$${R}$${P}$${salt.toString('base64')}$${hash.toString('base64')}`;
}
/** false for anything that is not a scrypt hash, e.g. the unusable 'disabled$' marker set by an admin reset */
export function verifyPassword(pw: string, stored: string): boolean {
  const [alg, n, r, p, salt, hash] = stored.split('$');
  if (alg !== 'scrypt') return false;
  const want = Buffer.from(hash, 'base64');
  const got = crypto.scryptSync(pw, Buffer.from(salt, 'base64'), want.length, { N: +n, r: +r, p: +p, maxmem: 64 * 1024 * 1024 });
  return crypto.timingSafeEqual(got, want);
}

/** the first rule the password breaks, as a message to translate (lib/messages.ts); null when it is acceptable */
export function passwordProblem(pw: string, email: string): Msg | null {
  if (typeof pw !== 'string' || pw.length < MIN_PASSWORD) return msg('err.pw.short', { min: MIN_PASSWORD });
  if (pw.length > 200) return msg('err.pw.long', { max: 200 });
  if (pw.toLowerCase() === email.toLowerCase()) return msg('err.pw.email');
  if (/^(.)\1+$/.test(pw) || /^(0123456789|123456789|1234567890)/.test(pw)) return msg('err.pw.simple');
  return null;
}
