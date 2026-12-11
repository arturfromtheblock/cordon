// AES-256-GCM box for secrets stored in the database (SMTP password). Key: MONITOR_SECRET (32 bytes, base64).
import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';

function keyBytes(key: string | undefined): Buffer {
  const k = key ? Buffer.from(key.trim(), 'base64') : Buffer.alloc(0);
  if (k.length !== 32) throw new Error('MONITOR_SECRET is missing or not 32 bytes (base64)');
  return k;
}

export function secretKeyOk(key: string | undefined = process.env.MONITOR_SECRET): boolean {
  return !!key && Buffer.from(key.trim(), 'base64').length === 32;
}

/** Returns `iv:tag:ciphertext` (each base64). */
export function seal(plain: string, key: string | undefined = process.env.MONITOR_SECRET): string {
  const iv = randomBytes(12);
  const c = createCipheriv('aes-256-gcm', keyBytes(key), iv);
  const ct = Buffer.concat([c.update(plain, 'utf8'), c.final()]);
  return [iv, c.getAuthTag(), ct].map((b) => b.toString('base64')).join(':');
}

/** Throws when the key is wrong or the value was changed. */
export function open(sealed: string, key: string | undefined = process.env.MONITOR_SECRET): string {
  const parts = sealed.split(':');
  if (parts.length !== 3) throw new Error('invalid sealed value');
  const [iv, tag, ct] = parts.map((p) => Buffer.from(p, 'base64'));
  if (iv.length !== 12 || tag.length !== 16) throw new Error('invalid sealed value');
  const d = createDecipheriv('aes-256-gcm', keyBytes(key), iv);
  d.setAuthTag(tag);
  return Buffer.concat([d.update(ct), d.final()]).toString('utf8');
}
