// The dashboard under a domain of its own (Settings › Access; off as installed). nginx reaches it through a socket
// (launch.mjs, front-gate.mjs); a session there is opened with a passkey made for exactly that domain and nothing else.
//
// The first passkey needs a way in that proves who the person is: a one-time link, made by the person in a session on the
// usual address (local network, SSH tunnel, VPN) with their password – or handed out right after an invitation or a reset was
// redeemed under the domain. Valid 15 minutes, for one person, one domain and one passkey; only its SHA-256 is stored.
// Pure module: takes the database handle first.
import crypto from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import { addPasskey } from './passkey-rule.ts';
import { immediate } from './tx.ts';
import type { Site } from './sites.ts';

export const ACCESS_LINK_MS = 15 * 60000;
/** per person and domain, like the usual address */
export const MAX_PASSKEYS = 10;

export const dashboardSite = (sites: readonly Site[] | null): Site | null => sites?.find((s) => s.kind === 'dashboard') ?? null;
/** the domain while it is switched on */
export const dashboardDomain = (sites: readonly Site[] | null): string | null => { const s = dashboardSite(sites); return s?.enabled ? s.domains[0] : null; };
/** the domain links to other people lead to: the one the admin is on; on a rented server the one there is, because nobody
 *  invited has a tunnel yet. null = the usual address */
export const linkDomain = (via: string | null, hosted: boolean, sites: readonly Site[] | null): string | null => via ?? (hosted ? dashboardDomain(sites) : null);

const hashOf = (token: string) => crypto.createHash('sha256').update(token).digest('hex');

/** a new link replaces the open ones of this person */
export function createAccessLink(d: DatabaseSync, a: { userId: number; host: string }, now: number = Date.now()): { token: string; expiresAt: number } {
  const token = crypto.randomBytes(32).toString('base64url'), expiresAt = now + ACCESS_LINK_MS;
  immediate(d, () => {
    d.prepare('DELETE FROM access_links WHERE user_id = ? OR expires_at < ?').run(a.userId, now);
    d.prepare('INSERT INTO access_links(id, user_id, host, created_at, expires_at) VALUES (?,?,?,?,?)').run(hashOf(token), a.userId, a.host, now, expiresAt);
  });
  return { token, expiresAt };
}

/** the person of a link that still counts under this domain; null = used, too old, for another domain, person locked */
export function peekAccessLink(d: DatabaseSync, token: unknown, host: string, now: number = Date.now()): { userId: number; email: string } | null {
  if (typeof token !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(token)) return null;
  const r = d.prepare(`SELECT l.user_id, u.email FROM access_links l JOIN users u ON u.id = l.user_id
    WHERE l.id = ? AND l.host = ? AND l.used_at IS NULL AND l.expires_at > ? AND u.disabled_at IS NULL`).get(hashOf(token), host, now) as { user_id: number; email: string } | undefined;
  return r ? { userId: r.user_id, email: r.email } : null;
}

export function domainPasskeys(d: DatabaseSync, userId: number, host: string): { id: string; transports: string | null }[] {
  return d.prepare('SELECT id, transports FROM passkeys WHERE user_id = ? AND rp = ?').all(userId, host) as { id: string; transports: string | null }[];
}

/** uses the link up and stores the passkey; false = the link no longer counts (then nothing is stored) */
export function redeemAccessLink(d: DatabaseSync, token: string, host: string, userId: number, key: { id: string; publicKey: Uint8Array; counter: number; transports: string | null; name: string }, now: number = Date.now()): boolean {
  const used = d.prepare(`UPDATE access_links SET used_at = ? WHERE id = ? AND user_id = ? AND host = ? AND used_at IS NULL AND expires_at > ?
    AND EXISTS (SELECT 1 FROM users u WHERE u.id = access_links.user_id AND u.disabled_at IS NULL)`).run(now, hashOf(token), userId, host, now);
  if (!used.changes) return false;
  addPasskey(d, { ...key, userId, rp: host }, '', now);
  return true;
}
