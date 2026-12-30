// Abuse contact of an IP address via RDAP (rdap.org forwards to the responsible registry: RIPE, ARIN, APNIC …).
import net from 'node:net';
import type { AbuseContact } from './abuse-text';
import { isDemo } from './demo-flag.ts';

type Entity = { roles?: string[]; vcardArray?: [string, unknown[]]; entities?: Entity[]; handle?: string };
type RdapIp = { name?: string; handle?: string; entities?: Entity[]; port43?: string };

/** names from the registry are shown on the page and put into the abuse mail: no control or format characters
 *  (bidi overrides can make text read differently than it is), whitespace collapsed, length capped */
export function cleanName(v: string | null | undefined): string | null {
  const t = (v ?? '').replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, ' ').replace(/\s+/g, ' ').trim().slice(0, 200);
  return t || null;
}

const EMAIL = /^[^\s@<>"]{1,64}@[^\s@<>"]{1,190}\.[a-z]{2,24}$/i;

function vcard(e: Entity, field: string): string[] {
  const out: string[] = [];
  for (const item of e.vcardArray?.[1] ?? []) {
    if (Array.isArray(item) && item[0] === field && typeof item[3] === 'string') out.push(item[3]);
  }
  return out;
}

/** Abuse e-mail, network name and organisation from an RDAP answer (pure, tested) */
export function parseRdapAbuse(j: RdapIp, source: string | null = null): AbuseContact {
  const emails = new Set<string>();
  let org: string | null = null;
  const walk = (list: Entity[] | undefined, depth: number) => {
    if (!list || depth > 4) return;
    for (const e of list) {
      const roles = e.roles ?? [];
      if (roles.includes('abuse')) for (const m of vcard(e, 'email')) if (EMAIL.test(m.trim())) emails.add(m.trim().toLowerCase());
      if (!org && roles.includes('registrant')) org = cleanName(vcard(e, 'fn')[0]);
      walk(e.entities, depth + 1);
    }
  };
  walk(j.entities, 0);
  return { emails: [...emails].slice(0, 5), network: cleanName([j.name, j.handle].map((x) => cleanName(x)).filter(Boolean).join(' / ')), org, source };
}

const MAX_BYTES = 2_000_000;
const DAY = 86400000;
const ERROR_TTL = 10 * 60000; // a failed lookup (timeout, registry down) is retried after 10 minutes, not a day

type Cache = Map<string, { at: number; ttl: number; c: AbuseContact | null }>;
const g = globalThis as { __cordonRdap?: Cache; __cordonRdapRunning?: Map<string, Promise<AbuseContact | null>> };

function cached(ip: string): { c: AbuseContact | null } | null {
  const hit = g.__cordonRdap?.get(ip);
  return hit && Date.now() - hit.at < hit.ttl ? hit : null;
}

/** body as text, aborted as soon as it grows past `max` bytes (a missing or false Content-Length does not help) */
async function limitedText(res: Response, max: number): Promise<string | null> {
  const len = Number(res.headers.get('content-length'));
  if (Number.isFinite(len) && len > max) { await res.body?.cancel(); return null; }
  if (!res.body) return '';
  const reader = res.body.getReader();
  const parts: Uint8Array[] = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > max) { await reader.cancel(); return null; }
    parts.push(value);
  }
  return Buffer.concat(parts).toString('utf8');
}

async function lookup(ip: string): Promise<{ c: AbuseContact | null; ok: boolean }> {
  // demo: invented addresses, no request to the registries
  if (isDemo()) return { c: { emails: ['abuse@example.net'], network: 'EXAMPLE-HOSTING-NET', org: 'Example Hosting', source: 'demo' }, ok: true };
  try {
    const res = await fetch(`https://rdap.org/ip/${encodeURIComponent(ip)}`, {
      // rdap.org refuses requests with the default name of the runtime (403)
      headers: { accept: 'application/rdap+json, application/json', 'user-agent': 'cordon-monitor (abuse contact lookup)' },
      redirect: 'follow',
      signal: AbortSignal.timeout(8000),
    });
    if (!res.ok) { await res.body?.cancel(); return { c: null, ok: res.status === 404 }; }
    const text = await limitedText(res, MAX_BYTES);
    if (text === null) return { c: null, ok: true }; // oversized answers stay oversized – no point retrying soon
    return { c: parseRdapAbuse(JSON.parse(text) as RdapIp, new URL(res.url).host), ok: true };
  } catch {
    return { c: null, ok: false };
  }
}

/** looks up the abuse contact (cached for a day, failures for 10 minutes; one request per address at a time);
 *  private addresses and errors → null */
export async function abuseContact(ip: string, isPrivate: (ip: string) => boolean): Promise<AbuseContact | null> {
  if (!net.isIP(ip) || isPrivate(ip)) return null;
  const hit = cached(ip);
  if (hit) return hit.c;
  const running = (g.__cordonRdapRunning ??= new Map());
  const same = running.get(ip);
  if (same) return same;
  const p = lookup(ip).then(({ c, ok }) => {
    const cache = (g.__cordonRdap ??= new Map());
    if (cache.size > 500) cache.clear();
    cache.set(ip, { at: Date.now(), ttl: ok ? DAY : ERROR_TTL, c });
    return c;
  }).finally(() => running.delete(ip));
  running.set(ip, p);
  return p;
}

/** for page renders: the cached contact, or the lookup if it answers within `ms` (it keeps running and fills the cache) */
export async function abuseContactQuick(ip: string, isPrivate: (ip: string) => boolean, ms = 1500): Promise<AbuseContact | null> {
  const hit = cached(ip);
  if (hit) return hit.c;
  const pending = abuseContact(ip, isPrivate);
  return Promise.race([pending, new Promise<null>((r) => setTimeout(() => r(null), ms))]);
}
