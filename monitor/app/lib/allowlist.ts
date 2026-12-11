// Allowlist: IPs/networks that skip chosen protections (Fail2Ban, rate limits, bans and threat lists, country filter,
// ModSecurity). The monitor checks input here, the control agent checks it again and writes the derived files.
// Pure (no I/O) – tested in test/allowlist.test.ts.
import net from 'node:net';
import { RESERVED, overlaps, parseNet } from './cidr.ts';
import { isPrivate } from './ip-private.ts';
import { KeyedError, msg, type Msg } from './messages.ts';

export type WafMode = 'on' | 'detect' | 'off';
export const WAF_MODES: readonly WafMode[] = ['on', 'detect', 'off'];
export const EXPIRES_IN = ['1h', '1d', '7d', 'never'] as const;
export type ExpiresIn = (typeof EXPIRES_IN)[number];

export interface AllowEntry {
  cidr: string; note: string; created: string; createdBy: string; expires: string | null;
  f2b: boolean; rate: boolean; bans: boolean; geo: boolean; waf: WafMode;
}
export interface AllowInput {
  cidr: string; note?: string; expiresIn: ExpiresIn; f2b: boolean; rate: boolean; bans: boolean; geo: boolean; waf: WafMode;
}

export const MAX_ENTRIES = 100;
export const MAX_NOTE = 100;
export const MAX_EXPIRY_DAYS = 365;
/** smallest accepted network: anything broader would exempt far too many addresses */
export const MIN_PREFIX_ALLOW = { 4: 16, 6: 48 } as const;
/** everything on, ModSecurity off */
export const COMPLETE: Pick<AllowInput, 'f2b' | 'rate' | 'bans' | 'geo' | 'waf'> = { f2b: true, rate: true, bans: true, geo: true, waf: 'off' };

const DAY = 86400000;
const EXPIRY_MS: Record<Exclude<ExpiresIn, 'never'>, number> = { '1h': 3600000, '1d': DAY, '7d': 7 * DAY };
// documentation ranges are not routable and must never be exempted (also keeps test data from becoming real entries)
// 6to4 and Teredo embed other (possibly own) IPv4 addresses
const DOCUMENTATION = ['192.0.2.0/24', '198.51.100.0/24', '203.0.113.0/24', '2001:db8::/32', '2002::/16', '2001::/32'].map((x) => parseNet(x)!);
// control and format characters (zero-width, bidi, BOM, soft hyphen …) and line/paragraph separators – same as the agent
const BAD_CHARS = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u;

export class AllowlistError extends KeyedError {}
export class AllowlistNotFound extends AllowlistError {}

/** "1.2.3.4" → "1.2.3.4/32", host bits cleared, IPv6 canonical; throws AllowlistError for anything not allowed */
export function normalizeCidr(raw: string): string {
  if (typeof raw !== 'string') throw new AllowlistError('err.allow.addressMissing');
  const s = raw.trim();
  if (!s || s.length > 50) throw new AllowlistError('err.allow.notAddress');
  if (s.includes('%')) throw new AllowlistError('err.allow.zone');
  const n = parseNet(s);
  if (!n) throw new AllowlistError('err.allow.notAddress');
  if (n.v === 6 && (n.start >> 32n) === 0xffffn) throw new AllowlistError('err.allow.mapped');
  if (n.prefix < MIN_PREFIX_ALLOW[n.v]) throw new AllowlistError('err.allow.tooBroad', { prefix: MIN_PREFIX_ALLOW[n.v], v: n.v });
  const first = n.text.split('/')[0];
  if (isPrivate(first) || RESERVED.some((r) => overlaps(r, n)) || DOCUMENTATION.some((d) => overlaps(d, n)))
    throw new AllowlistError('err.allow.private');
  return n.v === 4 ? (n.prefix === 32 ? `${n.text}/32` : n.text) : (n.prefix === 128 ? `${n.text}/128` : n.text);
}

/** ?ip= on the allowlist page: a plain address (≤ 45 chars, no zone id) or '' – the form only pre-fills it */
export function prefillIp(v: unknown): string {
  return typeof v === 'string' && v.length <= 45 && !v.includes('%') && net.isIP(v) ? v : '';
}

/** true when the address could be added (IP page shows "Add to allowlist" only then: not private, reserved, documentation …) */
export function isAllowable(raw: string): boolean {
  try { normalizeCidr(raw); return true; } catch { return false; }
}

function checkNote(v: unknown): string {
  if (v === undefined || v === null) return '';
  if (typeof v !== 'string') throw new AllowlistError('err.allow.noteText');
  const t = v.trim();
  if (t.length > MAX_NOTE) throw new AllowlistError('err.allow.noteLong', { max: MAX_NOTE });
  if (BAD_CHARS.test(t)) throw new AllowlistError('err.allow.noteChars');
  return t;
}
function checkBy(by: unknown): string {
  if (typeof by !== 'string' || !by.trim() || by.length > 200 || BAD_CHARS.test(by)) throw new AllowlistError('err.allow.user');
  return by;
}
function flag(r: Record<string, unknown>, k: 'f2b' | 'rate' | 'bans' | 'geo'): boolean {
  if (typeof r[k] !== 'boolean') throw new AllowlistError('err.allow.protection');
  return r[k] as boolean;
}
function checkWaf(v: unknown): WafMode {
  if (!(WAF_MODES as readonly unknown[]).includes(v)) throw new AllowlistError('err.allow.waf');
  return v as WafMode;
}
const changesSomething = (e: Pick<AllowEntry, 'f2b' | 'rate' | 'bans' | 'geo' | 'waf'>) => e.f2b || e.rate || e.bans || e.geo || e.waf !== 'on';

/** input from the browser → new entry (created = now, expires from expiresIn); throws AllowlistError for the user */
export function validateEntry(raw: unknown, now: Date, by: string): AllowEntry {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) throw new AllowlistError('err.allow.entryMissing');
  const r = raw as Record<string, unknown>;
  const e: AllowEntry = {
    cidr: normalizeCidr(r.cidr as string),
    note: checkNote(r.note),
    created: now.toISOString(),
    createdBy: checkBy(by),
    expires: null,
    f2b: flag(r, 'f2b'), rate: flag(r, 'rate'), bans: flag(r, 'bans'), geo: flag(r, 'geo'),
    waf: checkWaf(r.waf),
  };
  if (!(EXPIRES_IN as readonly unknown[]).includes(r.expiresIn)) throw new AllowlistError('err.allow.expiry');
  if (r.expiresIn !== 'never') e.expires = new Date(now.getTime() + EXPIRY_MS[r.expiresIn as Exclude<ExpiresIn, 'never'>]).toISOString();
  if (!changesSomething(e)) throw new AllowlistError('err.allow.nothing');
  return e;
}

function isoMs(v: unknown): number {
  if (typeof v !== 'string' || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$/.test(v)) return NaN;
  return Date.parse(v);
}

/** Nested entries (an address or smaller network inside an allowlisted network): nginx geo picks the longest prefix, but
 *  Fail2Ban's ignoreip and ModSecurity's address files only ask "is the address in any entry". So a narrower entry may
 *  not keep Fail2Ban for an address its network exempts, and must use the same ModSecurity setting – otherwise the
 *  network's exemption would still apply to it. Rate limits, block lists and country filter are free (nginx).
 *  Returns the message for the first conflict, null when there is none. Same rule in the agent (checkAllowlist). */
export function nestingProblem(entries: Pick<AllowEntry, 'cidr' | 'f2b' | 'waf'>[]): Msg | null {
  const nets = entries.map((e) => ({ e, n: parseNet(e.cidr) }));
  for (const inner of nets) for (const outer of nets) {
    if (inner === outer || !inner.n || !outer.n || inner.n.v !== outer.n.v) continue;
    if (inner.n.prefix <= outer.n.prefix || inner.n.start < outer.n.start || inner.n.end > outer.n.end) continue;
    if (outer.e.f2b && !inner.e.f2b) return msg('err.allow.nestStrict', { inner: inner.e.cidr, outer: outer.e.cidr });
    if (inner.e.waf !== outer.e.waf) return msg('err.allow.nestWaf', { inner: inner.e.cidr, outer: outer.e.cidr });
  }
  return null;
}

/** re-checks a list (before sending it to the agent): every entry, count, duplicates and nesting (nestingProblem); keeps
 *  the order, returns clean copies. */
export function validateList(entries: AllowEntry[], now: Date = new Date()): AllowEntry[] {
  if (!Array.isArray(entries)) throw new AllowlistError('err.allow.notList');
  if (entries.length > MAX_ENTRIES) throw new AllowlistError('err.allow.maxEntries', { max: MAX_ENTRIES });
  const seen = new Set<string>();
  const out: AllowEntry[] = [];
  for (const e of entries) {
    if (!e || typeof e !== 'object' || Array.isArray(e)) throw new AllowlistError('err.allow.invalidEntry');
    if (normalizeCidr(e.cidr) !== e.cidr) throw new AllowlistError('err.allow.notNormal');
    if (seen.has(e.cidr)) throw new AllowlistError('err.allow.duplicate');
    seen.add(e.cidr);
    if (e.note !== checkNote(e.note)) throw new AllowlistError('err.allow.invalidNote');
    checkBy(e.createdBy);
    for (const k of ['f2b', 'rate', 'bans', 'geo'] as const) if (typeof e[k] !== 'boolean') throw new AllowlistError('err.allow.protection');
    checkWaf(e.waf);
    const created = isoMs(e.created);
    if (Number.isNaN(created)) throw new AllowlistError('err.allow.createdDate');
    if (e.expires !== null) {
      const x = isoMs(e.expires);
      if (Number.isNaN(x)) throw new AllowlistError('err.allow.expiryDate');
      if (x < created) throw new AllowlistError('err.allow.expiryBefore');
      if (x > created + MAX_EXPIRY_DAYS * DAY || x > now.getTime() + MAX_EXPIRY_DAYS * DAY) throw new AllowlistError('err.allow.expiryFar', { days: MAX_EXPIRY_DAYS });
    }
    if (!changesSomething(e)) throw new AllowlistError('err.allow.nothing');
    // clean copy: unknown keys never travel on to the agent or into audit text
    out.push({ cidr: e.cidr, note: e.note, created: e.created, createdBy: e.createdBy, expires: e.expires, f2b: e.f2b, rate: e.rate, bans: e.bans, geo: e.geo, waf: e.waf });
  }
  const nested = nestingProblem(out);
  if (nested) throw new AllowlistError(nested.key, nested.vars);
  return out;
}

/** short flag string in fixed order: f fail2ban, r rate limits, b bans, g geo (ModSecurity is not part of it) */
export function flagsOf(e: AllowEntry): string {
  return (e.f2b ? 'f' : '') + (e.rate ? 'r' : '') + (e.bans ? 'b' : '') + (e.geo ? 'g' : '');
}

/** true from the moment of `expires`; entries without expiry never expire */
export function isExpired(e: AllowEntry, now: Date): boolean {
  return e.expires !== null && now.getTime() >= Date.parse(e.expires);
}

export type AllowOp = 'add' | 'remove';
export interface AllowChange { entries: AllowEntry[]; kind: 'added' | 'updated' | 'removed'; entry: AllowEntry }

/** applies one browser operation to the current list: add (an existing cidr is replaced) or remove; the result is
 *  checked as a whole. Throws AllowlistError (→ 400) or AllowlistNotFound (→ 404). */
export function applyAllowOp(current: AllowEntry[], body: Record<string, unknown>, now: Date, by: string): AllowChange {
  const live = current.filter((e) => !isExpired(e, now));
  if (body.op === 'add') {
    const entry = validateEntry(body.entry, now, by);
    const i = live.findIndex((e) => e.cidr === entry.cidr);
    const entries = i < 0 ? [...live, entry] : live.map((e, j) => (j === i ? entry : e));
    return { entries: validateList(entries, now), kind: i < 0 ? 'added' : 'updated', entry };
  }
  if (body.op === 'remove') {
    let cidr = typeof body.cidr === 'string' ? body.cidr.trim() : '';
    if (!live.some((e) => e.cidr === cidr)) { try { cidr = normalizeCidr(cidr); } catch { /* not found below */ } }
    const entry = live.find((e) => e.cidr === cidr);
    if (!entry) throw new AllowlistNotFound('err.allow.notFound');
    return { entries: live.filter((e) => e !== entry), kind: 'removed', entry };
  }
  throw new AllowlistError('err.allow.op');
}

export const ALLOW_AUDIT_LABEL = { added: 'Allowlist entry added', updated: 'Allowlist entry updated', removed: 'Allowlist entry removed' } as const;

/** audit target: `<cidr> <flags>[ waf=<mode>] <expiry>` */
export function allowTarget(e: AllowEntry): string {
  return [e.cidr, flagsOf(e) || '-', ...(e.waf !== 'on' ? [`waf=${e.waf}`] : []), e.expires ?? 'never'].join(' ');
}

// --- reading from the agent ---
const ISO_DATE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$/;

/** a row from the agent, or null when it does not have the expected shape (malformed rows are dropped, not shown) */
function shaped(x: unknown): AllowEntry | null {
  if (!x || typeof x !== 'object' || Array.isArray(x)) return null;
  const r = x as Record<string, unknown>;
  if (typeof r.cidr !== 'string' || typeof r.note !== 'string' || typeof r.createdBy !== 'string') return null;
  if (typeof r.created !== 'string' || !ISO_DATE.test(r.created)) return null;
  if (r.expires !== null && !(typeof r.expires === 'string' && ISO_DATE.test(r.expires))) return null;
  for (const k of ['f2b', 'rate', 'bans', 'geo']) if (typeof r[k] !== 'boolean') return null;
  if (r.waf !== 'on' && r.waf !== 'detect' && r.waf !== 'off') return null;
  return { cidr: r.cidr, note: r.note, created: r.created, createdBy: r.createdBy, expires: r.expires as string | null,
    f2b: r.f2b as boolean, rate: r.rate as boolean, bans: r.bans as boolean, geo: r.geo as boolean, waf: r.waf as WafMode };
}

/** well-formed, not yet expired entries from an agent answer; null when the answer has no list */
export function cleanEntries(data: unknown, now: Date = new Date()): AllowEntry[] | null {
  const list = (data as { entries?: unknown } | null)?.entries;
  if (!Array.isArray(list)) return null;
  return list.map(shaped).filter((e): e is AllowEntry => e !== null && !isExpired(e, now));
}

