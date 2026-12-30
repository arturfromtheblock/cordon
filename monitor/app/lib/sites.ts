// Sites, API ingest and stack settings: validation in the monitor. The control agent checks everything again with the
// same rules (monitor/control/sites.mjs – it cannot import this file) and renders the nginx files. Both test suites
// read test/fixtures/site-cases.json, so keep the two in step. Pure (no I/O) – tested in test/sites.test.ts.
import net from 'node:net';
import { AUTH_FAIL_CODES, AUTH_FAIL_DEFAULT } from './auth-fail.ts';
import { EXTRA_METHODS, type ExtraMethod } from './site-methods.ts';
import {
  FRAME_MODES, HEADERS_DEFAULT, LEGACY_WAF, MAX_WAF_ARGS, MAX_WAF_EXCEPTIONS, MAX_WAF_PATHS, WAF_RULE_RE, WAF_SETS, WAF_TARGET_RE,
  type FrameMode, type SiteHeaders, type WafException, type WafSet,
} from './waf-sets.ts';
import { BOT_DEFAULT, BOT_MODES, BOT_TTL_H, MAX_BOT_SKIP, type BotMode, type SiteBotCheck } from './bot-check.ts';
import { coversOf, isUnder, loginAddresses, MAX_LOGIN_PATHS, MAX_LOGIN_SITES, type SiteLogin } from './site-login.ts';

export type SiteProfile = 'generic' | 'nextjs';
export type SiteWaf = 'on' | 'detect' | 'off';
export type SiteCert = 'shared' | 'own';
export type SpecialKind = 'upload' | 'download' | 'webhook';

export interface SiteSpecial {
  path: string; kind: SpecialKind; maxBodyMB?: number; timeoutS: number;
  /** webhook only: the country filter, the threat lists and automatic bans do not apply to deliveries (absent = they do) */
  open?: true;
}
export interface SiteIngest {
  enabled: boolean; hostname: string; paths: string[]; bodyMB: number; rate: number; allow: string[]; tokenSet: boolean;
}
export interface Site {
  /** "login": a login address of the app sign-in (no target of its own); "dashboard": the dashboard's own domain (Settings ›
   *  Access); absent = an application */
  kind?: 'login' | 'dashboard';
  /** dashboard only: nginx asks for the certificate of a device before anything answers */
  deviceCert?: boolean;
  id: string; enabled: boolean; domains: string[]; upstream: string; profile: SiteProfile; waf: SiteWaf; maxBodyMB: number;
  cert: SiteCert; authPaths: string[];
  /** answers of the application that count as a failed sign-in on a login path (POST, PUT, PATCH, DELETE) – Fail2Ban bans on them */
  authFail: number[];
  hiddenPaths: string[];
  /** path the health probe asks on the target ("/" by default); never part of the nginx configuration */
  healthPath: string;
  special: SiteSpecial[];
  /** WAF exceptions of this site only: bundles, parameters with free text (no command-injection lists), paths whose body is not parsed */
  wafSets: WafSet[]; wafTextArgs: string[]; wafRawBodyPaths: string[];
  /** single exceptions for false positives: one Core Rule Set rule on one path, narrowed to one parameter where possible */
  wafExceptions: WafException[];
  /** request methods the WAF lets through on top of GET, HEAD, POST and OPTIONS */
  methods: ExtraMethod[];
  /** response headers the edge adds for this site (frame protection, search engines, browser features) */
  headers: SiteHeaders;
  /** the user-agent rules (Bans › User agents) apply to this site */
  uaRules: boolean;
  /** bot check before the site: off, suspicious visitors only, or everyone */
  botCheck: SiteBotCheck;
  /** reachable from the local network only (LAN/VPN): nginx closes every other connection without answer */
  lanOnly: boolean;
  /** HTML pages carry "Cache-Control: no-cache": browsers ask the application again before they show a stored page */
  htmlNoCache: boolean;
  /** sign-in in front of the site; null = none */
  login: SiteLogin | null;
  ingest: SiteIngest | null;
  updated: string | null; updatedBy: string | null;
}
/** monitorBind: address of the server the dashboard is published on (rented server) */
export interface SiteCtx { monitorHostname?: string; monitorIp?: string; monitorBind?: string; edgeIp?: string }
export type SiteResult = { ok: true; site: Site } | { ok: false; field: string; message: string };

export const MAX_SITES = 50;
export const MAX_DOMAINS = 10;
export const MAX_AUTH_PATHS = 10;
export const MAX_HIDDEN_PATHS = 20;
export const MAX_SPECIAL = 20;
export const MAX_INGEST_PATHS = 10;
export const MAX_INGEST_ALLOW = 100;
export const MAX_PATH = 200;
export const HEALTH_PATH_DEFAULT = '/';
export const PROFILES: readonly SiteProfile[] = ['generic', 'nextjs'];
export const WAF_MODES: readonly SiteWaf[] = ['on', 'detect', 'off'];
export const CERT_MODES: readonly SiteCert[] = ['shared', 'own'];
export const SPECIAL_KINDS: readonly SpecialKind[] = ['upload', 'download', 'webhook'];
export const INGEST_DEFAULTS = { bodyMB: 4, rate: 5 } as const;
export { AUTH_FAIL_CODES, AUTH_FAIL_DEFAULT };
export { FRAME_MODES, HEADERS_DEFAULT, LEGACY_WAF, MAX_WAF_ARGS, MAX_WAF_EXCEPTIONS, MAX_WAF_PATHS, WAF_SETS };
export type { FrameMode, SiteHeaders, WafException };
export { BOT_DEFAULT, BOT_MODES, BOT_TTL_H, MAX_BOT_SKIP };
export type { BotMode, SiteBotCheck };
const WAF_ARG_RE = /^[A-Za-z0-9_.-]{1,40}$/;
/** stack containers never reachable as an upstream (the public internet must not reach the agent or the dashboard) */
export const FORBIDDEN_UPSTREAM_HOSTS = ['localhost', 'cordon-control', 'cordon-monitor', 'cordon-nginx', 'cordon-fail2ban', 'cordon-acme',
  // their compose service names resolve too (on the shared networks "monitor" is the dashboard itself)
  'monitor', 'control', 'nginx', 'acme', 'fail2ban'];
/** broadest accepted network in an ingest source allowlist */
export const INGEST_MIN_PREFIX = { 4: 8, 6: 16 } as const;

const ID_RE = /^[a-z][a-z0-9-]{0,30}$/;
const LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const UPSTREAM_LABEL_RE = /^[a-z0-9](?:[a-z0-9_-]{0,61}[a-z0-9])?$/;
const IPV4_RE = /^(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
const SEGMENT_RE = /^[A-Za-z0-9._~-]+$/;
const PORT_RE = /^[1-9]\d{0,4}$/;
const TOKEN_RE = /^[A-Za-z0-9_-]{32,128}$/;
const ISO_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$/;
const BAD_CHARS = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u;
const NUMERIC_LABEL = /^(?:0x[0-9a-f]*|\d+)$/;

export class SiteError extends Error {
  field: string;
  constructor(field: string, message: string) { super(message); this.field = field; }
}
const err = (field: string, message: string) => new SiteError(field, message);
const isObj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v);
const int = (v: unknown, lo: number, hi: number): v is number => Number.isInteger(v) && (v as number) >= lo && (v as number) <= hi;

// --- host names, addresses ---

/** host name: lowercase after normalising, ASCII only, labels [a-z0-9-] 1–63 without leading/trailing hyphen,
 *  ≥ minLabels labels, ≤ 253, last label not numeric (no IPs); null when invalid */
export function normHost(v: unknown, minLabels = 2, underscore = false): string | null {
  if (typeof v !== 'string' || v.length < 1 || v.length > 253) return null;
  const s = v.toLowerCase();
  const chars = underscore ? /^[a-z0-9._-]+$/ : /^[a-z0-9.-]+$/, raw = underscore ? /^[A-Za-z0-9._-]+$/ : /^[A-Za-z0-9.-]+$/;
  if (!chars.test(s) || !raw.test(v)) return null;
  const labels = s.split('.');
  const label = underscore ? UPSTREAM_LABEL_RE : LABEL_RE;
  if (labels.length < minLabels || !labels.every((l) => label.test(l))) return null;
  if (/^\d+$/.test(labels[labels.length - 1])) return null;
  // numeric-looking forms ("0x7f000001", "0177.1") that some resolvers read as an address
  if (labels.every((l) => NUMERIC_LABEL.test(l))) return null;
  return s;
}

function v4parts(s: unknown): number[] | null {
  return typeof s === 'string' && IPV4_RE.test(s) ? s.split('.').map(Number) : null;
}
const v4num = (p: number[]) => ((p[0] << 24) >>> 0) + (p[1] << 16) + (p[2] << 8) + p[3];

/** upstream "host:port" → normalised; host = DNS name (one label allowed) or IPv4, never loopback/stack containers */
export function normUpstream(v: unknown, ctx: SiteCtx & { ownDomains?: string[] } = {}): string {
  const bad = () => err('upstream', 'Target must be host:port (DNS name or IPv4 address, port 1–65535)');
  if (typeof v !== 'string' || v.length > 260) throw bad();
  const i = v.lastIndexOf(':');
  if (i <= 0) throw bad();
  const hostRaw = v.slice(0, i), port = v.slice(i + 1);
  if (!PORT_RE.test(port) || Number(port) > 65535) throw bad();
  const p = v4parts(hostRaw);
  let host: string;
  if (p) {
    if (p[0] === 0 || p[0] === 127 || (p[0] === 169 && p[1] === 254) || p[0] >= 224) throw err('upstream', 'This target address is not allowed');
    host = hostRaw;
  } else {
    const h = normHost(hostRaw, 1, true);
    if (!h) throw bad();
    if (FORBIDDEN_UPSTREAM_HOSTS.includes(h)) throw err('upstream', 'This target is not allowed');
    host = h;
  }
  if (ctx.monitorIp && host === ctx.monitorIp) throw err('upstream', 'This target is not allowed');
  if (ctx.monitorBind && host === ctx.monitorBind) throw err('upstream', 'This target is not allowed');
  if (ctx.edgeIp && host === ctx.edgeIp) throw err('upstream', 'This target is not allowed');
  if (Array.isArray(ctx.ownDomains) && ctx.ownDomains.includes(host)) throw err('upstream', 'The target cannot be one of the site\'s own domains');
  if (ctx.monitorHostname && host === ctx.monitorHostname) throw err('upstream', 'This target is not allowed');
  return `${host}:${port}`;
}

// --- paths ---

/** path pattern: "/" + segments of [A-Za-z0-9._~-] or "*" (one whole segment, when allowed); no "//", no "."/".."
 *  segments, no trailing slash, not "/" alone, ≤ 200 chars. Returns the segments or null. */
export function pathSegments(v: unknown, allowWildcard = true): string[] | null {
  if (typeof v !== 'string' || v.length < 2 || v.length > MAX_PATH || v[0] !== '/') return null;
  const segs = v.slice(1).split('/');
  for (const s of segs) {
    if (s === '*') { if (!allowWildcard) return null; continue; }
    if (!SEGMENT_RE.test(s) || s === '.' || s === '..') return null;
  }
  return segs;
}

const reSeg = (s: string) => (s === '*' ? '[^/]+' : s.replace(/\./g, '\\.'));
/** nginx location regex as the agent renders it: exact → "^/a/[^/]+/b$"; prefix → "^/a(;[^/]*)?/b(/|;|$)" (also the
 *  ";" path-parameter forms servlet-style upstreams map to the same resource) */
export function pathRegex(pattern: string, exact: boolean): string {
  const segs = pathSegments(pattern);
  if (!segs) throw err('path', 'Invalid path');
  return exact ? `^/${segs.map(reSeg).join('/')}$` : `^/${segs.map(reSeg).join('(;[^/]*)?/')}(/|;|$)`;
}

function underPrefix(prefixSegs: string[], pathSegs: string[]): boolean {
  if (pathSegs.length < prefixSegs.length) return false;
  return prefixSegs.every((s, i) => s === '*' || pathSegs[i] === '*' || s.toLowerCase() === pathSegs[i].toLowerCase());
}

/** paths nginx answers itself or that a location before the site's own captures (same as the agent): internal pages
 *  ("__…"), /robots.txt and /nginx-health (and below), /_next/static/ for profile nextjs */
function reservedPath(segs: string[], profile: unknown): boolean {
  if (segs[0].startsWith('__') || segs[0] === 'robots.txt' || segs[0] === 'nginx-health') return true;
  return profile === 'nextjs' && underPrefix(['_next', 'static'], segs);
}
/** two exact patterns that can match the same path ("*" matches any segment) */
function samePathPossible(a: string[], b: string[]): boolean {
  return a.length === b.length && a.every((s, i) => s === '*' || b[i] === '*' || s === b[i]);
}

function pathList(v: unknown, field: string, max: number, allowWildcard = true, profile: unknown = null): string[] {
  if (!Array.isArray(v) || v.length > max) throw err(field, `At most ${max} paths`);
  const seen = new Set<string>();
  for (const p of v) {
    const segs = pathSegments(p, allowWildcard);
    if (!segs) throw err(field, 'Invalid path');
    if (profile !== null && reservedPath(segs, profile)) throw err(field, 'This path is handled by the edge itself');
    if (seen.has(p)) throw err(field, 'Duplicate path');
    seen.add(p);
  }
  return [...v] as string[];
}

// --- CIDRs ---

function v6big(s: string): bigint {
  const [head, tail] = s.split('::');
  const h = head ? head.split(':') : [];
  const t = tail !== undefined ? (tail ? tail.split(':') : []) : [];
  const parts = tail !== undefined ? [...h, ...Array(8 - h.length - t.length).fill('0'), ...t] : h;
  return parts.reduce((a, x) => (a << 16n) | BigInt(parseInt(x || '0', 16)), 0n);
}
function big6text(b: bigint): string {
  const parts = Array.from({ length: 8 }, (_, i) => ((b >> BigInt((7 - i) * 16)) & 0xffffn).toString(16));
  let best = -1, len = 0;
  for (let i = 0; i < 8;) {
    if (parts[i] !== '0') { i++; continue; }
    let j = i; while (j < 8 && parts[j] === '0') j++;
    if (j - i > len && j - i > 1) { best = i; len = j - i; }
    i = j;
  }
  return best < 0 ? parts.join(':') : `${parts.slice(0, best).join(':')}::${parts.slice(best + len).join(':')}`;
}

/** IPv4/IPv6 address or network → normalised text (host bits cleared, no prefix for a single address), or null.
 *  IPv6 only in plain hex notation (no zone id, no embedded IPv4). Same as the agent's normCidr. */
export function normCidr(v: unknown, minPrefix: { 4: number; 6: number } = { 4: 0, 6: 0 }): string | null {
  if (typeof v !== 'string' || v.length > 50) return null;
  const [addr, pfx, extra] = v.split('/');
  if (extra !== undefined) return null;
  if (pfx !== undefined && !/^(?:0|[1-9]\d{0,2})$/.test(pfx)) return null;
  const p4 = v4parts(addr);
  if (p4) {
    const prefix = pfx === undefined ? 32 : Number(pfx);
    if (prefix > 32 || prefix < minPrefix[4]) return null;
    const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
    const n = (v4num(p4) & mask) >>> 0;
    const text = [24, 16, 8, 0].map((s) => (n >>> s) & 255).join('.');
    return prefix === 32 ? text : `${text}/${prefix}`;
  }
  if (!/^[0-9a-fA-F:]{2,39}$/.test(addr) || net.isIP(addr) !== 6) return null;
  const prefix = pfx === undefined ? 128 : Number(pfx);
  if (prefix > 128 || prefix < minPrefix[6]) return null;
  const hostBits = BigInt(128 - prefix);
  const mask = ((1n << 128n) - 1n) ^ ((1n << hostBits) - 1n);
  const text = big6text(v6big(addr.toLowerCase()) & mask);
  return prefix === 128 ? text : `${text}/${prefix}`;
}

// --- one site ---

function checkSpecial(v: unknown, prefixes: string[][], profile: unknown): SiteSpecial[] {
  if (!Array.isArray(v) || v.length > MAX_SPECIAL) throw err('special', `At most ${MAX_SPECIAL} special paths`);
  const seen: string[][] = [];
  return v.map((s: unknown): SiteSpecial => {
    if (!isObj(s)) throw err('special', 'Invalid special path');
    const segs = pathSegments(s.path);
    if (!segs) throw err('special', 'Invalid path');
    const path = s.path as string;
    if (reservedPath(segs, profile)) throw err('special', 'This path is handled by the edge itself');
    if (seen.some((o) => samePathPossible(o, segs))) throw err('special', 'Two special paths match the same path');
    seen.push(segs);
    if (prefixes.some((ps) => underPrefix(ps, segs))) throw err('special', 'Special path lies under a login or hidden path');
    if (!(SPECIAL_KINDS as readonly unknown[]).includes(s.kind)) throw err('special', 'Unknown kind');
    if (s.kind === 'webhook') {
      if (!int(s.timeoutS, 5, 120)) throw err('special', 'Webhook timeout: 5–120 seconds');
      if (!int(s.maxBodyMB, 1, 16)) throw err('special', 'Webhook size: 1–16 MB');
      if (s.open !== undefined && typeof s.open !== 'boolean') throw err('special', 'Invalid webhook setting');
      return { path, kind: 'webhook', maxBodyMB: s.maxBodyMB, timeoutS: s.timeoutS, ...(s.open ? { open: true as const } : {}) };
    }
    if (!int(s.timeoutS, 60, 3600)) throw err('special', 'Timeout: 60–3600 seconds');
    if (s.kind === 'upload') {
      if (!int(s.maxBodyMB, 1, 16384)) throw err('special', 'Upload size: 1–16384 MB');
      return { path, kind: 'upload', maxBodyMB: s.maxBodyMB, timeoutS: s.timeoutS };
    }
    if (s.maxBodyMB !== undefined) throw err('special', 'Downloads have no upload size');
    return { path, kind: 'download', timeoutS: s.timeoutS };
  });
}

/** path the health probe asks on the target: "/" (default when missing) or a plain path like the hidden ones, no wildcard */
function checkHealthPath(v: unknown): string {
  if (v === undefined) return HEALTH_PATH_DEFAULT;
  if (v !== HEALTH_PATH_DEFAULT && !pathSegments(v, false)) throw err('healthPath', 'Invalid path');
  return v as string;
}

function checkIngest(v: unknown): SiteIngest | null {
  if (v === null || v === undefined) return null;
  if (!isObj(v)) throw err('ingest', 'Invalid ingest settings');
  if (typeof v.enabled !== 'boolean') throw err('ingest.enabled', 'Invalid setting');
  const hostname = normHost(v.hostname);
  if (!hostname) throw err('ingest.hostname', 'Invalid host name');
  if (!Array.isArray(v.paths) || v.paths.length < 1) throw err('ingest.paths', 'At least one path');
  const paths = pathList(v.paths, 'ingest.paths', MAX_INGEST_PATHS, false);
  const bodyMB = v.bodyMB === undefined ? INGEST_DEFAULTS.bodyMB : v.bodyMB;
  if (!int(bodyMB, 1, 64)) throw err('ingest.bodyMB', 'Body size: 1–64 MB');
  const rate = v.rate === undefined ? INGEST_DEFAULTS.rate : v.rate;
  if (!int(rate, 1, 100)) throw err('ingest.rate', 'Rate: 1–100 requests per second');
  if (!Array.isArray(v.allow) || v.allow.length < 1 || v.allow.length > MAX_INGEST_ALLOW)
    throw err('ingest.allow', `1–${MAX_INGEST_ALLOW} source addresses`);
  const allow: string[] = [];
  for (const c of v.allow) {
    const n = normCidr(c, INGEST_MIN_PREFIX);
    if (!n) throw err('ingest.allow', 'Invalid address or network');
    if (allow.includes(n)) throw err('ingest.allow', 'Duplicate address');
    allow.push(n);
  }
  const tokenSet = v.tokenSet === undefined ? false : v.tokenSet;
  if (typeof tokenSet !== 'boolean') throw err('ingest.tokenSet', 'Invalid setting');
  return { enabled: v.enabled, hostname, paths, bodyMB, rate, allow, tokenSet };
}

/** throwing variant of validateSite (same rules and order as the agent's checkSite) */
/** status codes that count as a failed sign-in → sorted copy; missing → the default (sites saved before this setting) */
function checkAuthFail(v: unknown): number[] {
  if (v === undefined) return [...AUTH_FAIL_DEFAULT];
  if (!Array.isArray(v) || v.length > AUTH_FAIL_CODES.length) throw err('authFail', 'Invalid status codes');
  const out: number[] = [];
  for (const c of v) {
    if (!AUTH_FAIL_CODES.includes(c as number)) throw err('authFail', `Status codes: ${AUTH_FAIL_CODES.join(', ')}`);
    if (out.includes(c as number)) throw err('authFail', 'Duplicate status code');
    out.push(c as number);
  }
  return out.sort((a, b) => a - b);
}

/** additional request methods → clean copy in fixed order; missing (sites saved before v1.2.3) → none, as before */
function checkMethods(v: unknown): ExtraMethod[] {
  if (v === undefined) return [];
  if (!Array.isArray(v) || v.some((m) => !(EXTRA_METHODS as readonly unknown[]).includes(m))) throw err('methods', 'Unknown request method');
  if (new Set(v).size !== v.length) throw err('methods', 'Duplicate request method');
  return EXTRA_METHODS.filter((m) => v.includes(m));
}

/** WAF exceptions of one site → clean copies. A site without the three fields was saved before the settings existed
 *  and gets what applied to it until then (LEGACY_WAF by profile). */
function checkWaf(raw: Record<string, unknown>): Pick<Site, 'wafSets' | 'wafTextArgs' | 'wafRawBodyPaths'> {
  if (raw.wafSets === undefined && raw.wafTextArgs === undefined && raw.wafRawBodyPaths === undefined) {
    const l = raw.profile === 'nextjs' ? LEGACY_WAF.nextjs : LEGACY_WAF.generic;
    return { wafSets: [...l.wafSets], wafTextArgs: [...l.wafTextArgs], wafRawBodyPaths: [...l.wafRawBodyPaths] };
  }
  const sets = raw.wafSets ?? [];
  if (!Array.isArray(sets) || sets.length > WAF_SETS.length) throw err('wafSets', 'Unknown WAF exception set');
  for (const x of sets) if (!(WAF_SETS as readonly unknown[]).includes(x)) throw err('wafSets', 'Unknown WAF exception set');
  if (new Set(sets).size !== sets.length) throw err('wafSets', 'Duplicate WAF exception set');
  const args = raw.wafTextArgs ?? [];
  if (!Array.isArray(args) || args.length > MAX_WAF_ARGS) throw err('wafTextArgs', `At most ${MAX_WAF_ARGS} parameters`);
  for (const a of args) if (typeof a !== 'string' || !WAF_ARG_RE.test(a)) throw err('wafTextArgs', 'Parameter name: letters, digits and . _ -, at most 40 characters');
  if (new Set(args).size !== args.length) throw err('wafTextArgs', 'Duplicate parameter');
  const paths = pathList(raw.wafRawBodyPaths ?? [], 'wafRawBodyPaths', MAX_WAF_PATHS, true, raw.profile);
  return { wafSets: WAF_SETS.filter((x) => sets.includes(x)), wafTextArgs: [...(args as string[])], wafRawBodyPaths: paths };
}

/** who and when, as the agent writes them: ISO date, a name without control characters */
const okDate = (v: unknown): v is string => typeof v === 'string' && ISO_RE.test(v);
const okName = (v: unknown, max = 200): v is string => typeof v === 'string' && v.length > 0 && v.length <= max && !BAD_CHARS.test(v);

/** single exceptions → clean copies. Only rule, path and target reach the nginx file: the rule is a Core Rule Set
 *  detection rule, the path a pattern like everywhere else ("/" alone is allowed here), the target one named
 *  parameter, cookie or header. */
function checkWafExceptions(v: unknown): WafException[] {
  if (v === undefined) return [];
  if (!Array.isArray(v) || v.length > MAX_WAF_EXCEPTIONS) throw err('wafExceptions', `At most ${MAX_WAF_EXCEPTIONS} exceptions`);
  const seen = new Set<string>();
  return v.map((x: unknown): WafException => {
    if (!isObj(x)) throw err('wafExceptions', 'Invalid exception');
    if (typeof x.rule !== 'string' || !WAF_RULE_RE.test(x.rule)) throw err('wafExceptions', 'This rule cannot be excluded');
    if (x.path !== '/' && !pathSegments(x.path)) throw err('wafExceptions', 'Invalid path');
    const target = x.target ?? null;
    if (target !== null && (typeof target !== 'string' || !WAF_TARGET_RE.test(target))) throw err('wafExceptions', 'Invalid exception target');
    const key = `${x.rule} ${x.path as string} ${target ?? ''}`;
    if (seen.has(key)) throw err('wafExceptions', 'Duplicate exception');
    seen.add(key);
    const msg = x.msg ?? null, by = x.by ?? null, at = x.at ?? null;
    if (msg !== null && !okName(msg)) throw err('wafExceptions', 'Invalid exception');
    if (by !== null && !okName(by)) throw err('wafExceptions', 'Invalid exception');
    if (at !== null && !okDate(at)) throw err('wafExceptions', 'Invalid exception');
    return { rule: x.rule, path: x.path as string, target: target as string | null, msg: msg as string | null, by: by as string | null, at: at as string | null };
  });
}

/** response headers → clean copy; missing → what the edge sent before the setting existed */
function checkHeaders(v: unknown): SiteHeaders {
  if (v === undefined) return { ...HEADERS_DEFAULT };
  if (!isObj(v)) throw err('headers', 'Invalid header settings');
  const frame = v.frame === undefined ? HEADERS_DEFAULT.frame : v.frame;
  if (!(FRAME_MODES as readonly unknown[]).includes(frame)) throw err('headers', 'Unknown frame setting');
  const noindex = v.noindex === undefined ? HEADERS_DEFAULT.noindex : v.noindex;
  const permissions = v.permissions === undefined ? HEADERS_DEFAULT.permissions : v.permissions;
  if (typeof noindex !== 'boolean' || typeof permissions !== 'boolean') throw err('headers', 'Invalid header settings');
  return { frame: frame as FrameMode, noindex, permissions };
}

/** bot check of a site → clean copy; missing → off (sites saved before the setting existed) */
function checkBotCheck(v: unknown, profile: unknown): SiteBotCheck {
  if (v === undefined) return { ...BOT_DEFAULT, skipPaths: [] };
  if (!isObj(v)) throw err('botCheck', 'Invalid bot check settings');
  const mode = v.mode === undefined ? BOT_DEFAULT.mode : v.mode;
  if (!(BOT_MODES as readonly unknown[]).includes(mode)) throw err('botCheck', 'Unknown bot check mode');
  const ttlH = v.ttlH === undefined ? BOT_DEFAULT.ttlH : v.ttlH;
  if (!int(ttlH, BOT_TTL_H.min, BOT_TTL_H.max)) throw err('botCheck', `Validity: ${BOT_TTL_H.min}–${BOT_TTL_H.max} hours`);
  const skipPaths = pathList(v.skipPaths ?? [], 'botCheck', MAX_BOT_SKIP, true, profile);
  // "/*" would name every path below the root: the check would be off without the setting saying so
  if (skipPaths.some((q) => pathSegments(q)?.[0] === '*')) throw err('botCheck', 'Paths without check: the first part cannot be "*"');
  return { mode: mode as BotMode, ttlH, skipPaths };
}

/** sign-in in front of the site → clean copy; missing (sites saved before v1.2.3) → none. Free paths match exactly, the
 *  paths to protect with everything below them; no wildcards in either. */
function checkLogin(v: unknown, profile: unknown): SiteLogin | null {
  if (v === undefined || v === null) return null;
  if (!isObj(v) || (v.mode !== 'all' && v.mode !== 'paths')) throw err('login', 'Invalid sign-in settings');
  // a list of the other mode would be dropped without a word
  if (v[v.mode === 'all' ? 'paths' : 'free'] !== undefined) throw err('login', 'Invalid sign-in settings');
  if (v.mode === 'all') return { mode: 'all', free: pathList(v.free ?? [], 'login', MAX_LOGIN_PATHS, false, profile) };
  const paths = pathList(v.paths ?? [], 'login', MAX_LOGIN_PATHS, false, profile);
  if (!paths.length) throw err('login', 'At least one path');
  return { mode: 'paths', paths };
}

/** the target sites.json has for a login address, for a version that does not know the kind (control/site-login.mjs) */
export const LOGIN_STORED_UPSTREAM = 'cordon-login:9091';
const isEmpty = (v: unknown) => v === undefined || v === null || v === '' || (Array.isArray(v) && v.length === 0);
/** the same for the dashboard's own domain (control/site-dashboard.mjs) */
export const DASH_STORED_UPSTREAM = 'cordon-dashboard:9091';

/** the dashboard itself: one host name, and nothing that belongs to an application */
function checkDashboardAddress(raw: Record<string, unknown>, others: Site[]): void {
  if (others.some((s) => s.kind === 'dashboard')) throw err('kind', 'The dashboard has an address already');
  if ((raw.domains as unknown[]).length !== 1) throw err('domains', 'The dashboard has exactly one domain');
  if (raw.upstream !== DASH_STORED_UPSTREAM && !isEmpty(raw.upstream)) throw err('upstream', 'The address of the dashboard has no such setting');
  for (const k of ['methods', 'hiddenPaths', 'special', 'ingest', 'login']) if (!isEmpty(raw[k])) throw err(k, 'The address of the dashboard has no such setting');
  if (isObj(raw.botCheck) && raw.botCheck.mode !== undefined && raw.botCheck.mode !== 'off') throw err('botCheck', 'The address of the dashboard has no such setting');
  if (raw.deviceCert !== undefined && typeof raw.deviceCert !== 'boolean') throw err('deviceCert', 'Invalid setting');
}

/** a login address: one host name below the domain it covers, and nothing that belongs to an application */
function checkLoginAddress(raw: Record<string, unknown>, others: Site[]): void {
  if (loginAddresses(others).length >= MAX_LOGIN_SITES) throw err('kind', `At most ${MAX_LOGIN_SITES} login addresses`);
  const list = raw.domains as unknown[];
  if (list.length !== 1) throw err('domains', 'A login address has exactly one domain');
  const host = normHost(list[0]);
  if (!host) throw err('domains', 'Invalid domain');
  const covers = coversOf(host);
  if (!covers) throw err('domains', 'A login address needs a name below the domain, such as login.example.com');
  // the browser sends the cookie of both addresses to the same app: the sign-in service refuses such a pair
  if (loginAddresses(others).some((a) => isUnder(a.covers, covers) || isUnder(covers, a.covers))) throw err('domains', 'Another login address already covers this domain');
  if (raw.upstream !== LOGIN_STORED_UPSTREAM && !isEmpty(raw.upstream)) throw err('upstream', 'A login address has no such setting');
  for (const k of ['methods', 'hiddenPaths', 'special', 'ingest', 'login']) if (!isEmpty(raw[k])) throw err(k, 'A login address has no such setting');
  if (isObj(raw.botCheck) && raw.botCheck.mode !== undefined && raw.botCheck.mode !== 'off') throw err('botCheck', 'A login address has no such setting');
}

export function checkSite(raw: unknown, others: Site[] = [], ctx: SiteCtx = {}): Site {
  if (!isObj(raw)) throw err('site', 'Site missing');
  if (typeof raw.id !== 'string' || !ID_RE.test(raw.id)) throw err('id', 'Id: lowercase letters, digits and "-", starting with a letter, at most 31 characters');
  const id = raw.id;
  if (others.some((o) => o.id === id)) throw err('id', 'Id already in use');
  if (typeof raw.enabled !== 'boolean') throw err('enabled', 'Invalid setting');
  if (!Array.isArray(raw.domains) || raw.domains.length < 1 || raw.domains.length > MAX_DOMAINS) throw err('domains', `1–${MAX_DOMAINS} domains`);
  if (raw.kind !== undefined && raw.kind !== 'login' && raw.kind !== 'dashboard') throw err('kind', 'Unknown site kind');
  const isLogin = raw.kind === 'login', isDash = raw.kind === 'dashboard';
  if (isDash) {
    checkDashboardAddress(raw, others);
    // fixed: the dashboard is a Next.js application, takes at most 1 MB and is never found by search engines or shown in a frame
    raw = { ...raw, profile: 'nextjs', maxBodyMB: 1, wafSets: ['nextjs'], headers: { frame: 'deny', noindex: true, permissions: false }, authPaths: [], authFail: [401], htmlNoCache: false };
  } else if (isLogin) {
    checkLoginAddress(raw, others);
    raw = { ...raw, profile: 'generic', maxBodyMB: raw.maxBodyMB ?? 1 };
  }
  if (!isObj(raw) || !Array.isArray(raw.domains)) throw err('site', 'Site missing'); // for the type only
  const taken = new Set<string>();
  for (const o of others) { for (const d of o.domains) taken.add(d); if (o.ingest) taken.add(o.ingest.hostname); }
  const monitorHost = typeof ctx.monitorHostname === 'string' ? ctx.monitorHostname.toLowerCase() : '';
  if (monitorHost) taken.add(monitorHost);
  const domains: string[] = [];
  for (const d of raw.domains) {
    const h = normHost(d);
    if (!h) throw err('domains', 'Invalid domain');
    if (domains.includes(h)) throw err('domains', 'Duplicate domain');
    if (taken.has(h)) throw err('domains', 'Domain already used elsewhere');
    domains.push(h);
  }
  const upstream = isLogin || isDash ? '' : normUpstream(raw.upstream, { ...ctx, monitorHostname: monitorHost, ownDomains: domains });
  if (!(PROFILES as readonly unknown[]).includes(raw.profile)) throw err('profile', 'Unknown profile');
  if (!(WAF_MODES as readonly unknown[]).includes(raw.waf)) throw err('waf', 'Unknown WAF mode');
  if (!int(raw.maxBodyMB, 1, 1024)) throw err('maxBodyMB', 'Body size: 1–1024 MB');
  if (!(CERT_MODES as readonly unknown[]).includes(raw.cert)) throw err('cert', 'Unknown certificate setting');
  const authPaths = pathList(raw.authPaths ?? [], 'authPaths', MAX_AUTH_PATHS, true, raw.profile);
  const authFail = checkAuthFail(raw.authFail);
  const wafX = checkWaf(raw);
  const wafExceptions = checkWafExceptions(raw.wafExceptions);
  const methods = checkMethods(raw.methods);
  const headers = checkHeaders(raw.headers);
  const uaRules = raw.uaRules === undefined ? true : raw.uaRules;
  if (typeof uaRules !== 'boolean') throw err('uaRules', 'Invalid setting');
  // sites saved before v0.19.0 have no such field: reachable from anywhere, as before
  const lanOnly = raw.lanOnly === undefined ? false : raw.lanOnly;
  if (typeof lanOnly !== 'boolean') throw err('lanOnly', 'Invalid setting');
  // sites saved before v1.0.1 have no such field: the application decides how browsers cache its pages, as before
  const htmlNoCache = raw.htmlNoCache === undefined ? false : raw.htmlNoCache;
  if (typeof htmlNoCache !== 'boolean') throw err('htmlNoCache', 'Invalid setting');
  const botCheck = checkBotCheck(raw.botCheck, raw.profile);
  const hiddenPaths = pathList(raw.hiddenPaths ?? [], 'hiddenPaths', MAX_HIDDEN_PATHS, true, raw.profile);
  const healthPath = checkHealthPath(raw.healthPath);
  const special = checkSpecial(raw.special ?? [], [...authPaths, ...hiddenPaths].map((p) => pathSegments(p) as string[]), raw.profile);
  const login = checkLogin(raw.login, raw.profile);
  const ingest = checkIngest(raw.ingest);
  if (ingest && (taken.has(ingest.hostname) || domains.includes(ingest.hostname))) throw err('ingest.hostname', 'Host name already used elsewhere');
  const updated = raw.updated ?? null;
  if (updated !== null && (typeof updated !== 'string' || !ISO_RE.test(updated))) throw err('updated', 'Invalid date');
  const updatedBy = raw.updatedBy ?? null;
  if (updatedBy !== null && (typeof updatedBy !== 'string' || !updatedBy || updatedBy.length > 200 || BAD_CHARS.test(updatedBy)))
    throw err('updatedBy', 'Invalid user');
  return {
    ...(isLogin ? { kind: 'login' as const } : isDash ? { kind: 'dashboard' as const, deviceCert: raw.deviceCert === true } : {}),
    id, enabled: raw.enabled as boolean, domains, upstream, profile: raw.profile as SiteProfile, waf: raw.waf as SiteWaf, maxBodyMB: raw.maxBodyMB,
    cert: raw.cert as SiteCert, authPaths, authFail, hiddenPaths, healthPath, special, ...wafX, wafExceptions, methods, headers, uaRules, botCheck, lanOnly, htmlNoCache, login, ingest, updated: updated as string | null, updatedBy: updatedBy as string | null,
  };
}

/** one site from the browser → clean copy (unknown keys dropped, domains lowercased) or the failing field.
 *  `others`: the other (valid) sites – id, domains and ingest host must be unique across them and ctx.monitorHostname. */
export function validateSite(input: unknown, others: Site[] = [], ctx: SiteCtx = {}): SiteResult {
  try { return { ok: true, site: checkSite(input, others, ctx) }; } catch (e) {
    if (e instanceof SiteError) return { ok: false, field: e.field, message: e.message };
    throw e;
  }
}

/** a whole list ({version: 1, sites} or a plain list) – each site checked against the ones before it */
export function checkSites(raw: unknown, ctx: SiteCtx = {}): { version: 1; sites: Site[] } {
  const list = Array.isArray(raw) ? raw : isObj(raw) ? raw.sites : undefined;
  if (isObj(raw) && raw.version !== undefined && raw.version !== 1) throw err('sites', 'Unknown sites.json version');
  if (!Array.isArray(list)) throw err('sites', 'Sites are not a list');
  if (list.length > MAX_SITES) throw err('sites', `At most ${MAX_SITES} sites`);
  const sites: Site[] = [];
  for (const s of list) sites.push(checkSite(s, sites, ctx));
  return { version: 1, sites };
}

/** proxy token for an ingest host: 32–128 characters [A-Za-z0-9_-] */
export const isIngestToken = (t: unknown): t is string => typeof t === 'string' && TOKEN_RE.test(t);

// --- stack settings ---

export type StackKey =
  | 'CORDON_IP' | 'LAN_PARENT' | 'LAN_SUBNET' | 'LAN_GATEWAY' | 'LAN_DNS_1' | 'LAN_DNS_2' | 'TZ' | 'MODSEC_RULE_ENGINE'
  | 'MODSEC_PARANOIA' | 'MODSEC_ANOMALY_INBOUND' | 'MODSEC_ANOMALY_OUTBOUND' | 'F2B_IGNORE_IP' | 'GEO_FAIL_OPEN' | 'LOCAL_NETS' | 'DESEC_TOKEN' | 'COMPOSE_PROFILES'
  | 'MONITOR_IP' | 'MONITOR_PARENT' | 'MONITOR_SUBNET' | 'MONITOR_GATEWAY' | 'MONITOR_HOSTNAME'
  | 'MONITOR_BIND' | 'MONITOR_PORT' | 'MONITOR_HTTPS_PORT';
export interface StackKeyDef { test: (v: string) => boolean; secret: boolean; file: 'edge' | 'monitor'; empty?: boolean }

const ipv4 = (v: string) => IPV4_RE.test(v);
/** a host address on the LAN: not 0/8, loopback, multicast/reserved or broadcast */
const hostIp4 = (v: string) => { const p = v4parts(v); return !!p && p[0] !== 0 && p[0] !== 127 && p[0] < 224; };
const ipv6 = (v: string) => /^[0-9a-fA-F:]{2,39}$/.test(v) && net.isIP(v) === 6;
const subnet4 = (v: string) => {
  const m = /^(.+)\/(\d{1,2})$/.exec(v);
  if (!m || !hostIp4(m[1]) || !/^(?:[89]|[12]\d|30)$/.test(m[2])) return false;
  return normCidr(v) === v;
};
const anyAddrOrCidr = (v: string) => normCidr(v, { 4: 8, 6: 16 }) !== null;
// extra local networks (LOCAL_NETS): canonical CIDRs or addresses, nothing broader than /8 (IPv4) or /16 (IPv6) – they
// count as LAN like the private networks (no country filter, no limits, lockdown and "local network only" let them in)
const localNets = (v: string) => { const p = v.split(' '); return v.length <= 1000 && p.length >= 1 && p.length <= 20 && p.every((x) => normCidr(x, { 4: 8, 6: 16 }) === x); };
const iface = (v: string) => /^[A-Za-z0-9][A-Za-z0-9._-]{0,14}$/.test(v);
// where the dashboard listens on a rented server: the server itself (SSH tunnel) or a private network or VPN, never a public address
const bindIp = (v: string) => {
  const p = v4parts(v);
  if (!p) return false;
  return v === '127.0.0.1' || p[0] === 10 || (p[0] === 172 && p[1] >= 16 && p[1] <= 31) || (p[0] === 192 && p[1] === 168) || (p[0] === 100 && p[1] >= 64 && p[1] <= 127);
};
const hostPort = (v: string) => /^[1-9]\d{3,4}$/.test(v) && +v >= 1024 && +v <= 65535;
const anomaly = (v: string) => /^(?:[1-9]|[1-9]\d|100)$/.test(v);

export const STACK_KEYS: Readonly<Record<StackKey, StackKeyDef>> = Object.freeze({
  CORDON_IP: { test: hostIp4, secret: false, file: 'edge' },
  LAN_PARENT: { test: iface, secret: false, file: 'edge' },
  LAN_SUBNET: { test: subnet4, secret: false, file: 'edge' },
  LAN_GATEWAY: { test: hostIp4, secret: false, file: 'edge' },
  LAN_DNS_1: { test: (v) => hostIp4(v) || ipv6(v), secret: false, file: 'edge' },
  LAN_DNS_2: { test: (v) => hostIp4(v) || ipv6(v), secret: false, file: 'edge' }, // never empty: compose renders `dns: - ""`
  TZ: { test: (v) => /^[A-Za-z_]+(?:\/[A-Za-z0-9_+-]+){0,2}$/.test(v) && v.length <= 64, secret: false, file: 'edge' },
  MODSEC_RULE_ENGINE: { test: (v) => v === 'On' || v === 'DetectionOnly', secret: false, file: 'edge' },
  MODSEC_PARANOIA: { test: (v) => /^[1-4]$/.test(v), secret: false, file: 'edge' },
  MODSEC_ANOMALY_INBOUND: { test: anomaly, secret: false, file: 'edge' },
  MODSEC_ANOMALY_OUTBOUND: { test: anomaly, secret: false, file: 'edge' },
  F2B_IGNORE_IP: {
    test: (v) => { const p = v.split(' '); return v.length <= 1500 && p.length >= 1 && p.length <= 30 && p.every(anyAddrOrCidr); },
    secret: false, file: 'edge',
  },
  GEO_FAIL_OPEN: { test: (v) => v === '0' || v === '1', secret: false, file: 'edge' },
  LOCAL_NETS: { test: localNets, secret: false, file: 'edge', empty: true },
  DESEC_TOKEN: { test: (v) => /^[A-Za-z0-9_-]{20,128}$/.test(v), secret: true, file: 'edge' },
  COMPOSE_PROFILES: { test: (v) => v === 'login', secret: false, file: 'edge', empty: true }, // the app sign-in; the agent changes it only through /login/on
  MONITOR_IP: { test: hostIp4, secret: false, file: 'monitor' },
  MONITOR_PARENT: { test: iface, secret: false, file: 'monitor' },
  MONITOR_SUBNET: { test: subnet4, secret: false, file: 'monitor' },
  MONITOR_GATEWAY: { test: hostIp4, secret: false, file: 'monitor' },
  MONITOR_HOSTNAME: { test: (v) => normHost(v) === v, secret: false, file: 'monitor', empty: true },
  MONITOR_BIND: { test: bindIp, secret: false, file: 'monitor' },
  MONITOR_PORT: { test: hostPort, secret: false, file: 'monitor' },
  MONITOR_HTTPS_PORT: { test: hostPort, secret: false, file: 'monitor' },
});
export const isStackKey = (k: unknown): k is StackKey => typeof k === 'string' && Object.hasOwn(STACK_KEYS, k);

export interface StackCtx { sites?: Pick<Site, 'domains' | 'ingest'>[] }
function hostUsedBySite(host: string, sites: StackCtx['sites']): boolean {
  return Array.isArray(sites) && sites.some((x) => x.domains.includes(host) || (!!x.ingest && x.ingest.hostname === host));
}

/** one value, without the cross-field rules; ctx.sites lets MONITOR_HOSTNAME be checked against the sites */
export function validateStackValue(key: string, value: unknown, ctx: StackCtx = {}): boolean {
  if (!isStackKey(key) || typeof value !== 'string') return false;
  const k = STACK_KEYS[key];
  if (value === '') return !!k.empty;
  if (!k.test(value)) return false;
  return !(key === 'MONITOR_HOSTNAME' && hostUsedBySite(value, ctx.sites));
}

function inSubnet(ip: string, cidr: string) {
  const [base, pfx] = cidr.split('/');
  const n = Number(pfx), mask = (0xffffffff << (32 - n)) >>> 0;
  const a = v4num(v4parts(ip)!), b = v4num(v4parts(base)!);
  return { inside: ((a & mask) >>> 0) === b, network: a === b, broadcast: a === ((b | (~mask >>> 0)) >>> 0) };
}

function stackCross(m: Partial<Record<StackKey, string>>): [StackKey, string] | null {
  const groups: [StackKey, StackKey, StackKey][] = [['CORDON_IP', 'LAN_GATEWAY', 'LAN_SUBNET'], ['MONITOR_IP', 'MONITOR_GATEWAY', 'MONITOR_SUBNET']];
  for (const [ipKey, gwKey, netKey] of groups) {
    if (m[ipKey] && m[ipKey] === m[gwKey]) return [ipKey, `${ipKey} equals the gateway`];
    const sn = m[netKey];
    if (!sn) continue;
    for (const k of [ipKey, gwKey]) {
      const v = m[k];
      if (!v) continue;
      const r = inSubnet(v, sn);
      if (!r.inside) return [k, `${k} is not inside ${netKey}`];
      if (r.network || r.broadcast) return [k, `${k} is the network or broadcast address`];
    }
  }
  if (m.CORDON_IP && m.CORDON_IP === m.MONITOR_IP) return ['MONITOR_IP', 'Edge and dashboard need different addresses'];
  if (m.MONITOR_PORT && m.MONITOR_PORT === m.MONITOR_HTTPS_PORT) return ['MONITOR_HTTPS_PORT', 'The two ports must differ'];
  return null;
}

export type StackResult = { ok: true; values: Partial<Record<StackKey, string>> } | { ok: false; field: string; message: string };

/** a (partial) update, checked per key and across fields against the merged result with `current` (same as the
 *  agent's checkStack) */
export function validateStack(values: unknown, current: Record<string, unknown> = {}, ctx: StackCtx = {}): StackResult {
  if (!isObj(values)) return { ok: false, field: 'stack', message: 'Values missing' };
  const keys = Object.keys(values);
  if (keys.length < 1) return { ok: false, field: 'stack', message: 'Nothing to change' };
  const out: Partial<Record<StackKey, string>> = {};
  for (const key of keys) {
    if (!isStackKey(key)) return { ok: false, field: key, message: 'Unknown setting' };
    if (!validateStackValue(key, values[key])) return { ok: false, field: key, message: `Invalid value for ${key}` };
    if (key === 'MONITOR_HOSTNAME' && hostUsedBySite(values[key] as string, ctx.sites)) return { ok: false, field: key, message: 'Host name already used by a site' };
    out[key] = values[key] as string;
  }
  const merged: Partial<Record<StackKey, string>> = {};
  for (const key of Object.keys(STACK_KEYS) as StackKey[]) {
    const v = Object.hasOwn(out, key) ? out[key] : (isObj(current) && Object.hasOwn(current, key) ? current[key] : undefined);
    if (typeof v === 'string' && v !== '' && validateStackValue(key, v)) merged[key] = v;
  }
  const cross = stackCross(merged);
  if (cross) return { ok: false, field: cross[0], message: cross[1] };
  return { ok: true, values: out };
}
