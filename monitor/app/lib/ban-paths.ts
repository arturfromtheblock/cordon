// Ban paths (Bans › Ban paths): a request for one of these paths is closed without an answer and its address is banned
// on the first hit (Fail2Ban jail "cordon-trap"). Same checks, order and messages as the agent's
// monitor/control/ban-paths.mjs – both run test/fixtures/ban-path-cases.json. Pure.
//
// Pattern: "/.env" exactly this path · "/.git/" (ends in /) the folder and everything in it · "*" any characters inside
// one path segment · "**/" at the start: at any depth. Upper and lower case do not matter.
import { BP_LITERAL_MIN, BP_NOTE_MAX, BP_PATH_MAX, BP_PATH_MIN, MAX_BAN_PATHS, type BanPathRule, type BanPathSet } from './ban-path-limits.ts';

export { BP_NOTE_MAX, BP_PATH_MAX, BP_PATH_MIN, MAX_BAN_PATHS };
export type { BanPathRule, BanPathSet };

/** Paths every site may serve to ordinary visitors. A pattern that hits one of them is refused (same list as the agent). */
export const ORDINARY_PATHS: readonly string[] = [
  '/', '/index.html', '/favicon.ico', '/robots.txt', '/sitemap.xml', '/manifest.json', '/manifest.webmanifest',
  '/apple-touch-icon.png', '/icon.svg', '/login', '/api/health', '/api/auth/session', '/_next/static/chunks/main.js',
  '/_next/image', '/assets/app.js', '/static/css/main.css', '/images/logo.png', '/.well-known/security.txt',
  '/.well-known/acme-challenge/token', '/.well-known/webauthn', '/sw.js', '/health',
];

const ALLOWED = /^[A-Za-z0-9\-._~!$&'()+,;=:@/*]+$/;
const NOTE_BAD = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u;
const ISO_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?Z$/;
const isObj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v);

/** a rule violation; `message` is the neutral English text the agent uses too (lib/ban-path-messages.ts translates it) */
export class BanPathError extends Error {}
const err = (message: string) => new BanPathError(message);

/** the pattern as a regular expression over a path (no anchors, case is the caller's flag): letters and digits as they
 *  are, "*" as [^/]*, everything else as \xHH. Expects a checked pattern (at most one "*" per segment).
 *  Written so that a backtracking engine (PCRE in nginx, V8 in the dashboard) needs time linear in the path, whatever
 *  the path: a "*" never crosses "/" and a segment holds at most one, so each segment of the path has one way to match;
 *  the end of a pattern without a closing "/" is split into "the segment ends at the path's last /" and "no / follows"
 *  (one expression with an optional "/" let a "*" and the path parameter ";…" share a run of ";" in n² ways); and
 *  "any characters" is [\s\S] (with ".", a line break in a path made the folder end retry for every ";"). */
export function banPathRegex(path: string): string {
  const any = path.startsWith('**/');
  const rest = any ? path.slice(2) : path;
  const dir = rest.length > 1 && rest.endsWith('/');
  const core = dir ? rest.slice(0, -1) : rest;
  const enc = (s: string) => {
    let out = '';
    for (const ch of s) {
      if (/[A-Za-z0-9/]/.test(ch)) out += ch;
      else if (ch === '*') out += '[^/]*';
      else out += `\\x${ch.charCodeAt(0).toString(16).padStart(2, '0')}`;
    }
    return out;
  };
  const head = any ? '(?:/[\\s\\S]*)?' : '';
  // a folder: the folder itself, or "/" or ";" and anything after it
  if (dir) return `${head}${enc(core)}(?:[/;][\\s\\S]*)?$`;
  // a path: the last segment, then nothing, "/", ";…" or "/;…" (no further "/")
  const cut = core.lastIndexOf('/') + 1;
  const last = enc(core.slice(cut));
  return `${head}${enc(core.slice(0, cut))}(?:${last}/(?:;[^/]*)?|(?=[^/]*$)${last}(?:;[^/]*)?)$`;
}

/** a matcher for one pattern (any case) – the way nginx compares it with $uri */
export function banPathMatcher(path: string): (uri: string) => boolean {
  const re = new RegExp(`^${banPathRegex(path)}`, 'i');
  return (uri) => re.test(uri);
}
export const banPathHits = (path: string, uri: string): boolean => banPathMatcher(path)(uri);

/** one rule → clean copy; throws BanPathError (same checks, order and messages as the agent's checkBanPath) */
export function checkBanPath(raw: unknown): BanPathRule {
  if (!isObj(raw)) throw err('Rule missing');
  const path = raw.path;
  if (typeof path !== 'string' || path.length < BP_PATH_MIN || path.length > BP_PATH_MAX)
    throw err(`Path: ${BP_PATH_MIN}–${BP_PATH_MAX} characters`);
  if (!ALLOWED.test(path)) throw err('Path: letters, digits and - . _ ~ ! $ & \' ( ) + , ; = : @ / * only');
  if (!path.startsWith('/') && !path.startsWith('**/')) throw err('Path: must start with / or **/');
  const rest = path.startsWith('**/') ? path.slice(2) : path;
  if (rest.includes('**')) throw err('Path: ** only at the start, as **/');
  if (/\/\//.test(rest)) throw err('Path: no empty segment (//)');
  if (rest.split('/').some((seg) => seg === '.' || seg === '..')) throw err('Path: no . or .. segments');
  if ((path.match(/[A-Za-z0-9]/g) ?? []).length < BP_LITERAL_MIN) throw err(`Path: at least ${BP_LITERAL_MIN} letters or digits`);
  if (rest.split('/').some((seg) => seg.indexOf('*') !== seg.lastIndexOf('*'))) throw err('Path: at most one * per segment');
  const hits = banPathMatcher(path);
  if (ORDINARY_PATHS.some(hits)) throw err('This pattern hits paths ordinary visitors request');
  const note = raw.note ?? '';
  if (typeof note !== 'string' || note.length > BP_NOTE_MAX || NOTE_BAD.test(note)) throw err(`Note: at most ${BP_NOTE_MAX} characters`);
  const by = raw.by ?? null;
  if (by !== null && (typeof by !== 'string' || !by || by.length > 200 || NOTE_BAD.test(by))) throw err('Invalid user');
  const at = raw.at ?? null;
  if (at !== null && (typeof at !== 'string' || !ISO_RE.test(at))) throw err('Invalid date');
  return { path, note, by: by as string | null, at: at as string | null };
}

/** the whole setting ({ rules }) → clean copy; throws BanPathError (same as the agent's checkBanPaths) */
export function checkBanPaths(raw: unknown): BanPathSet {
  if (!isObj(raw)) throw err('Rules missing');
  if (!Array.isArray(raw.rules)) throw err('Rules are not a list');
  if (raw.rules.length > MAX_BAN_PATHS) throw err(`At most ${MAX_BAN_PATHS} rules`);
  const seen = new Set<string>();
  const rules: BanPathRule[] = [];
  for (const r of raw.rules) {
    const c = checkBanPath(r);
    const key = c.path.toLowerCase();
    if (seen.has(key)) throw err('Duplicate rule');
    seen.add(key);
    rules.push(c);
  }
  return { rules };
}

/** the problem of one pattern as its message, or null when it is fine (live check in the "Add rule" dialog) */
export function banPathProblem(raw: unknown): string | null {
  try { checkBanPath(raw); return null; } catch (e) {
    if (e instanceof BanPathError) return e.message;
    throw e;
  }
}

/** what the agent returned → the rules that are well-formed (others skipped), or null when it is no rule set at all.
 *  Lenient on purpose: the page shows what is in force; a change is always checked as a whole with checkBanPaths. */
export function cleanBanPaths(raw: unknown): BanPathSet | null {
  if (!isObj(raw) || !Array.isArray(raw.rules)) return null;
  const rules: BanPathRule[] = [];
  for (const r of raw.rules.slice(0, MAX_BAN_PATHS)) {
    if (!isObj(r) || typeof r.path !== 'string' || !ALLOWED.test(r.path) || r.path.length > BP_PATH_MAX) continue;
    rules.push({
      path: r.path, note: typeof r.note === 'string' ? r.note.slice(0, BP_NOTE_MAX) : '',
      by: typeof r.by === 'string' && r.by ? r.by.slice(0, 200) : null, at: typeof r.at === 'string' && ISO_RE.test(r.at) ? r.at : null,
    });
  }
  return { rules };
}

/** paths a site uses on purpose (sign-in, special paths, health check, paths without bot check); "*" stands for one
 *  segment there – a sample value is put in */
export interface SitePaths { id: string; paths: readonly string[] }
/** the first site path the pattern hits, as "<site>: <path>", or null */
export function siteConflict(path: string, sites: readonly SitePaths[]): string | null {
  const hits = banPathMatcher(path);
  for (const s of sites) {
    for (const p of s.paths) {
      const sample = p.replace(/\*/g, 'x');
      if (hits(sample) || hits(`${sample.replace(/\/$/, '')}/x`)) return `${s.id}: ${p}`;
    }
  }
  return null;
}

export type BanPathChange = { kind: 'add' | 'remove'; paths: string[]; set: BanPathSet };

/** thrown for a change that names nothing to do (unknown operation, rule not in the list, nothing new in a group) */
export class BanPathOpError extends Error {
  code: 'op' | 'notFound' | 'nothing';
  constructor(code: 'op' | 'notFound' | 'nothing') { super(code); this.code = code; }
}
/** thrown when a pattern hits a path one of the sites uses */
export class BanPathConflictError extends Error {
  path: string; site: string;
  constructor(path: string, site: string) { super('conflict'); this.path = path; this.site = site; }
}

/**
 * One change from the browser applied to the current set:
 *   { op: 'add', rule: { path, note } }      – one rule; `by` and `at` are set here, never taken from the body
 *   { op: 'preset', rules: [{ path, note }] } – several at once (a suggestion group); paths already there are kept
 *   { op: 'remove', path }                   – by path, without regard to case
 * A new pattern that hits a path of a site is refused (BanPathConflictError). Existing rules keep who added them and
 * when. The result has passed checkBanPaths as a whole (BanPathError otherwise).
 */
export function applyBanPathOp(cur: BanPathSet, body: Record<string, unknown>, now: Date, by: string, sites: readonly SitePaths[] = []): BanPathChange {
  const at = now.toISOString().replace(/\.\d{3}Z$/, 'Z');
  const has = (p: string) => cur.rules.some((r) => r.path.toLowerCase() === p.toLowerCase());
  const fresh = (raw: unknown): BanPathRule => {
    const r = isObj(raw) ? raw : {};
    const rule = checkBanPath({ path: typeof r.path === 'string' ? r.path.trim() : r.path, note: typeof r.note === 'string' ? r.note.trim() : r.note, by, at });
    const c = siteConflict(rule.path, sites);
    if (c) throw new BanPathConflictError(rule.path, c);
    return rule;
  };
  switch (body.op) {
    case 'add': {
      const rule = fresh(body.rule);
      return { kind: 'add', paths: [rule.path], set: checkBanPaths({ rules: [...cur.rules, rule] }) };
    }
    case 'preset': {
      if (!Array.isArray(body.rules) || body.rules.length > MAX_BAN_PATHS) throw new BanPathOpError('op');
      const added: BanPathRule[] = [];
      for (const raw of body.rules) {
        const rule = fresh(raw);
        if (!has(rule.path) && !added.some((a) => a.path.toLowerCase() === rule.path.toLowerCase())) added.push(rule);
      }
      if (!added.length) throw new BanPathOpError('nothing');
      return { kind: 'add', paths: added.map((r) => r.path), set: checkBanPaths({ rules: [...cur.rules, ...added] }) };
    }
    case 'remove': {
      const path = typeof body.path === 'string' ? body.path : '';
      if (!path || !has(path)) throw new BanPathOpError('notFound');
      const removed = cur.rules.filter((r) => r.path.toLowerCase() === path.toLowerCase()).map((r) => r.path);
      return { kind: 'remove', paths: removed, set: { rules: cur.rules.filter((r) => r.path.toLowerCase() !== path.toLowerCase()) } };
    }
    default:
      throw new BanPathOpError('op');
  }
}
