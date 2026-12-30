// Sites, API ingest and stack settings: validation and nginx rendering. Pure (no I/O, no packages) – server.mjs does
// the file writes, `nginx -t` and reloads. The monitor checks the same rules in monitor/app/lib/sites.ts (it cannot import
// this file); both test suites read monitor/app/test/fixtures/site-cases.json, so keep the two in step.
//
// Security model: every value that reaches a rendered file is validated here against a strict character set first
// (host names [a-z0-9.-], paths [A-Za-z0-9._~/-] and "*", numbers as integers, fixed enums). Nothing a user typed is
// ever written into nginx syntax without having passed these checks – renderSite/renderIngest validate again.
import net from 'node:net';
import { checkDetect, DECOY_PATH_RE, FETCHERS, wordPatterns } from './detect.mjs';
import { uaPattern } from './ua-rules.mjs';
import {
  coveredParts, coversOf, isUnder, LOGIN_APP_UP, LOGIN_AUTH_PATHS, LOGIN_STORED_UPSTREAM, LOGIN_WAF_RULES, loginAddresses, loginFor, loginSiteParts, MAX_LOGIN_PATHS,
  MAX_LOGIN_SITES, protectedParts,
} from './site-login.mjs';
import { REFUSE_STATUS } from './front.mjs';
import { DASH_APP_UP, DASH_AUTH_PATHS, DASH_STORED_UPSTREAM, DASH_WAF_RULES, dashboardParts, MAX_DASHBOARD_SITES } from './site-dashboard.mjs';

export const MAX_SITES = 50;
export const MAX_DOMAINS = 10;
export const MAX_AUTH_PATHS = 10;
export const MAX_HIDDEN_PATHS = 20;
export const MAX_SPECIAL = 20;
export const MAX_INGEST_PATHS = 10;
export const MAX_INGEST_ALLOW = 100;
export const MAX_PATH = 200;
export const HEALTH_PATH_DEFAULT = '/';
export const PROFILES = ['generic', 'nextjs'];
export const WAF_MODES = ['on', 'detect', 'off'];
export const CERT_MODES = ['shared', 'own'];
export const SPECIAL_KINDS = ['upload', 'download', 'webhook'];
// Webhook paths (calls from another service, e.g. a ticketing system): POST only, small body, short time-outs, their own
// rate limit per site instead of cordon_general. Fixed values – the sender's retries absorb the rest.
export const WEBHOOK_RATE = 50;
export const WEBHOOK_BURST = 500;
/** connections at the same time per address on an open webhook path (60 elsewhere): one sender may deliver a whole batch */
const WEBHOOK_CONN = 200;
export const INGEST_DEFAULTS = { bodyMB: 4, rate: 5 };
// Answers of the application that count as a failed sign-in on a login path (POST, PUT, PATCH, DELETE). Fail2Ban's jail "cordon-auth"
// bans on them; an empty list leaves only the rate limit. Default as before: 401 and 403.
export const AUTH_FAIL_CODES = [400, 401, 403, 422];
export const AUTH_FAIL_DEFAULT = [401, 403];
// WAF exceptions per site (rendered into the site's server block, so they exist for this site only):
//  - sets: fixed bundles of ModSecurity exclusions for a framework or library (see wafRules below)
//  - text arguments: parameters that carry free text (names, search words) – the command-injection rules skip them
//  - raw body paths: paths whose request body the WAF does not parse (the application checks the upload itself)
export const WAF_SETS = ['nextjs', 'better-auth'];
export const MAX_WAF_ARGS = 20;
// Methods a site may allow on top of GET, HEAD, POST and OPTIONS (ALLOWED_METHODS in docker-compose.yml, rule 911100 of
// the Core Rule Set). Copy for the browser: monitor/app/lib/site-methods.ts
export const EXTRA_METHODS = ['PUT', 'PATCH', 'DELETE'];
export const MAX_WAF_PATHS = 20;
const WAF_ARG_RE = /^[A-Za-z0-9_.-]{1,40}$/;
// Single exceptions for false positives (v0.12.0): one detection rule of the Core Rule Set (request 911xxx–944xxx,
// response 950xxx–956xxx – never the blocking/reporting rules 949110, 959100, 980xxx or the edge's own 10xxx/11xxx)
// stops checking one path of the site, or only one named parameter, cookie or header there.
export const MAX_WAF_EXCEPTIONS = 30;
export const WAF_RULE_RE = /^9(?:1[1-9]|[23]\d|4[0-4]|5[0-6])\d{3}$/;
export const WAF_TARGET_RE = /^(?:ARGS|ARGS_NAMES|REQUEST_COOKIES|REQUEST_COOKIES_NAMES|REQUEST_HEADERS):[A-Za-z0-9_.-]{1,80}$/;
// Response headers of a site (v0.12.0): frame protection ("app" = the application decides), search engines, browser features
export const FRAME_MODES = ['app', 'deny', 'sameorigin'];
export const HEADERS_DEFAULT = { frame: 'app', noindex: true, permissions: false };
export const PERMISSIONS_OFF = ['camera', 'microphone', 'geolocation', 'payment', 'usb'];
// Before v0.11.0 these exclusions were global (modsecurity/REQUEST-900-…): a site with profile "nextjs" that was saved
// before the settings existed keeps them, so an update changes nothing for it. New sites start without.
export const LEGACY_WAF = {
  nextjs: {
    wafSets: ['nextjs', 'better-auth'],
    wafTextArgs: ['q', 'sel', 'vkn'],
    wafRawBodyPaths: ['/api/c/*/imports', '/api/c/*/dsfinvk', '/api/c/*/documents', '/api/c/*/packages', '/api/c/*/exports/inspect',
      '/api/feedback/*/screens', '/api/admin/company-import'],
  },
  generic: { wafSets: [], wafTextArgs: [], wafRawBodyPaths: [] },
};
// The access log format "cordon" of nginx/templates/conf.d/default.conf.template, piece by piece – a site's login paths
// log with the same format plus " login=0|1" (test/sites.test.mjs compares this with the template).
export const CORDON_LOG_FORMAT = [
  '$remote_addr - [$time_local] "$request_method $request_uri $server_protocol" ',
  '$status $body_bytes_sent rt=$request_time geo=$geo_ok ban=$cordon_banned mode=$cordon_lock ',
  'allow=$cordon_allow host="$host" ua="$http_user_agent" up="$upstream_status"',
];
// stack containers never reachable as an upstream (the public internet must not reach the agent or the dashboard)
export const FORBIDDEN_UPSTREAM_HOSTS = ['localhost', 'cordon-control', 'cordon-monitor', 'cordon-nginx', 'cordon-fail2ban', 'cordon-acme',
  // their compose service names resolve too (on the shared networks "monitor" is the dashboard itself)
  'monitor', 'control', 'nginx', 'acme', 'fail2ban'];
// broadest accepted network in an ingest source allowlist
export const INGEST_MIN_PREFIX = { 4: 8, 6: 16 };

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

export function siteErr(field, message) {
  return Object.assign(new Error(message), { status: 400, field });
}
const isObj = (v) => !!v && typeof v === 'object' && !Array.isArray(v);
const int = (v, lo, hi) => Number.isInteger(v) && v >= lo && v <= hi;

// --- host names, addresses ---

/** host name rules shared by domains, ingest host and dashboard host: lowercase after normalising, ASCII only,
 *  labels [a-z0-9-] 1–63 without leading/trailing hyphen, ≥ minLabels labels, ≤ 253, last label not numeric (no IPs) */
export function normHost(v, minLabels = 2, underscore = false) {
  if (typeof v !== 'string' || v.length < 1 || v.length > 253) return null;
  const s = v.toLowerCase();
  // toLowerCase maps some non-ASCII letters (e.g. "K" Kelvin sign → "k") – check the result is plain ASCII and
  // the original was too, so look-alikes never pass as a different host
  const chars = underscore ? /^[a-z0-9._-]+$/ : /^[a-z0-9.-]+$/, raw = underscore ? /^[A-Za-z0-9._-]+$/ : /^[A-Za-z0-9.-]+$/;
  if (!chars.test(s) || !raw.test(v)) return null;
  const labels = s.split('.');
  // upstream hosts may be Docker container names ("my_app"): "_" inside a label, never at either end
  const label = underscore ? UPSTREAM_LABEL_RE : LABEL_RE;
  if (labels.length < minLabels || !labels.every((l) => label.test(l))) return null;
  if (/^\d+$/.test(labels[labels.length - 1])) return null;
  // numeric-looking forms ("0x7f000001", "0177.1") that some resolvers read as an address
  if (labels.every((l) => NUMERIC_LABEL.test(l))) return null;
  return s;
}

/** "a.b.c.d" (strict, no leading zeros) → [a,b,c,d] or null */
function v4parts(s) {
  return typeof s === 'string' && IPV4_RE.test(s) ? s.split('.').map(Number) : null;
}
function v4num(p) { return ((p[0] << 24) >>> 0) + (p[1] << 16) + (p[2] << 8) + p[3]; }

/** an address no target may have: this host, link-local, multicast and reserved */
export function forbiddenTarget(ip) {
  const p = v4parts(ip.replace(/^::ffff:(?=\d+\.)/i, ''));
  return p ? p[0] === 0 || p[0] === 127 || (p[0] === 169 && p[1] === 254) || p[0] >= 224 : /^(?:::1?$|::ffff:|fe[89ab]|ff|fd00:ec2::254$)/i.test(ip);
}

/** upstream "host:port" → normalised string; host = DNS name (one label allowed) or IPv4, never loopback/stack */
export function normUpstream(v, ctx = {}) {
  const bad = () => siteErr('upstream', 'Target must be host:port (DNS name or IPv4 address, port 1–65535)');
  if (typeof v !== 'string' || v.length > 260) throw bad();
  const i = v.lastIndexOf(':');
  if (i <= 0) throw bad();
  const hostRaw = v.slice(0, i), port = v.slice(i + 1);
  if (!PORT_RE.test(port) || Number(port) > 65535) throw bad();
  const p = v4parts(hostRaw);
  let host;
  if (p) {
    if (forbiddenTarget(hostRaw))
      throw siteErr('upstream', 'This target address is not allowed');
    host = hostRaw;
  } else {
    host = normHost(hostRaw, 1, true);
    if (!host) throw bad();
    if (FORBIDDEN_UPSTREAM_HOSTS.includes(host)) throw siteErr('upstream', 'This target is not allowed');
  }
  if (ctx.monitorIp && host === ctx.monitorIp) throw siteErr('upstream', 'This target is not allowed');
  if (ctx.monitorBind && host === ctx.monitorBind) throw siteErr('upstream', 'This target is not allowed');
  if (ctx.edgeIp && host === ctx.edgeIp) throw siteErr('upstream', 'This target is not allowed');
  // the site's own domains would send every request back to the edge
  if (Array.isArray(ctx.ownDomains) && ctx.ownDomains.includes(host)) throw siteErr('upstream', 'The target cannot be one of the site\'s own domains');
  if (ctx.monitorHostname && host === ctx.monitorHostname) throw siteErr('upstream', 'This target is not allowed');
  return `${host}:${port}`;
}

// --- paths ---

/** path pattern: "/" + segments of [A-Za-z0-9._~-] or "*" (one whole segment, only when allowed); no "//", no "." or
 *  ".." segments, no trailing slash, not "/" alone, ≤ 200 chars. Returns the segment list or null. */
export function pathSegments(v, allowWildcard = true) {
  if (typeof v !== 'string' || v.length < 2 || v.length > MAX_PATH || v[0] !== '/') return null;
  const segs = v.slice(1).split('/');
  for (const s of segs) {
    if (s === '*') { if (!allowWildcard) return null; continue; }
    if (!SEGMENT_RE.test(s) || s === '.' || s === '..') return null;
  }
  return segs;
}

const reSeg = (s) => (s === '*' ? '[^/]+' : s.replace(/\./g, '\\.'));
/** regex body for a pattern, without the leading "/" (all characters already restricted to [A-Za-z0-9._~-*]) */
function regexBody(pattern) {
  const segs = pathSegments(pattern);
  if (!segs) throw siteErr('path', 'Invalid path');
  return segs.map(reSeg).join('/');
}
/** a ";…" path parameter after a segment: servlet-style upstreams map "/admin;x" and "/a;x/b" to "/admin" and "/a/b" */
const PARAM = '(;[^/]*)?';
/** regex body that also matches path parameters after every segment but the last (the caller ends it with (/|;|$)) */
function paramBody(pattern) {
  const segs = pathSegments(pattern);
  if (!segs) throw siteErr('path', 'Invalid path');
  return segs.map(reSeg).join(`${PARAM}/`);
}
/** nginx location regex: exact → "^/a/[^/]+/b$"; prefix (hidden and auth paths) → "^/a(;[^/]*)?/b(/|;|$)" – also the
 *  ";" path-parameter forms. The prefix form contains ";", so it is always written in double quotes. */
export function pathRegex(pattern, exact) {
  return exact ? `^/${regexBody(pattern)}$` : `^/${paramBody(pattern)}(/|;|$)`;
}

/** Next.js hands out the content of a page a second time as a data file: /admin/x → /_next/data/<build>/[<language>/]admin/x.json,
 *  with a base path in front of "_next". Regex bodies (without the leading "/") for every place the base path can end. */
export function dataBodies(pattern) {
  const segs = pathSegments(pattern).map(reSeg);
  return segs.map((_, i) => `${[...segs.slice(0, i), '_next', 'data', '[^/]+'].join('/')}/([a-z]{2,3}(-[a-z0-9]{2,8})*/)?${segs.slice(i).join('/')}`);
}

/** true when the exact path `path` can fall under the prefix `prefix` ("*" matches any segment on either side) */
function underPrefix(prefixSegs, pathSegs) {
  if (pathSegs.length < prefixSegs.length) return false;
  return prefixSegs.every((s, i) => s === '*' || pathSegs[i] === '*' || s.toLowerCase() === pathSegs[i].toLowerCase());
}

/** paths nginx answers itself or that a location before the site's own captures – a site path there would never apply:
 *  internal pages (first segment "__…"), /robots.txt and /nginx-health (and below), /_next/static/ for profile nextjs */
function reservedPath(segs, profile) {
  if (segs[0].startsWith('__') || segs[0] === 'robots.txt' || segs[0] === 'nginx-health') return true;
  return profile === 'nextjs' && underPrefix(['_next', 'static'], segs);
}
/** two exact patterns that can match the same path ("*" matches any segment) */
function samePathPossible(a, b) {
  return a.length === b.length && a.every((s, i) => s === '*' || b[i] === '*' || s === b[i]);
}

function pathList(v, field, max, allowWildcard = true, profile = null) {
  if (!Array.isArray(v) || v.length > max) throw siteErr(field, `At most ${max} paths`);
  const seen = new Set();
  for (const p of v) {
    const segs = pathSegments(p, allowWildcard);
    if (!segs) throw siteErr(field, 'Invalid path');
    if (profile !== null && reservedPath(segs, profile)) throw siteErr(field, 'This path is handled by the edge itself');
    if (seen.has(p)) throw siteErr(field, 'Duplicate path');
    seen.add(p);
  }
  return [...v];
}

// --- CIDRs (ingest source allowlist) ---

function v6big(s) {
  const [head, tail] = s.split('::');
  const h = head ? head.split(':') : [];
  const t = tail !== undefined ? (tail ? tail.split(':') : []) : [];
  const parts = tail !== undefined ? [...h, ...Array(8 - h.length - t.length).fill('0'), ...t] : h;
  return parts.reduce((a, x) => (a << 16n) | BigInt(parseInt(x || '0', 16)), 0n);
}
function big6text(b) {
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

/** IPv4/IPv6 address or network → normalised text (host bits cleared, prefix left out for a single address), or null.
 *  IPv6 only in plain hex notation (no zone id, no embedded IPv4). */
export function normCidr(v, minPrefix = { 4: 0, 6: 0 }) {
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

function checkSpecial(v, prefixes, profile) {
  if (!Array.isArray(v) || v.length > MAX_SPECIAL) throw siteErr('special', `At most ${MAX_SPECIAL} special paths`);
  const seen = [];
  return v.map((s) => {
    if (!isObj(s)) throw siteErr('special', 'Invalid special path');
    const segs = pathSegments(s.path);
    if (!segs) throw siteErr('special', 'Invalid path');
    if (reservedPath(segs, profile)) throw siteErr('special', 'This path is handled by the edge itself');
    // only the first matching regex location applies – two specials for the same path would hide the second
    if (seen.some((o) => samePathPossible(o, segs))) throw siteErr('special', 'Two special paths match the same path');
    seen.push(segs);
    // auth and hidden paths are matched first – a special path below one of them would never get its settings
    if (prefixes.some((ps) => underPrefix(ps, segs))) throw siteErr('special', 'Special path lies under a login or hidden path');
    if (!SPECIAL_KINDS.includes(s.kind)) throw siteErr('special', 'Unknown kind');
    if (s.kind === 'webhook') {
      if (!int(s.timeoutS, 5, 120)) throw siteErr('special', 'Webhook timeout: 5–120 seconds');
      if (!int(s.maxBodyMB, 1, 16)) throw siteErr('special', 'Webhook size: 1–16 MB');
      // "open": the country filter, the threat lists and automatic bans do not apply to deliveries; absent = they do
      if (s.open !== undefined && typeof s.open !== 'boolean') throw siteErr('special', 'Invalid webhook setting');
      return { path: s.path, kind: 'webhook', maxBodyMB: s.maxBodyMB, timeoutS: s.timeoutS, ...(s.open ? { open: true } : {}) };
    }
    if (!int(s.timeoutS, 60, 3600)) throw siteErr('special', 'Timeout: 60–3600 seconds');
    if (s.kind === 'upload') {
      if (!int(s.maxBodyMB, 1, 16384)) throw siteErr('special', 'Upload size: 1–16384 MB');
      return { path: s.path, kind: 'upload', maxBodyMB: s.maxBodyMB, timeoutS: s.timeoutS };
    }
    if (s.maxBodyMB !== undefined) throw siteErr('special', 'Downloads have no upload size');
    return { path: s.path, kind: 'download', timeoutS: s.timeoutS };
  });
}

/** status codes that count as a failed sign-in → sorted copy; missing → the default (sites saved before this setting) */
function checkAuthFail(v) {
  if (v === undefined) return [...AUTH_FAIL_DEFAULT];
  if (!Array.isArray(v) || v.length > AUTH_FAIL_CODES.length) throw siteErr('authFail', 'Invalid status codes');
  const out = [];
  for (const c of v) {
    if (!AUTH_FAIL_CODES.includes(c)) throw siteErr('authFail', `Status codes: ${AUTH_FAIL_CODES.join(', ')}`);
    if (out.includes(c)) throw siteErr('authFail', 'Duplicate status code');
    out.push(c);
  }
  return out.sort((a, b) => a - b);
}

/** WAF exceptions of one site → clean copies. A site without `wafSets` was saved before the settings existed and gets
 *  what applied to it until then (LEGACY_WAF by profile). */
function checkWaf(raw) {
  if (raw.wafSets === undefined && raw.wafTextArgs === undefined && raw.wafRawBodyPaths === undefined) {
    const l = LEGACY_WAF[raw.profile] ?? LEGACY_WAF.generic;
    return { wafSets: [...l.wafSets], wafTextArgs: [...l.wafTextArgs], wafRawBodyPaths: [...l.wafRawBodyPaths] };
  }
  const sets = raw.wafSets ?? [];
  if (!Array.isArray(sets) || sets.length > WAF_SETS.length) throw siteErr('wafSets', 'Unknown WAF exception set');
  for (const x of sets) if (!WAF_SETS.includes(x)) throw siteErr('wafSets', 'Unknown WAF exception set');
  if (new Set(sets).size !== sets.length) throw siteErr('wafSets', 'Duplicate WAF exception set');
  const args = raw.wafTextArgs ?? [];
  if (!Array.isArray(args) || args.length > MAX_WAF_ARGS) throw siteErr('wafTextArgs', `At most ${MAX_WAF_ARGS} parameters`);
  for (const a of args) if (typeof a !== 'string' || !WAF_ARG_RE.test(a)) throw siteErr('wafTextArgs', 'Parameter name: letters, digits and . _ -, at most 40 characters');
  if (new Set(args).size !== args.length) throw siteErr('wafTextArgs', 'Duplicate parameter');
  const paths = pathList(raw.wafRawBodyPaths ?? [], 'wafRawBodyPaths', MAX_WAF_PATHS, true, raw.profile);
  return { wafSets: WAF_SETS.filter((x) => sets.includes(x)), wafTextArgs: [...args], wafRawBodyPaths: paths };
}

const okDate = (v) => typeof v === 'string' && ISO_RE.test(v);
const okName = (v, max = 200) => typeof v === 'string' && v.length > 0 && v.length <= max && !BAD_CHARS.test(v);

/** single exceptions → clean copies (same rules as the monitor's lib/sites.ts). Only rule, path and target are rendered. */
function checkWafExceptions(v) {
  if (v === undefined) return [];
  if (!Array.isArray(v) || v.length > MAX_WAF_EXCEPTIONS) throw siteErr('wafExceptions', `At most ${MAX_WAF_EXCEPTIONS} exceptions`);
  const seen = new Set();
  return v.map((x) => {
    if (!isObj(x)) throw siteErr('wafExceptions', 'Invalid exception');
    if (typeof x.rule !== 'string' || !WAF_RULE_RE.test(x.rule)) throw siteErr('wafExceptions', 'This rule cannot be excluded');
    if (x.path !== '/' && !pathSegments(x.path)) throw siteErr('wafExceptions', 'Invalid path');
    const target = x.target ?? null;
    if (target !== null && (typeof target !== 'string' || !WAF_TARGET_RE.test(target))) throw siteErr('wafExceptions', 'Invalid exception target');
    const key = `${x.rule} ${x.path} ${target ?? ''}`;
    if (seen.has(key)) throw siteErr('wafExceptions', 'Duplicate exception');
    seen.add(key);
    const msg = x.msg ?? null, by = x.by ?? null, at = x.at ?? null;
    if (msg !== null && !okName(msg)) throw siteErr('wafExceptions', 'Invalid exception');
    if (by !== null && !okName(by)) throw siteErr('wafExceptions', 'Invalid exception');
    if (at !== null && !okDate(at)) throw siteErr('wafExceptions', 'Invalid exception');
    return { rule: x.rule, path: x.path, target, msg, by, at };
  });
}

/** additional request methods → clean copy in fixed order; missing (sites saved before v1.2.3) → none, as before */
function checkMethods(v) {
  if (v === undefined) return [];
  if (!Array.isArray(v) || v.some((m) => !EXTRA_METHODS.includes(m))) throw siteErr('methods', 'Unknown request method');
  if (new Set(v).size !== v.length) throw siteErr('methods', 'Duplicate request method');
  return EXTRA_METHODS.filter((m) => v.includes(m));
}

/** response headers → clean copy; missing → what the edge sent before the setting existed */
function checkHeaders(v) {
  if (v === undefined) return { ...HEADERS_DEFAULT };
  if (!isObj(v)) throw siteErr('headers', 'Invalid header settings');
  const frame = v.frame === undefined ? HEADERS_DEFAULT.frame : v.frame;
  if (!FRAME_MODES.includes(frame)) throw siteErr('headers', 'Unknown frame setting');
  const noindex = v.noindex === undefined ? HEADERS_DEFAULT.noindex : v.noindex;
  const permissions = v.permissions === undefined ? HEADERS_DEFAULT.permissions : v.permissions;
  if (typeof noindex !== 'boolean' || typeof permissions !== 'boolean') throw siteErr('headers', 'Invalid header settings');
  return { frame, noindex, permissions };
}

// --- user-agent rules and bot check ---
export const BOT_MODES = ['off', 'suspicious', 'all'];
export const BOT_TTL_H = { min: 1, max: 168 };
export const MAX_BOT_SKIP = 20;
export const BOT_DEFAULT = { mode: 'off', ttlH: 24, skipPaths: [] };

/** bot check of a site → clean copy; missing → off (sites saved before the setting existed) */
function checkBotCheck(v, profile) {
  if (v === undefined) return { ...BOT_DEFAULT, skipPaths: [] };
  if (!isObj(v)) throw siteErr('botCheck', 'Invalid bot check settings');
  const mode = v.mode === undefined ? BOT_DEFAULT.mode : v.mode;
  if (!BOT_MODES.includes(mode)) throw siteErr('botCheck', 'Unknown bot check mode');
  const ttlH = v.ttlH === undefined ? BOT_DEFAULT.ttlH : v.ttlH;
  if (!int(ttlH, BOT_TTL_H.min, BOT_TTL_H.max)) throw siteErr('botCheck', `Validity: ${BOT_TTL_H.min}–${BOT_TTL_H.max} hours`);
  const skipPaths = pathList(v.skipPaths ?? [], 'botCheck', MAX_BOT_SKIP, true, profile);
  // "/*" would name every path below the root: the check would be off without the setting saying so
  if (skipPaths.some((p) => pathSegments(p)[0] === '*')) throw siteErr('botCheck', 'Paths without check: the first part cannot be "*"');
  return { mode, ttlH, skipPaths };
}

/** first rule id of the single exceptions: 11100 + position (at most MAX_WAF_EXCEPTIONS) */
export const WAF_EXCEPTION_ID = 11100;
/** regex of an exception path: like ruleRegex, plus "/" alone */
const exceptionPathRegex = (p) => (p === '/' ? '\\A/\\z' : ruleRegex(p));
/** an exact path in a ModSecurity rule: \A…\z, because "^" and "$" there also match at a line break in the path */
const ruleRegex = (p) => `\\A${pathRegex(p, true).slice(1, -1)}\\z`;

/**
 * ModSecurity rules of one site, one rule per line (chains: consecutive lines). They run in the site's server block
 * before the Core Rule Set. Everything variable comes from checked values: parameter names [A-Za-z0-9_.-], paths
 * through pathRegex. IDs 11001–11014 and 11040–11058 (each server has its own rule set, so sites can share them; 10001–10013 are the same rules in the
 * global file's transition block).
 */
export function wafRules(s) {
  const R = [];
  if (s.wafRawBodyPaths.length) {
    // matched on REQUEST_FILENAME (path only): REQUEST_URI includes the query string. One rule as long as the
    // expressions fit into ALT_MAX; longer lists go on in rules 11040… (nginx reads each part as one token)
    altGroups(s.wafRawBodyPaths.map(ruleRegex)).forEach((g, i) => {
      R.push(`SecRule REQUEST_FILENAME "@rx (?:${g.join('|')})" "id:${i ? RAW_BODY_MORE_ID + i - 1 : 11001},phase:1,pass,nolog,ctl:requestBodyAccess=Off"`);
    });
  }
  if (s.wafSets.includes('better-auth')) {
    // session cookie (signed random value) and the token of a sign-in link
    const c = ['better-auth.session_token', '__Secure-better-auth.session_token'];
    R.push(`SecAction "id:11002,phase:1,pass,nolog,${['attack-sqli', 'attack-xss', 'attack-protocol'].flatMap((t) => c.map((n) => `ctl:ruleRemoveTargetByTag=${t};REQUEST_COOKIES:${n}`)).join(',')}"`);
    // the path only (REQUEST_FILENAME) and exactly (\A…\z): a prefix on REQUEST_URI also took "/login/verify-x" and,
    // with multi-line matching, "?z=%0A/login/verify" on any path
    R.push('SecRule REQUEST_FILENAME "@rx \\A/(?:login/verify|api/auth/magic-link/verify)\\z" "id:11003,phase:1,pass,nolog,ctl:ruleRemoveTargetByTag=OWASP_CRS;ARGS:token"');
  }
  if (s.wafSets.includes('nextjs')) {
    const action = ['SecRule REQUEST_HEADERS:Next-Action "@rx ^[0-9a-f]{20,}$" "id:%ID%,phase:1,pass,nolog,chain"', 'SecRule REQUEST_METHOD "@streq POST" "chain"'];
    // Anyone can send these headers – the exclusions only apply to the shape of a real server action: an action id as
    // Next.js writes it (40 hex digits up to Next.js 14, 42 since 15; \A…\z) …
    const actionId = 'SecRule REQUEST_HEADERS:Next-Action "@rx \\A[0-9a-f]{40,42}\\z" "chain"';
    // … and for the form-field and multipart exclusions a multipart body: a server action sends its arguments as
    // multipart/form-data (FormData) or as text/plain, which ModSecurity does not parse into ARGS
    const multipart = 'SecRule REQUEST_HEADERS:Content-Type "@rx \\Amultipart/form-data[\\s;]" "t:none,t:lowercase,chain"';
    // router state headers (URL-encoded JSON) and the server action id
    R.push(`SecAction "id:11004,phase:1,pass,nolog,${['REQUEST_HEADERS:Next-Router-State-Tree', 'REQUEST_HEADERS:Next-Router-Prefetch', 'REQUEST_HEADERS:Next-Action',
      'REQUEST_HEADERS:Next-Url', 'REQUEST_HEADERS:RSC', 'ARGS:_rsc'].map((t) => `ctl:ruleRemoveTargetByTag=OWASP_CRS;${t}`).join(',')}"`);
    // server actions (POST to a page, never /api/…, plain query string only): free-text form fields skip the content
    // word lists; \A…\z instead of ^…$ (with multi-line matching "%0A" plus a plain line would pass)
    R.push(...action.map((l) => l.replace('%ID%', '11005')), actionId, multipart,
      'SecRule REQUEST_FILENAME "!@beginsWith /api/" "t:none,t:urlDecodeUni,t:lowercase,chain"',
      'SecRule QUERY_STRING "@rx \\A(?:[\\w.,~+ /=&-]|(?<=\\d):(?=\\d))*\\z" "t:none,t:urlDecodeUni,setvar:tx.cordon_server_action=1,'
        + ['attack-sqli', 'attack-xss', 'attack-rce', 'attack-injection-generic'].map((t) => `ctl:ruleRemoveTargetByTag=${t};ARGS`).join(',') + '"');
    // … their query parameters are checked with libinjection instead
    R.push("SecRule TX:CORDON_SERVER_ACTION \"@eq 1\" \"id:11012,phase:2,deny,status:403,log,msg:'SQL injection in the query string of a server action',tag:'attack-sqli',chain\"",
      'SecRule ARGS_GET|ARGS_GET_NAMES "@detectSQLi" "t:none,t:urlDecodeUni"',
      "SecRule TX:CORDON_SERVER_ACTION \"@eq 1\" \"id:11013,phase:2,deny,status:403,log,msg:'XSS in the query string of a server action',tag:'attack-xss',chain\"",
      'SecRule ARGS_GET|ARGS_GET_NAMES "@detectXSS" "t:none,t:urlDecodeUni,t:htmlEntityDecode"');
    // server actions send text/plain – allowed only there
    R.push(...action.map((l) => l.replace('%ID%', '11008')), actionId,
      "SecRule REQUEST_FILENAME \"!@beginsWith /api/\" \"t:none,t:urlDecodeUni,t:lowercase,setvar:'tx.allowed_request_content_type=|application/x-www-form-urlencoded| |multipart/form-data| |multipart/related| |text/xml| |application/xml| |application/soap+xml| |application/json| |application/cloudevents+json| |application/cloudevents-batch+json| |text/plain|'\"");
    // forms with a file field via server actions, and forms sent before the page finished loading ("$ACTION_…", no
    // Next-Action header) – the latter also only as a POST to a page, never /api/…
    R.push(...action.map((l) => l.replace('%ID%', '11009')), actionId, multipart,
      'SecRule REQUEST_FILENAME "!@beginsWith /api/" "t:none,t:urlDecodeUni,t:lowercase,ctl:ruleRemoveById=922130,ctl:ruleRemoveById=200003"',
      'SecRule REQUEST_METHOD "@streq POST" "id:11010,phase:2,pass,nolog,chain"',
      'SecRule REQUEST_FILENAME "!@beginsWith /api/" "t:none,t:urlDecodeUni,t:lowercase,chain"',
      'SecRule MULTIPART_PART_HEADERS "@rx name=\\"\\$ACTION_" "ctl:ruleRemoveById=922130"');
  }
  // additional methods of this site: rule 911100 (method not in ALLOWED_METHODS) is skipped for exactly these, every
  // other rule still checks the request. Not @within: that is a substring match
  if (s.methods.length) {
    // (download paths refuse them in their nginx location, see renderSite)
    R.push(`SecRule REQUEST_METHOD "@rx ^(?:${s.methods.join('|')})$" "id:${METHODS_ID},phase:1,pass,nolog,t:none,ctl:ruleRemoveById=911100"`);
  }
  // single exceptions: the rule is switched off for the request (or for one variable of it) when the path matches –
  // REQUEST_FILENAME is the path without the query string; rule, path and target are checked values
  (s.wafExceptions ?? []).forEach((x, i) => {
    const ctl = x.target ? `ctl:ruleRemoveTargetById=${x.rule};${x.target}` : `ctl:ruleRemoveById=${x.rule}`;
    R.push(`SecRule REQUEST_FILENAME "@rx ${exceptionPathRegex(x.path)}" "id:${WAF_EXCEPTION_ID + i},phase:1,pass,nolog,${ctl}"`);
  });
  if (s.wafTextArgs.length) {
    R.push(`SecAction "id:11011,phase:1,pass,nolog,${s.wafTextArgs.map((a) => `ctl:ruleRemoveTargetByTag=attack-rce;ARGS:${a}`).join(',')}"`);
  }
  return R;
}
/** first rule of every site with the WAF on or in detect mode (see the transition block in modsecurity/REQUEST-900-…) */
export const SITE_WAF_MARK = 'SecAction "id:11000,phase:1,pass,nolog,setvar:tx.cordon_site_waf=1"';
/** rules → one nginx string in single quotes: "\\" and "'" escaped the way nginx reads them back */
const nginxQuote = (text) => `'${text.replace(/\\(?=["'\\])/g, '\\\\').replace(/'/g, "\\'")}'`;

/** nginx reads every parameter of a directive into one buffer of 4096 bytes ("too long parameter, probably missing
 *  terminating quote" otherwise). A site's rules are therefore written as several modsecurity_rules directives – they
 *  all add to the same rule set of the server, in order – each one far below that size. */
export const MODSEC_TOKEN_MAX = 3000;
/** regex alternatives that go into one expression (a raw-body rule, the login location, a map entry): with the rest
 *  of the line well within nginx's 4096 bytes per parameter. A longer list is written as several expressions. */
const ALT_MAX = 2400;
/** additional methods (11014) */
export const METHODS_ID = 11014;
/** ids of the raw-body rules after 11001 (at most MAX_WAF_PATHS - 1 of them; 11040–11058) */
export const RAW_BODY_MORE_ID = 11040;
/** regex alternatives → groups in their order, each group joined with "|" at most ALT_MAX characters (one alone may be
 *  longer – a single path stays far below nginx's limit) */
export function altGroups(res) {
  const groups = [];
  for (const re of res) {
    const g = groups.at(-1);
    if (g && [...g, re].join('|').length <= ALT_MAX) g.push(re);
    else groups.push([re]);
  }
  return groups;
}

/** rule lines → rules: a rule with id and the lines of its chain (a line whose actions hold "chain" continues on the
 *  next line). A chain never spans two directives: ModSecurity parses each directive on its own. */
export function ruleGroups(lines) {
  const out = [];
  let open = false;
  for (const l of lines) {
    if (open) out.at(-1).push(l);
    else out.push([l]);
    open = /[",]chain[",]/.test(l);
  }
  if (open) throw new Error('ModSecurity chain without its last rule');
  return out;
}

/** rule lines → nginx strings (single-quoted), each at most MODSEC_TOKEN_MAX bytes, rules in their order. A rule that
 *  alone is longer cannot be written (validation keeps every rule far below). */
export function modsecTokens(lines) {
  const out = [];
  let cur = [];
  for (const g of ruleGroups(lines)) {
    const next = nginxQuote([...cur, ...g].join('\n'));
    if (Buffer.byteLength(next) <= MODSEC_TOKEN_MAX) { cur.push(...g); continue; }
    if (cur.length) out.push(nginxQuote(cur.join('\n')));
    if (Buffer.byteLength(nginxQuote(g.join('\n'))) > MODSEC_TOKEN_MAX) throw siteErr('waf', 'The WAF rules of this site are too long');
    cur = [...g];
  }
  if (cur.length) out.push(nginxQuote(cur.join('\n')));
  return out;
}

/** path the health probe asks on the target (v0.13.0): "/" (default when missing) or a plain path like the hidden ones,
 *  without wildcard. Only the monitor's probe uses it – it never reaches the nginx configuration. */
function checkHealthPath(v) {
  if (v === undefined) return HEALTH_PATH_DEFAULT;
  if (v !== HEALTH_PATH_DEFAULT && !pathSegments(v, false)) throw siteErr('healthPath', 'Invalid path');
  return v;
}

function checkIngest(v) {
  if (v === null || v === undefined) return null;
  if (!isObj(v)) throw siteErr('ingest', 'Invalid ingest settings');
  if (typeof v.enabled !== 'boolean') throw siteErr('ingest.enabled', 'Invalid setting');
  const hostname = normHost(v.hostname);
  if (!hostname) throw siteErr('ingest.hostname', 'Invalid host name');
  const paths = v.paths;
  if (!Array.isArray(paths) || paths.length < 1) throw siteErr('ingest.paths', 'At least one path');
  pathList(paths, 'ingest.paths', MAX_INGEST_PATHS, false);
  const bodyMB = v.bodyMB === undefined ? INGEST_DEFAULTS.bodyMB : v.bodyMB;
  if (!int(bodyMB, 1, 64)) throw siteErr('ingest.bodyMB', 'Body size: 1–64 MB');
  const rate = v.rate === undefined ? INGEST_DEFAULTS.rate : v.rate;
  if (!int(rate, 1, 100)) throw siteErr('ingest.rate', 'Rate: 1–100 requests per second');
  if (!Array.isArray(v.allow) || v.allow.length < 1 || v.allow.length > MAX_INGEST_ALLOW)
    throw siteErr('ingest.allow', `1–${MAX_INGEST_ALLOW} source addresses`);
  const allow = [];
  for (const c of v.allow) {
    const n = normCidr(c, INGEST_MIN_PREFIX);
    if (!n) throw siteErr('ingest.allow', 'Invalid address or network');
    if (allow.includes(n)) throw siteErr('ingest.allow', 'Duplicate address');
    allow.push(n);
  }
  const tokenSet = v.tokenSet === undefined ? false : v.tokenSet;
  if (typeof tokenSet !== 'boolean') throw siteErr('ingest.tokenSet', 'Invalid setting');
  return { enabled: v.enabled, hostname, paths: [...paths], bodyMB, rate, allow, tokenSet };
}

/** sign-in in front of the site → clean copy; missing (sites saved before v1.2.3) → none. Free paths match exactly, the
 *  paths to protect with everything below them; no wildcards in either. */
function checkLogin(v, profile) {
  if (v === undefined || v === null) return null;
  if (!isObj(v) || (v.mode !== 'all' && v.mode !== 'paths')) throw siteErr('login', 'Invalid sign-in settings');
  // a list of the other mode would be dropped without a word: free paths that are not free, paths that are not protected
  if (v[v.mode === 'all' ? 'paths' : 'free'] !== undefined) throw siteErr('login', 'Invalid sign-in settings');
  if (v.mode === 'all') return { mode: 'all', free: pathList(v.free ?? [], 'login', MAX_LOGIN_PATHS, false, profile) };
  const paths = pathList(v.paths ?? [], 'login', MAX_LOGIN_PATHS, false, profile);
  if (!paths.length) throw siteErr('login', 'At least one path');
  return { mode: 'paths', paths };
}

const isEmpty = (v) => v === undefined || v === null || v === '' || (Array.isArray(v) && v.length === 0);
/** a login address: one host name below the domain it covers, and nothing that belongs to an application */
function checkLoginAddress(raw, others) {
  const list = loginAddresses(others);
  if (list.length >= MAX_LOGIN_SITES) throw siteErr('kind', `At most ${MAX_LOGIN_SITES} login addresses`);
  if (raw.domains.length !== 1) throw siteErr('domains', 'A login address has exactly one domain');
  const host = normHost(raw.domains[0]);
  if (!host) throw siteErr('domains', 'Invalid domain');
  const covers = coversOf(host);
  if (!covers) throw siteErr('domains', 'A login address needs a name below the domain, such as login.example.com');
  // the browser sends the cookies of both addresses to the same application: the sign-in service refuses such a pair
  if (list.some((a) => isUnder(a.covers, covers) || isUnder(covers, a.covers))) throw siteErr('domains', 'Another login address already covers this domain');
  if (raw.upstream !== LOGIN_STORED_UPSTREAM && !isEmpty(raw.upstream)) throw siteErr('upstream', 'A login address has no such setting');
  for (const k of ['methods', 'hiddenPaths', 'special', 'ingest', 'login']) if (!isEmpty(raw[k])) throw siteErr(k, 'A login address has no such setting');
  if (raw.botCheck?.mode !== undefined && raw.botCheck.mode !== 'off') throw siteErr('botCheck', 'A login address has no such setting');
}

/** the dashboard itself: one host name, and nothing that belongs to an application */
function checkDashboardAddress(raw, others) {
  if (others.filter((s) => s.kind === 'dashboard').length >= MAX_DASHBOARD_SITES) throw siteErr('kind', 'The dashboard has an address already');
  if (raw.domains.length !== 1) throw siteErr('domains', 'The dashboard has exactly one domain');
  if (raw.upstream !== DASH_STORED_UPSTREAM && !isEmpty(raw.upstream)) throw siteErr('upstream', 'The address of the dashboard has no such setting');
  for (const k of ['methods', 'hiddenPaths', 'special', 'ingest', 'login']) if (!isEmpty(raw[k])) throw siteErr(k, 'The address of the dashboard has no such setting');
  if (raw.botCheck?.mode !== undefined && raw.botCheck.mode !== 'off') throw siteErr('botCheck', 'The address of the dashboard has no such setting');
  if (raw.deviceCert !== undefined && typeof raw.deviceCert !== 'boolean') throw siteErr('deviceCert', 'Invalid setting');
}

/** one site → clean copy (unknown keys dropped, domains lowercased); throws siteErr(field, message).
 *  `others`: the other sites (already valid) – ids, domains and ingest host names must be unique across them and the
 *  dashboard host name (ctx.monitorHostname). */
export function checkSite(raw, others = [], ctx = {}) {
  if (!isObj(raw)) throw siteErr('site', 'Site missing');
  if (typeof raw.id !== 'string' || !ID_RE.test(raw.id)) throw siteErr('id', 'Id: lowercase letters, digits and "-", starting with a letter, at most 31 characters');
  if (others.some((o) => o.id === raw.id)) throw siteErr('id', 'Id already in use');
  if (typeof raw.enabled !== 'boolean') throw siteErr('enabled', 'Invalid setting');
  if (!Array.isArray(raw.domains) || raw.domains.length < 1 || raw.domains.length > MAX_DOMAINS)
    throw siteErr('domains', `1–${MAX_DOMAINS} domains`);
  if (raw.kind !== undefined && raw.kind !== 'login' && raw.kind !== 'dashboard') throw siteErr('kind', 'Unknown site kind');
  const isLogin = raw.kind === 'login', isDash = raw.kind === 'dashboard';
  if (isDash) {
    checkDashboardAddress(raw, others);
    // fixed: the dashboard is a Next.js application, takes at most 1 MB and is never found by search engines or shown in a frame
    raw = { ...raw, profile: 'nextjs', maxBodyMB: 1, wafSets: ['nextjs'], headers: { frame: 'deny', noindex: true, permissions: false }, authPaths: [], authFail: [401], htmlNoCache: false };
  }
  if (isLogin) {
    checkLoginAddress(raw, others);
    raw = { ...raw, profile: 'generic', maxBodyMB: raw.maxBodyMB ?? 1 };
  }
  const taken = new Set();
  for (const o of others) { for (const d of o.domains) taken.add(d); if (o.ingest) taken.add(o.ingest.hostname); }
  const monitorHost = typeof ctx.monitorHostname === 'string' ? ctx.monitorHostname.toLowerCase() : '';
  if (monitorHost) taken.add(monitorHost);
  const domains = [];
  for (const d of raw.domains) {
    const h = normHost(d);
    if (!h) throw siteErr('domains', 'Invalid domain');
    if (domains.includes(h)) throw siteErr('domains', 'Duplicate domain');
    if (taken.has(h)) throw siteErr('domains', 'Domain already used elsewhere');
    domains.push(h);
  }
  const upstream = isLogin || isDash ? '' : normUpstream(raw.upstream, { ...ctx, monitorHostname: monitorHost, ownDomains: domains });
  if (!PROFILES.includes(raw.profile)) throw siteErr('profile', 'Unknown profile');
  if (!WAF_MODES.includes(raw.waf)) throw siteErr('waf', 'Unknown WAF mode');
  if (!int(raw.maxBodyMB, 1, 1024)) throw siteErr('maxBodyMB', 'Body size: 1–1024 MB');
  if (!CERT_MODES.includes(raw.cert)) throw siteErr('cert', 'Unknown certificate setting');
  const authPaths = pathList(raw.authPaths ?? [], 'authPaths', MAX_AUTH_PATHS, true, raw.profile);
  const authFail = checkAuthFail(raw.authFail);
  const wafX = checkWaf(raw);
  const wafExceptions = checkWafExceptions(raw.wafExceptions);
  const methods = checkMethods(raw.methods);
  const headers = checkHeaders(raw.headers);
  const uaRules = raw.uaRules === undefined ? true : raw.uaRules;
  if (typeof uaRules !== 'boolean') throw siteErr('uaRules', 'Invalid setting');
  // sites saved before v0.19.0 have no such field: reachable from anywhere, as before
  const lanOnly = raw.lanOnly === undefined ? false : raw.lanOnly;
  if (typeof lanOnly !== 'boolean') throw siteErr('lanOnly', 'Invalid setting');
  // sites saved before v1.0.1 have no such field: the application decides how browsers cache its pages, as before
  const htmlNoCache = raw.htmlNoCache === undefined ? false : raw.htmlNoCache;
  if (typeof htmlNoCache !== 'boolean') throw siteErr('htmlNoCache', 'Invalid setting');
  const botCheck = checkBotCheck(raw.botCheck, raw.profile);
  const hiddenPaths = pathList(raw.hiddenPaths ?? [], 'hiddenPaths', MAX_HIDDEN_PATHS, true, raw.profile);
  const healthPath = checkHealthPath(raw.healthPath);
  const special = checkSpecial(raw.special ?? [], [...authPaths, ...hiddenPaths].map((p) => pathSegments(p)), raw.profile);
  const login = checkLogin(raw.login, raw.profile);
  const ingest = checkIngest(raw.ingest);
  if (ingest) {
    if (taken.has(ingest.hostname) || domains.includes(ingest.hostname)) throw siteErr('ingest.hostname', 'Host name already used elsewhere');
  }
  const updated = raw.updated ?? null;
  if (updated !== null && (typeof updated !== 'string' || !ISO_RE.test(updated))) throw siteErr('updated', 'Invalid date');
  const updatedBy = raw.updatedBy ?? null;
  if (updatedBy !== null && (typeof updatedBy !== 'string' || !updatedBy || updatedBy.length > 200 || BAD_CHARS.test(updatedBy)))
    throw siteErr('updatedBy', 'Invalid user');
  return { ...(isLogin ? { kind: 'login' } : isDash ? { kind: 'dashboard', deviceCert: raw.deviceCert === true } : {}), id: raw.id, enabled: raw.enabled, domains, upstream, profile: raw.profile, waf: raw.waf, maxBodyMB: raw.maxBodyMB,
    cert: raw.cert, authPaths, authFail, hiddenPaths, healthPath, special, ...wafX, wafExceptions, methods, headers, uaRules, botCheck, lanOnly, htmlNoCache, login, ingest, updated, updatedBy };
}

/** the whole sites.json ({version: 1, sites: [...]} or a plain list) → { version: 1, sites } – every site checked
 *  against the ones before it, so duplicates anywhere are rejected. Throws siteErr (status 400). */
export function checkSites(raw, ctx = {}) {
  const list = Array.isArray(raw) ? raw : isObj(raw) ? raw.sites : undefined;
  if (isObj(raw) && raw.version !== undefined && raw.version !== 1) throw siteErr('sites', 'Unknown sites.json version');
  if (!Array.isArray(list)) throw siteErr('sites', 'Sites are not a list');
  if (list.length > MAX_SITES) throw siteErr('sites', `At most ${MAX_SITES} sites`);
  const sites = [];
  for (const s of list) sites.push(checkSite(s, sites, ctx));
  return { version: 1, sites };
}

/** the list as it stands in sites.json: a login address gets a target there, for a version that does not know the kind */
export const storedSites = (sites) => sites.map((s) => (s.kind === 'login' ? { ...s, upstream: LOGIN_STORED_UPSTREAM } : s.kind === 'dashboard' ? { ...s, upstream: DASH_STORED_UPSTREAM } : s));

// --- rendering ---

/** "my-app" → "my_app" (nginx zone/variable suffix; ids never contain "_", so this is one-to-one) */
export const ingestSuffix = (id) => id.replace(/-/g, '_');

/** Response header the edge's bot check sets on its own answers (c = check page, d = refused without page, p = passed,
 *  f = forged solution). The access log reads it back as bot=…; nginx/includes/proxy.conf drops an application's header
 *  of that name. */
export const BOT_HEADER = 'X-Cordon-Check';
/** the fields every site appends to the access log format "cordon" (after login= on login paths): the user-agent rule,
 *  the bot check's mark and the cross-site mark (xs=, see xsMap) – always last */
export const siteLogTail = (sfx) => ` uar=$cordon_uar_${sfx} bot=$sent_http_x_cordon_check xs=$cordon_xs_${sfx}`;

/** the http-level map in front of a site's server block for the cross-site mark: xs=1 when the browser says it sent the
 *  request for another site (Sec-Fetch-Site cross-site or same-site – an <img>, a form or a link on a foreign page or in
 *  an HTML mail). A client can send that header itself, so it decides nothing about the request: the line counts and
 *  bans as before, only in the jail "<jail>-xs" (fail2ban/filter.d/cordon-*-xs.conf), whose bans never lead to a
 *  permanent ban. Defined in the site file, so it also loads in a stack one version older. */
export function xsMap(sfx) {
  return [
    `map $http_sec_fetch_site $cordon_xs_${sfx} {`,
    '    default 0;',
    '    cross-site 1;',
    '    same-site 1;',
    '}',
  ];
}

/** the http-level lines in front of a site's server block for its open webhook paths: a delivery there (POST, or the HEAD
 *  some services check the address with) passes the country filter, the threat lists and the bans Fail2Ban sets on its own.
 *  A provider that changes its address would otherwise be refused without anybody noticing; the application checks the
 *  sender's key. An address banned by hand stays banned: $cordon_banned does not tell the lists apart, so the manual one is
 *  read once more. Everything stands in the site file, the global template (also after a rollback) need not know it. The maps
 *  keep their value for the whole request, so the edge's own error pages answer an open delivery as well. */
export function openHookMaps(sfx, paths) {
  return [
    `geo $cordon_manual_${sfx} {`,
    '    default 0;',
    '    include /etc/nginx/blocklist/manual.conf;',
    '}',
    `map "$request_method:$uri" $cordon_open_${sfx} {`,
    '    default 0;',
    ...paths.map((p) => `    "~^(?:POST|HEAD):${pathRegex(p, true).slice(1)}" 1;`),
    '}',
    `map "$cordon_block:$cordon_open_${sfx}:$cordon_manual_${sfx}" $cordon_block_${sfx} {`,
    '    default 1;',
    '    "~^0:"  0;',
    '    "1:1:0" 0;',
    '}',
    `map "$cordon_geo_ok:$cordon_open_${sfx}" $cordon_geo_ok_${sfx} {`,
    '    default 1;',
    '    "0:0"   0;',
    '}',
  ];
}

/** the http-level lines in front of a site's server block for the user-agent rules. A rule never applies to LAN/VPN or
 *  allowlisted addresses, and it is only recorded for requests that no block list, country filter or mode refuses
 *  anyway – so uar= in the log names the reason of a 444. That is decided first ($cordon_ua_ok_…) and is part of the key
 *  the rules are matched against: the agent's rule file (a glob, so a missing file is no error) anchors every entry at
 *  "1:", so for a request the rules do not apply to no expression runs over the User-Agent. `check`: rules with the
 *  action "check" count (the site runs the bot check). The glob also reads the shipped list (ua-rules.list.conf, detect.mjs):
 *  3 = attack tool (closed, banned at the first request), 4 = other bots, closed like by an own rule. `hooks`: expressions
 *  of the webhook paths – there an attack tool of the list is no reason to refuse (a lost delivery is worse, and the
 *  application checks the sender's key); own rules apply as everywhere. `open`: the site has open webhook paths
 *  (openHookMaps), so what counts as refused there comes from the site's own variables. */
export function uaMaps(sfx, { rules = true, check = false, hooks = [], open = false } = {}) {
  const hook = hooks.length > 0;
  return [
    `map "$cordon_internal:$cordon_allow:${open ? `$cordon_block_${sfx}:$cordon_geo_ok_${sfx}` : '$cordon_block:$cordon_geo_ok'}:$cordon_lock" $cordon_ua_ok_${sfx} {`,
    '    default 0;',
    '    "0::0:1:0" 1;',
    '}',
    `map "$cordon_ua_ok_${sfx}:$http_user_agent" $cordon_ua_rule_${sfx} {`,
    '    default 0;',
    ...(rules ? ['    include /etc/nginx/control/ua-rules*.conf;'] : []),
    '}',
    ...(hook ? [`map $uri $cordon_hook_${sfx} {`, '    default 0;', ...hooks.map((h) => `    "~${h}" 1;`), '}'] : []),
    `map $cordon_ua_rule_${sfx}${hook ? `$cordon_hook_${sfx}` : ''} $cordon_uar_${sfx} {`,
    '    default 0;',
    ...(hook ? ['    10 1;', '    11 1;', '    30 3;', '    40 1;', '    41 1;'] : ['    1 1;', '    3 3;', '    4 1;']),
    ...(check ? (hook ? ['    20 2;', '    21 2;'] : ['    2 2;']) : []),
    '}',
  ];
}

/** the http-level lines in front of a site's server block for the ban paths (control/ban-paths.conf, a glob – a missing
 *  file is no error). A rule applies to every address outside LAN/VPN that has no allowlist entry and is not banned
 *  already ($cordon_trap_ok_…): that is the first part of the key the rules are matched against, so for any other address
 *  no expression runs over the path. A hit is closed with 444 and written to a log of its own (cordon.trap.log, the
 *  site's format) – Fail2Ban's jail "cordon-trap" reads only that file and bans on the second line within its window. */
export function trapMaps(sfx) {
  return [
    `map "$cordon_internal:$cordon_allow:$cordon_block" $cordon_trap_ok_${sfx} {`,
    '    default 0;',
    '    "0::0" 1;',
    '}',
    `map "$cordon_trap_ok_${sfx}:$uri" $cordon_trap_${sfx} {`,
    '    default 0;',
    '    include /etc/nginx/control/ban-paths*.conf;',
    '}',
  ];
}
/** the log of ban-path hits (Fail2Ban jail "cordon-trap"); the variable is read when the line is written */
export const TRAP_LOG = '/var/log/nginx/cordon.trap.log';

/** the log of the detection (Fail2Ban jails "cordon-decoy" and "cordon-decoy-br"), one line per hit */
export const DECOY_LOG = '/var/log/nginx/cordon.decoy.log';
/** internal page a decoy name ends on: the edge's usual 403 page under an address of its own, so the log can tell this
 *  403 from any other one of the WAF */
const DECOY_PAGE = '/__error-decoy.html';
/** status the decoy-name rules answer with inside nginx; error_page turns it into the 403 page above. No other part of the
 *  edge uses it (the bot check has 418 and 419). */
const DECOY_STATUS = 460;

/** the http-level lines of the detection: why=ua (user agent on the shipped attack list), path (decoy path) or name (decoy
 *  name or tripwire on a sign-in path) for the log, 0 = no line. Lines are written only for addresses the ban paths apply to
 *  ($cordon_trap_ok_…: not LAN/VPN, no allowlist entry, not banned already). Path and name never count for a request the
 *  browser marked as sent for another site: a foreign page could otherwise get its visitors banned with one image. An
 *  attack tool counts whatever that header says – no browser names itself like one, and a tool can forge the header.
 *  br=1: the request carries a Sec-Fetch-* header, as every current browser sends them – such hits need two (jail
 *  "cordon-decoy-br"). $cordon_decoy_hit_…: what the decoy path answers – 1 closed (444), 2 the 404 page for a browser (it
 *  would load a closed page again by itself, and one click would count three times), 3 the same 404 without a line for
 *  search engines, link previews and mail fetchers (FETCHERS in detect.mjs), which open what others link. Defined in the
 *  site file, so it also loads in a stack one version older. */
function decoyMaps(sfx, d) {
  return [
    ...(d.path ? [
      `map "$cordon_trap_ok_${sfx}:$uri" $cordon_decoy_path_${sfx} {`,
      '    default 0;',
      `    "~*^1:${d.path.slice(0, -1)}(?:[/;]|$)" 1;`,
      '}',
      `map $http_user_agent $cordon_fetcher_${sfx} {`,
      '    default 0;',
      ...wordPatterns(FETCHERS, { end: false }).map((p) => `    "~*${p}" 1;`),
      '}',
      `map "$cordon_decoy_path_${sfx}:$cordon_fetcher_${sfx}:$cordon_browser_${sfx}" $cordon_decoy_hit_${sfx} {`,
      '    default 0;',
      '    "1:0:0" 1;',
      '    "1:0:1" 2;',
      '    "~^1:1:" 3;',
      '}',
    ] : []),
    ...(d.names ? [
      `map "$status:$uri" $cordon_decoy_name_${sfx} {`,
      '    default 0;',
      `    "403:${DECOY_PAGE}" 1;`,
      '}',
    ] : []),
    `map "$cordon_xs_${sfx}:$cordon_trap_ok_${sfx}:$cordon_uar_${sfx}:${d.path ? `$cordon_decoy_hit_${sfx}` : '0'}:${d.names ? `$cordon_decoy_name_${sfx}` : '0'}" $cordon_decoy_${sfx} {`,
    '    default 0;',
    '    "~^.:1:3:" ua;',
    '    "~^0:1:.:[12]:" path;',
    '    "~^0:1:.:0:1$" name;',
    '}',
    `map "$http_sec_fetch_site$http_sec_fetch_mode$http_sec_fetch_dest$http_sec_fetch_user$http_sec_fetch_storage" $cordon_browser_${sfx} {`,
    '    default 1;',
    '    "" 0;',
    '}',
  ];
}

/** ids of the decoy-name rules: 12100 (decoy name) and 12101 (tripwire) refuse and are logged, the ones from 12120 and
 *  12140 on only compare; 12102 empties the rule set for a site whose WAF is off; 12109/12110 are the watch level, 12108 takes
 *  it off the sign-in paths */
export const DECOY_RULE = { name: 12100, tripwire: 12101, only: 12102, watchMethod: 12105, watchBody: 12106, watchSecret: 12107, watchSkip: 12108, watchMark: 12109, watch: 12110, names: 12120, tripwires: 12140 };
/** Fields whose name says they hold a user name: the last part of it contains one of these words ("username", "1_email",
 *  "json.user.name", "data[user][email]"), or it is one of the short names sign-in forms use ("log" in WordPress); nothing
 *  with "pass" or "pwd". Compared with the name ModSecurity gives the field: form and multipart fields are in ARGS_POST, the
 *  ones of a JSON body only in ARGS, as "json.…" – a query field is in ARGS as well, but without that prefix. */
const USER_FIELD = String.raw`(?i)^(?:ARGS_POST:|ARGS:json\.)(?!.*(?:pass|pwd))(?:.*(?:user|login|mail|name|account|ident|kennung|benutzer|konto)[^.\[]*|(?:.*\.)?(?:log|usr|uid))(?:\[[0-9]*\])?$`;
/**
 * ModSecurity rules of the sign-in locations: a request with a body (POST, PUT, PATCH) whose user name is a decoy name
 * (trimmed, any case) is refused, also while the WAF only detects (ctl:ruleEngine=On for this request, like rule 10900).
 * Compared are the form, multipart and JSON fields that are called like a user name (USER_FIELD), never the query string
 * and never a field that holds a password: nobody may be banned for a password that happens to be one of the names.
 * The names stand as \xHH in the expressions – nothing in them can end the rule. A site without WAF (`only`) runs nothing
 * but these rules here: everything of the Core Rule Set and of the global files is taken out, except the allowlist
 * (10050, 10051) and the choice of the body parser (200000, 200001, 200006), and its audit log is off but for a hit.
 */
export function decoyRules(names, tripwires, only = false) {
  const R = [];
  if (only) {
    R.push('SecRuleEngine DetectionOnly', 'SecAuditEngine Off',
      `SecAction "id:${DECOY_RULE.only},phase:1,pass,nolog,${['1-10049', '10052-11999', '200002-200005', '200007-999999'].map((x) => `ctl:ruleRemoveById=${x}`).join(',')}"`);
  }
  const part = (list, first, tx, id, msg) => {
    if (!list.length) return;
    altGroups(list.map((n) => uaPattern(n.toLowerCase()))).forEach((g, i) => {
      R.push(`SecRule REQUEST_METHOD "@rx ^(?:POST|PUT|PATCH)$" "id:${first + i},phase:2,pass,nolog,t:none,chain"`,
        `SecRule ARGS_POST|ARGS "@rx \\A(?:${g.join('|')})\\z" "t:none,t:trim,t:lowercase,setvar:'tx.${tx}=%{MATCHED_VAR}',chain"`,
        `SecRule MATCHED_VARS_NAMES "@rx ${USER_FIELD}" "t:none,setvar:'tx.${tx}_hit=1',ctl:ruleEngine=On"`);
    });
    R.push(`SecRule &TX:${tx}_hit "@gt 0" "id:${id},phase:2,deny,status:${DECOY_STATUS},log,t:none,msg:'${msg}',logdata:'%{tx.${tx}}',tag:'cordon-decoy',ctl:auditEngine=On"`);
  };
  // tripwires first: a request with both counts as the more serious one
  part(tripwires, DECOY_RULE.tripwires, 'cordon_tripwire', DECOY_RULE.tripwire, 'Tripwire name on a sign-in path');
  part(names, DECOY_RULE.names, 'cordon_decoy_name', DECOY_RULE.name, 'Decoy name on a sign-in path');
  return R;
}
/** names of query fields that hold something secret: a word such as "token" anywhere, a short one only on its own or at the
 *  end of a name ("key", "api_key", "resetCode" – not "keyword", "postcode" or "author") */
const SECRET_FIELD = String.raw`(?i)pass|pwd|token|secret|credential|session|signature|oauth|authoriz|jwt|csrf|nonce|ticket|(?:^|[^a-z])(?:key|code|auth|sig|sid|pin|otp|hash)(?:$|[^a-z])|(?:api|auth|access|reset|invite|activation|verification|private|license|login|magic|security)[-_]?(?:key|code|link|hash)`;
/** Watch level: the mark makes the global file run the rules one paranoia level above the blocking one (rules 10060–10064:
 *  they count but never refuse, and they see only the address line – no cookies, no headers, no body) and set the mark to
 *  2; phase 3 writes a request that reached 5 points there to the audit log and lets it pass. The rules quote what they
 *  matched, so nothing private may reach them: only GET and HEAD without a body, and no request with a secret in its
 *  query string – its address would be written as well. */
export const WATCH_RULES = [
  `SecRule &TX:cordon_watch "@eq 0" "id:${DECOY_RULE.watchMark},phase:1,pass,nolog,t:none,setvar:tx.cordon_watch=1"`,
  `SecRule REQUEST_METHOD "!@rx ^(?:GET|HEAD)$" "id:${DECOY_RULE.watchMethod},phase:1,pass,nolog,t:none,setvar:tx.cordon_watch=0"`,
  `SecRule REQUEST_HEADERS:Content-Type|REQUEST_HEADERS:Content-Length|REQUEST_HEADERS:Transfer-Encoding "!@rx ^0?$" "id:${DECOY_RULE.watchBody},phase:1,pass,nolog,t:none,setvar:tx.cordon_watch=0"`,
  `SecRule ARGS_GET_NAMES "@rx ${SECRET_FIELD}" "id:${DECOY_RULE.watchSecret},phase:1,pass,nolog,t:none,setvar:tx.cordon_watch=0"`,
  `SecRule TX:cordon_watch "@eq 2" "id:${DECOY_RULE.watch},phase:3,pass,log,t:none,msg:'Watch level: would be refused one level higher',logdata:'%{tx.detection_inbound_anomaly_score}',tag:'cordon-watch',ctl:auditEngine=On,chain"`,
  'SecRule TX:DETECTION_INBOUND_ANOMALY_SCORE "@ge 5" "t:none"',
];

/** not on the sign-in paths: their addresses hold one-time codes and sign-in links under any name. (Rules of a location run
 *  before the server's.) */
const WATCH_SKIP = `SecAction "id:${DECOY_RULE.watchSkip},phase:1,pass,nolog,setvar:tx.cordon_watch=0"`;

/** what renderSite() gets as `detect` (siteDetect() in detect.mjs), checked again; nothing given = all off */
function checkSiteDetect(v, s) {
  if (!v) return { path: null, names: false, watch: false, rules: [] };
  if (v.path !== null && !DECOY_PATH_RE.test(v.path)) throw siteErr('detect', 'Invalid decoy path');
  const c = checkDetect({ bots: { attack: false, scraper: false, seo: false, ai: false }, decoyPath: false, watch: v.watch,
    decoyNames: v.names, tripwires: v.tripwires.map((name) => ({ name })) });
  const wires = c.tripwires.map((t) => t.name);
  const names = s.authPaths.length > 0 && c.decoyNames.length + wires.length > 0;
  const watch = c.watch && s.waf !== 'off';
  return { path: v.path, names, watch, rules: [...(watch ? [WATCH_SKIP] : []), ...(names ? decoyRules(c.decoyNames, wires, s.waf === 'off') : [])] };
}

/** "HTML not cached": pages (Content-Type text/html) carry "Cache-Control: no-cache", so a browser asks the application
 *  again before it shows a stored page – after an update it no longer starts a page whose scripts are gone. Server-level
 *  `expires` replaces the application's own Cache-Control (one header, never two) and also applies to 304 answers;
 *  a 304 without Content-Type and without Cache-Control is a revalidated page (assets keep sending their Cache-Control).
 *  An application's "no-store" stays as it is: it already forbids what the setting is for.
 *  Anything else is left alone ("off"), and a location with its own `expires` (/_next/static/) keeps it. */
function htmlCacheMap(s, sfx) {
  if (!s.htmlNoCache) return [];
  return [
    `map "$upstream_http_content_type:$status:$upstream_http_cache_control" $cordon_html_exp_${sfx} {`,
    '    default off;',
    // an application that forbids storing the page at all keeps its no-store (stronger than no-cache)
    '    "~*:[0-9]*:.*no-store" off;',
    '    "~*^text/html" epoch;',
    '    "~^:304:$" epoch;',
    '}',
  ];
}

/** proxy to the application. `hide`: response headers of the application the edge replaces with its own for this site
 *  (proxy_hide_header is only inherited as a whole, and proxy.conf sets some in every location – so they stand here) */
function proxyLines(ind, hide = []) {
  return [`${ind}proxy_pass $app_up;`, `${ind}include /etc/nginx/cordon/proxy.conf;`, ...hide.map((h) => `${ind}proxy_hide_header ${h};`)];
}

/** the lines of nginx/includes/headers.conf without X-Robots-Tag – for a site that search engines may index
 *  (test/sites.test.mjs compares them with the file) */
export const BASE_HEADERS = [
  'add_header Strict-Transport-Security "max-age=31536000" always;',
  'add_header X-Content-Type-Options "nosniff" always;',
  'add_header Referrer-Policy "strict-origin-when-cross-origin" always;',
];
/** frame protection as two headers: X-Frame-Options for old browsers, frame-ancestors (an extra policy only narrows
 *  what the application's own Content-Security-Policy allows) for current ones */
const FRAME_HEADERS = {
  deny: ['add_header X-Frame-Options "DENY" always;', `add_header Content-Security-Policy "frame-ancestors 'none'" always;`],
  sameorigin: ['add_header X-Frame-Options "SAMEORIGIN" always;', `add_header Content-Security-Policy "frame-ancestors 'self'" always;`],
};
export const PERMISSIONS_HEADER = `add_header Permissions-Policy "${PERMISSIONS_OFF.map((f) => `${f}=()`).join(', ')}" always;`;

/** response headers of one checked site: the lines for the server block and the application headers they replace */
export function siteHeaders(s) {
  const h = s.headers;
  const lines = h.noindex ? ['include /etc/nginx/cordon/headers.conf;'] : [...BASE_HEADERS];
  const hide = [];
  if (h.frame !== 'app') { lines.push(...FRAME_HEADERS[h.frame]); hide.push('X-Frame-Options'); }
  if (h.permissions) { lines.push(PERMISSIONS_HEADER); hide.push('Permissions-Policy'); }
  return { lines, hide };
}

/** Attack mode: instead of includes/base.conf (the same directives, test/protect.test.mjs compares them) – connections that
 *  send or read slowly are given up early. Upload and download paths keep their own times. */
export const ATTACK_BASE = [
  'server_tokens off;',
  'client_body_timeout   15s;',
  'client_header_timeout 10s;',
  'keepalive_timeout     15s;',
  'send_timeout          15s;',
  'large_client_header_buffers 4 32k;',
  'reset_timedout_connection on;',
];
/** requests per second and address in attack mode, on top of the general limit; the burst covers one page with its files */
export const ATTACK_RATE = 8, ATTACK_BURST = 120;

/** one enabled site → nginx server block. `ownCert`: the site's own certificate exists (/etc/nginx/sitecerts/<id>/).
 *  `detect`: decoy path, decoy names, tripwires and watch level for this site (siteDetect() in detect.mjs).
 *  `logins`: the login addresses of all sites (loginAddresses() in site-login.mjs).
 *  `devices`: serial numbers of the device certificates that open the dashboard's address (devices.mjs).
 *  `attack`: attack mode (protect.mjs) – everybody gets the browser check, limits and timeouts are tighter.
 *  `front`: a protection service stands in front (front.mjs) – 'on', or 'only' when the site is closed to everybody who does
 *  not come through it. */
export function renderSite(raw, { ownCert = false, detect = null, logins = [], devices = [], attack = false, front = null } = {}) {
  // re-check: only validated values are rendered (others = [] – uniqueness is checked by checkSites)
  const s = checkSite(raw, [], {});
  // the login address and the dashboard have no browser check (checkSite); there only the limits and timeouts change
  if (attack && !s.kind) s.botCheck = { ...s.botCheck, mode: 'all' };
  if (!s.enabled) throw siteErr('enabled', 'Disabled sites are not rendered');
  const isLogin = s.kind === 'login';
  if (isLogin) { s.authPaths = [...LOGIN_AUTH_PATHS]; s.authFail = [401]; }
  const isDash = s.kind === 'dashboard';
  if (isDash) s.authPaths = [...DASH_AUTH_PATHS];
  const cert = ownCert && s.cert === 'own'
    ? [`/etc/nginx/sitecerts/${s.id}/fullchain.pem`, `/etc/nginx/sitecerts/${s.id}/privkey.pem`]
    : ['/etc/nginx/certs/fullchain.pem', '/etc/nginx/certs/privkey.pem'];
  // the dashboard's own requests hold rules and log lines: neither decoy names nor the watch level look at them
  const d = checkSiteDetect(detect && isDash ? { ...detect, names: [], tripwires: [], watch: false } : detect, s);
  // the site's own rules stand in its server block: they exist for this site only and run before the global ones
  // 11000 marks the site as carrying its own exceptions – the global file's transition block is skipped for it
  const own = s.waf === 'off' ? [] : [...(s.waf === 'detect' ? ['SecRuleEngine DetectionOnly'] : []), SITE_WAF_MARK, ...(d.watch ? WATCH_RULES : []), ...(isLogin ? LOGIN_WAF_RULES : isDash ? DASH_WAF_RULES : []), ...wafRules(s)];
  const waf = s.waf === 'off' ? ['    modsecurity off;']
    : own.length ? ['    modsecurity on;', ...modsecTokens(own).map((t) => `    modsecurity_rules ${t};`)]
    : ['    modsecurity on;'];
  const hdr = siteHeaders(s);
  const sfx = ingestSuffix(s.id);
  const bot = s.botCheck.mode !== 'off';
  const hooks = s.special.filter((sp) => sp.kind === 'webhook');
  // sign-in: the login address itself, a protected site, a site that only shares the cookie's domain – null = none of it
  const lg = isLogin ? loginSiteParts(sfx)
    : s.login ? protectedParts(s, sfx, { logins, hooks: hooks.map((h) => h.path), bot })
    : s.domains.some((h) => loginFor(h, logins)) ? coveredParts(sfx) : null;
  const dash = isDash ? dashboardParts(sfx, s.deviceCert ? devices : null) : null;
  const proxy = (ind) => [...proxyLines(ind, hdr.hide), ...(lg?.proxy ?? []).map((l) => `${ind}${l}`)];
  // locations of the edge itself (error pages): without sign-in; and where a refusal of the sign-in leads
  const off = (lg?.off ?? []).map((l) => `        ${l}`);
  const gate = lg?.error.length ? lg.error : ['error_page 403 /__error-403.html;', 'error_page 500 /__error-500.html;'];
  const L = [];
  L.push(`# site "${s.id}" – rendered by cordon-control from sites.json, do not edit (changes are overwritten)`);
  // Failed sign-ins: requests to the login paths are logged with " login=1" when the application answers a POST (or PUT,
  // PATCH, DELETE) with one of the site's status codes (else " login=0"). Fail2Ban's jail "cordon-auth" keys on that mark, so each site
  // decides what a failed sign-in is – nginx matches the path, nothing has to be repeated in a Fail2Ban regex.
  const loginLog = s.authPaths.length && s.authFail.length ? `cordon_login_${sfx}` : null;
  const siteLog = `cordon_site_${sfx}`;
  const open = hooks.filter((h) => h.open).map((h) => h.path);
  if (open.length) L.push(...openHookMaps(sfx, open));
  const siteVar = open.length ? `_${sfx}` : '';
  L.push(...uaMaps(sfx, { rules: s.uaRules, check: bot, hooks: hooks.map((sp) => pathRegex(sp.path, true)), open: open.length > 0 }));
  L.push(...trapMaps(sfx));
  L.push(...xsMap(sfx));
  L.push(...decoyMaps(sfx, d));
  L.push(...htmlCacheMap(s, sfx));
  const robots = d.path && !s.headers.noindex;
  if (robots) {
    // robots.txt of the application: only an uncompressed text/plain answer can be added to (nginx's addition module also
    // takes text/html, whatever its types say). Asked for by `expires`, which is read before the addition below is
    // requested – the value is kept for the whole request
    L.push(
      `map "$upstream_http_content_encoding:$upstream_http_content_type" $cordon_robots_skip_${sfx} {`,
      '    default 1;',
      '    "~*^(?:identity)?:text/plain" 0;',
      '}',
      `map $cordon_robots_skip_${sfx} $cordon_robots_exp_${sfx} {`,
      `    default ${s.htmlNoCache ? `$cordon_html_exp_${sfx}` : 'off'};`,
      '}');
  }
  const botSkip = bot && (s.botCheck.skipPaths.length > 0 || hooks.length > 0);
  if (botSkip) {
    // paths without bot check (webhooks, public API): any case and with path parameters, like the hidden paths.
    // Webhook paths never get the check (a service cannot solve it) – exact, like their location.
    L.push(
      `map $uri $cordon_bot_skip_${sfx} {`,
      '    default 0;',
      ...altGroups(s.botCheck.skipPaths.map(paramBody)).map((g) => `    "~*^/(${g.join('|')})(/|;|$)" 1;`),
      ...altGroups(hooks.map((h) => paramBody(h.path))).map((g) => `    "~*^/(${g.join('|')})(;[^/]*)?$" 1;`),
      '}');
  }
  // webhook rate limit: a zone of the site's own, so the global template (also after a rollback) need not know it
  L.push(...(lg?.http ?? []), ...(dash?.http ?? []));
  if (attack) L.push(`limit_req_zone $cordon_limit_key zone=cordon_attack_${sfx}:10m rate=${ATTACK_RATE}r/s;`);
  if (hooks.length) L.push(`limit_req_zone $cordon_limit_key zone=cordon_hook_${sfx}:1m rate=${WEBHOOK_RATE}r/s;`);
  L.push(
    `log_format ${siteLog} '${CORDON_LOG_FORMAT[0]}'`,
    `                '${CORDON_LOG_FORMAT[1]}'`,
    `                '${CORDON_LOG_FORMAT[2]}${siteLogTail(sfx)}';`,
    `log_format cordon_decoy_${sfx} '${CORDON_LOG_FORMAT[0]}'`,
    `                '${CORDON_LOG_FORMAT[1]}'`,
    `                '${CORDON_LOG_FORMAT[2]}${siteLogTail(sfx)} why=$cordon_decoy_${sfx} br=$cordon_browser_${sfx}';`);
  if (d.names) {
    // the access-log line of a decoy name: login=0 (not a failed sign-in) and up="decoy" instead of "-" (not one more WAF
    // block) – the hit counts once, in the jails of cordon.decoy.log, not in "cordon-auth" and "cordon-modsec" as well
    L.push(
      `log_format cordon_decoyname_${sfx} '${CORDON_LOG_FORMAT[0]}'`,
      `                '${CORDON_LOG_FORMAT[1]}'`,
      `                '${CORDON_LOG_FORMAT[2].replace('$upstream_status', 'decoy')} login=0${siteLogTail(sfx)}';`);
  }
  if (loginLog) {
    L.push(
      // a request the bot check refused (403 from the edge) is not a failed sign-in (one the WAF refused is logged by the
      // location of the error page, without the mark)
      `map "$request_method:$status:$sent_http_x_cordon_check" $cordon_login_fail_${sfx} {`,
      '    default 0;',
      `    "~^(?:POST|PUT|PATCH|DELETE):(${s.authFail.join('|')}):$" 1;`,
      '}',
      `log_format ${loginLog} '${CORDON_LOG_FORMAT[0]}'`,
      `                '${CORDON_LOG_FORMAT[1]}'`,
      `                '${CORDON_LOG_FORMAT[2]} login=$cordon_login_fail_${sfx}${siteLogTail(sfx)}';`);
  }
  L.push('');
  L.push('server {', '    listen 443 ssl;', '    http2 on;', `    server_name ${s.domains.join(' ')};`, '');
  L.push(...(attack ? ATTACK_BASE.map((l) => `    ${l}`) : ['    include /etc/nginx/cordon/base.conf;']));
  L.push(`    ssl_certificate     ${cert[0]};`, `    ssl_certificate_key ${cert[1]};`);
  L.push('    include /etc/nginx/cordon/tls.conf;', ...(dash?.server ?? []).map((l) => `    ${l}`), ...hdr.lines.map((l) => `    ${l}`), '');
  if (s.htmlNoCache) L.push(`    expires $cordon_html_exp_${sfx};`, '');
  L.push(`    access_log /var/log/nginx/cordon.access.log ${siteLog};`, `    access_log ${TRAP_LOG} ${siteLog} if=$cordon_trap_${sfx};`,
    `    access_log ${DECOY_LOG} cordon_decoy_${sfx} if=$cordon_decoy_${sfx};`,
    '    error_log  /var/log/nginx/cordon.error.log warn;', '');
  L.push(`    set $app_up ${isLogin ? LOGIN_APP_UP : isDash ? DASH_APP_UP : `http://${s.upstream}`};`, '');
  if (lg?.server.length) L.push(...lg.server.map((l) => `    ${l}`), '');
  L.push(
    '    error_page 502 503 504 =503 /__maintenance.html;',
    ...gate.filter((l) => !l.startsWith('error_page 500')).map((l) => `    ${l}`),
    '    error_page 413 /__error-413.html;',
    '    error_page 429 /__error-429.html;',
    ...gate.filter((l) => l.startsWith('error_page 500')).map((l) => `    ${l}`),
    '    location ~ ^/__error-(403|413|429|500)\\.html$ {',
    '        internal;',
    ...off,
    '        modsecurity off;',
    '        root /etc/nginx/pages;',
    // the edge's own pages are never shown in a frame, whatever the site's setting
    '        include /etc/nginx/cordon/headers.conf;',
    ...FRAME_HEADERS.deny.map((l) => `        ${l}`),
    '        add_header Cache-Control "no-store" always;',
    '    }',
    '    location = /__maintenance.html {',
    '        internal;',
    ...off,
    '        modsecurity off;',
    '        root /etc/nginx/pages;',
    '        include /etc/nginx/cordon/headers.conf;',
    ...FRAME_HEADERS.deny.map((l) => `        ${l}`),
    '        add_header Retry-After 15 always;',
    '        add_header Cache-Control "no-store" always;',
    '    }', '');
  if (d.names) {
    L.push(
      `    error_page ${DECOY_STATUS} =403 ${DECOY_PAGE};`,
      `    location = ${DECOY_PAGE} {`,
      '        internal;',
      ...off,
      '        modsecurity off;',
      '        alias /etc/nginx/pages/__error-403.html;',
      '        include /etc/nginx/cordon/headers.conf;',
      ...FRAME_HEADERS.deny.map((l) => `        ${l}`),
      '        add_header Cache-Control "no-store" always;',
      `        access_log /var/log/nginx/cordon.access.log cordon_decoyname_${sfx};`,
      `        access_log ${DECOY_LOG} cordon_decoy_${sfx} if=$cordon_decoy_${sfx};`,
      '    }', '');
  }
  L.push(...waf, '');
  // local network only: every address outside LAN/VPN ($cordon_internal of the global template: private networks without
  // the ones shared with applications) is closed without answer, allowlist entries included. The certificate is issued
  // via DNS-01, so it stays valid without any connection from outside.
  // protection service in front: not closed with 444, which Fail2Ban counts – the address may be forged, or belong to a visitor
  // whose name server still knows the old address of the site
  if (front) L.push(`    if ($cordon_front_bad) { return ${REFUSE_STATUS}; }`);
  if (s.lanOnly) L.push('    if ($cordon_internal = 0) { return 444; }');
  L.push(
    `    if ($cordon_block${siteVar})      { return 444; }`,
    // ban path: closed without answer; the address is banned by Fail2Ban (jail "cordon-trap") on the second hit
    `    if ($cordon_trap_${sfx}) { return 444; }`,
    // decoy path (named only in robots.txt): programs are closed without answer and banned at the first request, a browser
    // gets the plain 404 page and is banned at the second one, search engines and link previews only get the page
    ...(d.path ? [`    if ($cordon_decoy_hit_${sfx} = 1) { return 444; }`, `    if ($cordon_decoy_hit_${sfx} ~ "[23]") { return 404; }`] : []),
    `    if ($cordon_geo_ok${siteVar} = 0) { return 444; }`,
    ...(front === 'only' && !s.lanOnly ? [`    if ($cordon_front_direct) { return ${REFUSE_STATUS}; }`] : []),
    // the dashboard stays reachable in lockdown and maintenance: they are switched off there
    ...(isDash ? dash.check.map((l) => `    ${l}`) : ['    if ($cordon_lock = 444) { return 444; }', '    if ($cordon_lock = 503) { return 503; }']),
    // user-agent rule "block": closed without answer, like a ban
    `    if ($cordon_uar_${sfx} = 1) { return 444; }`,
    // attack tool of the shipped list: the same, and Fail2Ban bans the address (jail "cordon-decoy")
    `    if ($cordon_uar_${sfx} = 3) { return 444; }`,
    '    if ($request_uri ~* "^[^?]*((/|%2f)(\\.|%2e)(\\.|%2e)(/|%2f|;|%3b|\\x5c|%5c|\\?|$)|\\x5c|%5c)") { return 400; }',
    // a path segment that starts with ";" ("/;/api/health", "/api/;x/health"): servlet containers drop it with its
    // parameters and land on the path behind it, which the hidden and sign-in locations would not see – no real page needs it
    '    if ($uri ~ "/;") { return 400; }');
  if (bot) {
    // Bot check: the settings travel as variables, the check itself is the include the nginx container writes when its
    // script module is loaded (entrypoint/90-cordon.sh). A glob: without the file (module missing, older stack after a
    // rollback) the site is served without the check instead of nginx refusing the configuration.
    L.push(
      `    set $cordon_bot_site "${s.id}";`,
      `    set $cordon_bot_mode "${s.botCheck.mode}";`,
      `    set $cordon_bot_ttl ${s.botCheck.ttlH * 3600};`,
      `    set $cordon_bot_uar $cordon_uar_${sfx};`,
      `    set $cordon_bot_skip ${botSkip ? `$cordon_bot_skip_${sfx}` : '0'};`,
      '    include /etc/nginx/conf.d/cordon-botcheck-server*.inc;');
  }
  if (s.ingest) {
    // the site's ingest paths exist only on its ingest host (client certificates) – also with extra slashes or other case
    const alt = s.ingest.paths.map((p) => pathSegments(p, false).map(reSeg).join(`${PARAM}/+`)).join('|');
    L.push(`    if ($uri ~* "^/+(${alt})(/|;|$)") { return 404; }`);
  }
  L.push('');
  L.push('    limit_conn cordon_conn 60;', `    client_max_body_size ${s.maxBodyMB}m;`, '');
  L.push(
    '    proxy_connect_timeout 10s;',
    '    proxy_read_timeout    120s;',
    '    proxy_send_timeout    120s;',
    '    proxy_buffer_size     32k;',
    '    proxy_buffers         64 32k;', '');
  L.push(
    '    location = /nginx-health {',
    '        access_log off;',
    '        modsecurity off;',
    '        allow 127.0.0.1;',
    '        deny all;',
    '        return 200 "ok\\n";',
    '    }',
    // search engines kept out: the edge answers robots.txt itself; otherwise it is the application's file
    ...(s.headers.noindex ? [
      '    location = /robots.txt {',
      '        modsecurity off;',
      '        limit_req zone=cordon_general burst=20 nodelay;',
      '        default_type text/plain;',
      '        return 200 "User-agent: *\\nDisallow: /\\n' + (d.path ? `Disallow: ${d.path}\\n` : '') + '";',
      '    }',
    ] : [
      '    location = /robots.txt {',
      '        limit_req zone=cordon_general burst=20 nodelay;',
      ...proxy('        '),
      ...(robots ? [
        // the decoy path as a group of its own: added to a 200 text/plain answer (asked for uncompressed); without a
        // robots.txt (404) the group is the whole file. The other error pages again: a location with its own
        // error_page inherits none.
        '        proxy_set_header Accept-Encoding "";',
        `        expires $cordon_robots_exp_${sfx};`,
        '        addition_types text/plain;',
        '        add_after_body /__robots-add.txt;',
        '        proxy_intercept_errors on;',
        '        error_page 404 =200 /__robots-only.txt;',
        '        error_page 502 503 504 =503 /__maintenance.html;',
        ...gate.filter((l) => !l.startsWith('error_page 500')).map((l) => `        ${l}`),
        '        error_page 429 /__error-429.html;',
        ...gate.filter((l) => l.startsWith('error_page 500')).map((l) => `        ${l}`),
      ] : []),
      '    }',
      ...(robots ? [
        '    location = /__robots-add.txt {',
        '        internal;',
        ...off,
        '        modsecurity off;',
        `        if ($cordon_robots_skip_${sfx}) { return 200 ""; }`,
        `        return 200 "\\n\\nUser-agent: *\\nDisallow: ${d.path}\\n";`,
        '    }',
        '    location = /__robots-only.txt {',
        '        internal;',
        ...off,
        '        modsecurity off;',
        '        default_type text/plain;',
        `        return 200 "User-agent: *\\nDisallow: ${d.path}\\n";`,
        '    }',
      ] : []),
    ]));
  for (const l of [...(lg?.locations ?? []), ...(dash?.locations ?? [])]) L.push(`    ${l}`);
  // any case ("/API/health") and with path parameters ("/api/health;x")
  for (const p of s.hiddenPaths) L.push(`    location ~* "${pathRegex(p, false)}" { return 404; }`);
  if (s.profile === 'nextjs') for (const g of altGroups(s.hiddenPaths.flatMap(dataBodies))) L.push(`    location ~* "^/(${g.join('|')})(/|;|\\.json|$)" { return 404; }`);
  L.push('    include /etc/nginx/cordon/block-probes.conf;');
  if (s.profile === 'nextjs') {
    L.push(
      '    location ^~ /_next/static/ {',
      // WAF off: nginx picks this location on the decoded path, the application routes the raw one – so the raw path
      // must start with the prefix itself ("/_next%2Fstatic%2Fx/page" could reach a dynamic page), only file reads
      // (GET/HEAD) and no query string beyond plain words (a deployment id such as "?dpl=…")
      '        if ($request_uri !~ "^/_next/static/[^?]*(\\?[\\w.=&-]*)?$") { return 400; }',
      '        limit_except GET { deny all; }',
      '        modsecurity off;',
      '        limit_req zone=cordon_general burst=300 nodelay;',
      ...proxy('        '),
      '        expires 365d;',
      '    }');
  }
  // any case and with path parameters, like the hidden paths ("/LOGIN", "/login;x"); a very long list in several
  // locations with the same content, one after the other
  for (const g of altGroups(s.authPaths.map(paramBody))) {
    L.push(
      `    location ~* "^/(${g.join('|')})(/|;|$)" {`,
      '        limit_req zone=cordon_auth burst=10 nodelay;',
      '        limit_req zone=cordon_general burst=200 nodelay;',
      ...(loginLog ? [`        access_log /var/log/nginx/cordon.access.log ${loginLog};`] : []),
      // decoy names and tripwires: rules of this location, they run before the site's and the global ones
      ...(d.names && s.waf === 'off' ? ['        modsecurity on;'] : []),
      ...modsecTokens(d.rules).map((t) => `        modsecurity_rules ${t};`),
      ...proxy('        '),
      '    }');
  }
  for (const sp of s.special) {
    L.push(`    location ~ ${pathRegex(sp.path, true)} {`);
    if (sp.kind === 'webhook') {
      // The application checks the sender's key before it reads the body; the CRS would see arbitrary JSON (names,
      // free text) and a false positive drops a delivery for good once the sender's retries run out.
      // Senders retry on 5xx and time-outs, a 4xx may end the delivery – so the edge's own limits answer 503.
      L.push(
        '        modsecurity off;',
        // some services look at the address with HEAD before they deliver (or when it is saved there); a 403 makes them
        // give up, and a few in a row look like an attack to Fail2Ban. The edge answers itself: the application often
        // knows only POST. HEAD stays in limit_except, without it the "if" would not apply to such a request.
        // Bans, country, lockdown and local-only are decided before the location. No rate limit: the answer is empty.
        '        if ($request_method = HEAD) { return 200; }',
        '        limit_except POST HEAD { deny all; }',
        `        client_max_body_size ${sp.maxBodyMB}m;`,
        `        client_body_timeout ${sp.timeoutS}s;`,
        `        proxy_read_timeout ${sp.timeoutS}s;`,
        `        proxy_send_timeout ${sp.timeoutS}s;`,
        `        limit_req zone=cordon_hook_${sfx} burst=${WEBHOOK_BURST} nodelay;`,
        '        limit_req_status 503;',
        '        limit_conn_status 503;',
        ...(sp.open ? [`        limit_conn cordon_conn ${WEBHOOK_CONN};`] : []),
        ...proxy('        '),
        '    }');
      continue;
    }
    if (sp.kind === 'upload') {
      L.push(
        '        modsecurity off;',
        `        client_max_body_size ${sp.maxBodyMB}m;`,
        `        client_body_timeout ${sp.timeoutS}s;`,
        '        proxy_request_buffering off;');
    } else {
      // only read here: the additional methods of the site stay refused. nginx decides, not a WAF rule – ModSecurity
      // decodes the path once more than nginx ("%252F"), so the two could disagree about what a download path is
      if (s.methods.length && s.waf === 'on') L.push(`        if ($request_method ~ "^(?:${s.methods.join('|')})$") { return 403; }`);
      L.push('        proxy_buffering off;');
    }
    L.push(
      `        proxy_read_timeout ${sp.timeoutS}s;`,
      `        proxy_send_timeout ${sp.timeoutS}s;`,
      '        limit_req zone=cordon_general burst=200 nodelay;',
      ...proxy('        '),
      '    }');
  }
  L.push(
    '    location / {',
    '        limit_req zone=cordon_general burst=300 nodelay;',
    ...proxy('        '),
    '    }',
    '}', '');
  if (attack) {
    // every location with the general limit gets the tighter one as well (a location does not inherit limit_req)
    return L.flatMap((l) => (/^        limit_req zone=cordon_general /.test(l) ? [l, `        limit_req zone=cordon_attack_${sfx} burst=${ATTACK_BURST} nodelay;`] : [l])).join('\n');
  }
  return L.join('\n');
}

/** proxy token for an ingest host: 32–128 characters [A-Za-z0-9_-] */
export function checkIngestToken(token) {
  if (typeof token !== 'string' || !TOKEN_RE.test(token)) throw siteErr('token', 'Token: 32–128 characters A–Z, a–z, 0–9, "_" or "-"');
  return token;
}

/** the site's ingest host (mutual TLS) → nginx config (http context: geo, zones, server). Files under
 *  /etc/nginx/ingest/<id>/. Holds the proxy token – the file must only be readable by root and nginx. */
export function renderIngest(raw, { token } = {}) {
  const s = checkSite(raw, [], {});
  if (!s.ingest) throw siteErr('ingest', 'Site has no ingest host');
  if (!s.enabled || !s.ingest.enabled) throw siteErr('ingest.enabled', 'Disabled ingest hosts are not rendered');
  const tok = checkIngestToken(token);
  const g = s.ingest, x = ingestSuffix(s.id), dir = `/etc/nginx/ingest/${s.id}`;
  const alt = g.paths.map(regexBody).join('|');
  return [
    `# ingest host of site "${s.id}" – rendered by cordon-control from sites.json, do not edit`,
    `geo $ingest_ip_ok_${x} {`,
    '    default 0;',
    `    include ${dir}/allow.conf;`,
    '}',
    `limit_req_zone $binary_remote_addr zone=ingest_req_${x}:1m rate=${g.rate}r/s;`,
    `limit_conn_zone $binary_remote_addr zone=ingest_conn_${x}:1m;`,
    '',
    'server {',
    '    listen 443 ssl;',
    '    http2 on;',
    `    server_name ${g.hostname};`,
    '',
    '    include /etc/nginx/cordon/base.conf;',
    '',
    `    ssl_certificate     ${dir}/server.crt;`,
    `    ssl_certificate_key ${dir}/server.key;`,
    '    ssl_protocols       TLSv1.2 TLSv1.3;',
    '    ssl_session_tickets off;',
    '    ssl_early_data      off;',
    '',
    `    ssl_client_certificate ${dir}/agent-ca.crt;`,
    `    ssl_crl                ${dir}/agent-ca.crl;`,
    '    ssl_verify_client      on;',
    '    ssl_verify_depth       1;',
    '',
    '    access_log /var/log/nginx/cordon.access.log cordon;',
    '    error_log  /var/log/nginx/cordon.error.log warn;',
    '',
    '    error_page 400 414 431 494 495 496 497 = @close;',
    '    location @close { return 444; }',
    '',
    '    modsecurity off;',
    '',
    '    if ($cordon_banned)       { return 444; }',
    '    if ($cordon_lock = 444)   { return 444; }',
    '    if ($cordon_lock = 503)   { return 503; }',
    `    if ($ingest_ip_ok_${x} = 0)  { return 444; }`,
    '    if ($request_method != POST) { return 444; }',
    `    if ($request_uri !~ "^/(${alt})(\\?|$)") { return 444; }`,
    '',
    `    client_max_body_size ${g.bodyMB}m;`,
    `    client_body_buffer_size ${g.bodyMB}m;`,
    `    limit_conn ingest_conn_${x} 16;`,
    '    limit_conn_status 429;',
    `    limit_req zone=ingest_req_${x} burst=100 nodelay;`,
    '    limit_req_status 429;',
    '',
    '    proxy_connect_timeout 10s;',
    '    proxy_read_timeout    60s;',
    '    proxy_send_timeout    60s;',
    '',
    `    set $app_up http://${s.upstream};`,
    '',
    `    location ~ ^/(${alt})$ {`,
    '        proxy_pass $app_up;',
    '        include /etc/nginx/cordon/proxy.conf;',
    '        include /etc/nginx/cordon/headers.conf;',
    `        proxy_set_header X-Ingest-Proxy-Token   "${tok}";`,
    '        proxy_set_header X-Ingest-Client-Verify $ssl_client_verify;',
    '        proxy_set_header X-Ingest-Client-Cert   $ssl_client_escaped_cert;',
    '    }',
    '',
    '    location / { return 444; }',
    '}',
    '',
  ].join('\n');
}

/** allowed agent source addresses → allow.conf for the ingest geo block ("<cidr> 1;" per line) */
export function renderEnvAllow(cidrs) {
  if (!Array.isArray(cidrs) || cidrs.length < 1 || cidrs.length > MAX_INGEST_ALLOW) throw siteErr('ingest.allow', `1–${MAX_INGEST_ALLOW} source addresses`);
  const out = cidrs.map((c) => {
    const n = normCidr(c, INGEST_MIN_PREFIX);
    if (!n) throw siteErr('ingest.allow', 'Invalid address or network');
    return `${n} 1;`;
  });
  return `# rendered by cordon-control – allowed ingest agent source addresses\n${out.join('\n')}\n`;
}

// --- stack settings (.env values applied on the host by setup.sh --apply) ---

const ipv4 = (v) => IPV4_RE.test(v);
/** a host address on the LAN: not 0/8, loopback, multicast/reserved or broadcast */
const hostIp4 = (v) => { const p = v4parts(v); return !!p && p[0] !== 0 && p[0] !== 127 && p[0] < 224; };
const ipv6 = (v) => /^[0-9a-fA-F:]{2,39}$/.test(v) && net.isIP(v) === 6;
const subnet4 = (v) => {
  const m = /^(.+)\/(\d{1,2})$/.exec(v);
  if (!m || !hostIp4(m[1]) || !/^(?:[89]|[12]\d|30)$/.test(m[2])) return false;
  return normCidr(v) === v; // host bits must be zero
};
// nothing broader than /8 (IPv4) or /16 (IPv6) – one entry must not switch off every ban
const anyAddrOrCidr = (v) => normCidr(v, { 4: 8, 6: 16 }) !== null;
// extra local networks (LOCAL_NETS): canonical CIDRs or addresses, nothing broader than /8 (IPv4) or /16 (IPv6) – they
// count as LAN like the private networks (no country filter, no limits, lockdown and "local network only" let them in)
const localNets = (v) => { const p = v.split(' '); return v.length <= 1000 && p.length >= 1 && p.length <= 20 && p.every((x) => normCidr(x, { 4: 8, 6: 16 }) === x); };
const iface = (v) => /^[A-Za-z0-9][A-Za-z0-9._-]{0,14}$/.test(v);
// where the dashboard listens on a rented server (NET_MODE=hosted): the server itself (127.0.0.1, SSH tunnel) or an address of
// a private network or VPN – never a public one and never every address (0.0.0.0)
const bindIp = (v) => {
  const p = v4parts(v);
  if (!p) return false;
  return v === '127.0.0.1' || p[0] === 10 || (p[0] === 172 && p[1] >= 16 && p[1] <= 31) || (p[0] === 192 && p[1] === 168) || (p[0] === 100 && p[1] >= 64 && p[1] <= 127);
};
const hostPort = (v) => /^[1-9]\d{3,4}$/.test(v) && +v >= 1024 && +v <= 65535;
const anomaly = (v) => /^(?:[1-9]|[1-9]\d|100)$/.test(v);

/** key → { test(value) → boolean, secret, file ('edge' = proxy .env, 'monitor' = monitor/.env), empty (value may be "") } */
export const STACK_KEYS = Object.freeze({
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
  COMPOSE_PROFILES: { test: (v) => v === 'login', secret: false, file: 'edge', empty: true }, // the sign-in service (login.mjs); "" = off
  MONITOR_IP: { test: hostIp4, secret: false, file: 'monitor' },
  MONITOR_PARENT: { test: iface, secret: false, file: 'monitor' },
  MONITOR_SUBNET: { test: subnet4, secret: false, file: 'monitor' },
  MONITOR_GATEWAY: { test: hostIp4, secret: false, file: 'monitor' },
  MONITOR_HOSTNAME: { test: (v) => normHost(v) === v, secret: false, file: 'monitor', empty: true },
  MONITOR_BIND: { test: bindIp, secret: false, file: 'monitor' },
  MONITOR_PORT: { test: hostPort, secret: false, file: 'monitor' },
  MONITOR_HTTPS_PORT: { test: hostPort, secret: false, file: 'monitor' },
});
// own addresses in a LAN exist only there, published ports only on a rented server – setup.sh --apply refuses the other ones
const LAN_ONLY = ['CORDON_IP', 'LAN_PARENT', 'LAN_SUBNET', 'LAN_GATEWAY', 'MONITOR_IP', 'MONITOR_PARENT', 'MONITOR_SUBNET', 'MONITOR_GATEWAY'];
const HOSTED_ONLY = ['MONITOR_BIND', 'MONITOR_PORT', 'MONITOR_HTTPS_PORT'];
/** does a setting exist in this kind of installation? */
export const stackKeyFits = (key, hosted) => !(hosted ? LAN_ONLY : HOSTED_ONLY).includes(key);

function inSubnet(ip, cidr) {
  const [base, pfx] = cidr.split('/');
  const n = Number(pfx), mask = (0xffffffff << (32 - n)) >>> 0;
  const a = v4num(v4parts(ip)), b = v4num(v4parts(base));
  return { inside: ((a & mask) >>> 0) === b, network: a === b, broadcast: a === ((b | (~mask >>> 0)) >>> 0) };
}

/** cross-field rules on the merged values: gateway and edge/dashboard address inside their subnet, not the network
 *  or broadcast address, address ≠ gateway; edge and dashboard address differ. Returns [field, message] or null. */
function stackCross(m) {
  for (const [ipKey, gwKey, netKey] of [['CORDON_IP', 'LAN_GATEWAY', 'LAN_SUBNET'], ['MONITOR_IP', 'MONITOR_GATEWAY', 'MONITOR_SUBNET']]) {
    if (m[ipKey] && m[ipKey] === m[gwKey]) return [ipKey, `${ipKey} equals the gateway`];
    const sn = m[netKey];
    if (!sn) continue;
    for (const k of [ipKey, gwKey]) {
      if (!m[k]) continue;
      const r = inSubnet(m[k], sn);
      if (!r.inside) return [k, `${k} is not inside ${netKey}`];
      if (r.network || r.broadcast) return [k, `${k} is the network or broadcast address`];
    }
  }
  if (m.CORDON_IP && m.CORDON_IP === m.MONITOR_IP) return ['MONITOR_IP', 'Edge and dashboard need different addresses'];
  if (m.MONITOR_PORT && m.MONITOR_PORT === m.MONITOR_HTTPS_PORT) return ['MONITOR_HTTPS_PORT', 'The two ports must differ'];
  return null;
}

/** cross-field rules on a merged set (pending over current, e.g. after a pending value was removed): only
 *  well-formed values take part. Throws siteErr(KEY, message) (status 400). */
export function checkStackMerged(values) {
  const merged = {};
  for (const key of Object.keys(STACK_KEYS)) {
    const v = isObj(values) && Object.hasOwn(values, key) ? values[key] : undefined;
    if (typeof v === 'string' && v !== '' && checkStackValue(key, v)) merged[key] = v;
  }
  const cross = stackCross(merged);
  if (cross) throw siteErr(cross[0], cross[1]);
}

/** true when a site uses `host` as a domain or ingest host name (ctx.sites: checked sites) */
function hostUsedBySite(host, sites) {
  return Array.isArray(sites) && sites.some((x) => x.domains.includes(host) || (x.ingest && x.ingest.hostname === host));
}

/** one stack value → true/false (no cross-field rules); ctx.sites lets MONITOR_HOSTNAME be checked against the sites */
export function checkStackValue(key, value, ctx = {}) {
  const k = Object.hasOwn(STACK_KEYS, key) ? STACK_KEYS[key] : null;
  if (!k || typeof value !== 'string') return false;
  if (value === '') return !!k.empty;
  if (!k.test(value)) return false;
  return !(key === 'MONITOR_HOSTNAME' && hostUsedBySite(value, ctx.sites));
}

/** a (partial) update {KEY: value} → the same values, checked; `current` = values in effect (or pending), so the
 *  merged result is checked across fields; ctx.sites (checked sites) for the dashboard host name. Throws siteErr(KEY, message) (status 400). */
export function checkStack(values, current = {}, ctx = {}) {
  if (!isObj(values)) throw siteErr('stack', 'Values missing');
  const keys = Object.keys(values);
  if (keys.length < 1) throw siteErr('stack', 'Nothing to change');
  const out = {};
  for (const key of keys) {
    if (!Object.hasOwn(STACK_KEYS, key)) throw siteErr(key, 'Unknown setting');
    if (!checkStackValue(key, values[key])) throw siteErr(key, `Invalid value for ${key}`);
    if (key === 'MONITOR_HOSTNAME' && hostUsedBySite(values[key], ctx.sites)) throw siteErr(key, 'Host name already used by a site');
    out[key] = values[key];
  }
  checkStackMerged({ ...(isObj(current) ? current : {}), ...out });
  return out;
}

// --- e-mail address (Let's Encrypt contact; the monitor uses the same rule in lib/email.ts for every address) ---

export const EMAIL_MAX = 200;
// local part: plain characters only – acme.sh stores the contact as CA_EMAIL='<value>' and sources that file, so
// quotes, backticks, $, |, & and the like must never get in. The domain part is a host name (normHost).
const EMAIL_LOCAL_RE = /^[A-Za-z0-9._%+-]{1,64}$/;

/** true for name@host.tld: local part [A-Za-z0-9._%+-]{1,64}, a valid host name after the @, at most EMAIL_MAX characters */
export function emailOk(v) {
  if (typeof v !== 'string' || v.length > EMAIL_MAX) return false;
  const i = v.indexOf('@');
  return i > 0 && EMAIL_LOCAL_RE.test(v.slice(0, i)) && normHost(v.slice(i + 1)) !== null;
}
