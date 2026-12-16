// Ban paths: a request for one of these paths (/.git/config, /.env …) is closed without an answer (444) and its address
// is banned by Fail2Ban on the first hit (jail "cordon-trap", which reads only the log nginx writes for these requests).
// Pure (no Docker, no files) – server.mjs stores and applies the rules; the checks and the rendering live here so tests
// can load them. The dashboard checks the same rules in monitor/app/lib/ban-paths.ts; both run the shared cases in
// monitor/app/test/fixtures/ban-path-cases.json.
//
// A rule is a path pattern, compared without regard to case with nginx's $uri (percent-decoding and "//" are resolved
// by nginx first):
//   /.env       exactly this path (also "/.env/" and with path parameters "/.env;x")
//   /.git/      ends in "/": the folder itself and everything in it
//   *           any characters inside one path segment ("/.env.*", "/*.sql")
//   **/…        at the start only: at any depth ("**/.env" also hits /app/.env)
// It is rendered as an nginx map entry in which every character that is not a letter or digit is written as \xHH –
// nothing a rule contains can end the quoted string, start a variable or act as a regular expression operator.

export const MAX_BAN_PATHS = 200;
export const BP_PATH_MIN = 2;
export const BP_PATH_MAX = 100;
export const BP_NOTE_MAX = 200;
/** letters and digits a pattern needs at least – "/", "*" and "." alone would hit far too much */
export const BP_LITERAL_MIN = 2;

/** Paths every site may serve to ordinary visitors. A pattern that hits one of them is refused. */
export const ORDINARY_PATHS = [
  '/', '/index.html', '/favicon.ico', '/robots.txt', '/sitemap.xml', '/manifest.json', '/manifest.webmanifest',
  '/apple-touch-icon.png', '/icon.svg', '/login', '/api/health', '/api/auth/session', '/_next/static/chunks/main.js',
  '/_next/image', '/assets/app.js', '/static/css/main.css', '/images/logo.png', '/.well-known/security.txt',
  '/.well-known/acme-challenge/token', '/.well-known/webauthn', '/sw.js', '/health',
];

/** groups that are in force on an installation that never saved ban paths (version control and secret files: no
 *  application serves them to visitors). The dashboard offers the same texts as its first two suggestion groups –
 *  monitor/app/test/ban-paths.test.ts compares them. */
export const DEFAULT_BAN_PATHS = [
  '**/.git/', '**/.svn/', '**/.hg/', '**/.bzr/',
  '**/.env', '**/.env.*', '**/.aws/', '**/.ssh/', '**/.docker/', '**/.npmrc', '**/.git-credentials', '**/.htpasswd',
  '**/id_rsa', '**/docker-compose.yml',
];
export const PRESET_NOTE = 'preset';

const ALLOWED = /^[A-Za-z0-9\-._~!$&'()+,;=:@/*]+$/;
const NOTE_BAD = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u;
const ISO_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?Z$/;
const isObj = (v) => !!v && typeof v === 'object' && !Array.isArray(v);

export function bpErr(message) {
  return Object.assign(new Error(message), { status: 422, banPaths: true });
}

/** the pattern as a regular expression over a path (no anchors, case is the caller's flag): letters and digits as they
 *  are, "*" as [^/]*, everything else as \xHH. Expects a checked pattern (at most one "*" per segment).
 *  Written so that a backtracking engine (PCRE in nginx, V8 in the dashboard) needs time linear in the path, whatever
 *  the path: a "*" never crosses "/" and a segment holds at most one, so each segment of the path has one way to match;
 *  the end of a pattern without a closing "/" is split into "the segment ends at the path's last /" and "no / follows"
 *  (one expression with an optional "/" let a "*" and the path parameter ";…" share a run of ";" in n² ways); and
 *  "any characters" is [\s\S] (with ".", a line break in a path made the folder end retry for every ";"). */
export function banPathRegex(path) {
  const any = path.startsWith('**/');
  const rest = any ? path.slice(2) : path;
  const dir = rest.length > 1 && rest.endsWith('/');
  const core = dir ? rest.slice(0, -1) : rest;
  const enc = (s) => {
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

/** true when the pattern hits the path (any case) – the way nginx compares it */
export function banPathHits(path, uri) {
  return new RegExp(`^${banPathRegex(path)}`, 'i').test(uri);
}

/** one rule → clean copy; throws bpErr (status 422) */
export function checkBanPath(raw) {
  if (!isObj(raw)) throw bpErr('Rule missing');
  const path = raw.path;
  if (typeof path !== 'string' || path.length < BP_PATH_MIN || path.length > BP_PATH_MAX)
    throw bpErr(`Path: ${BP_PATH_MIN}–${BP_PATH_MAX} characters`);
  if (!ALLOWED.test(path)) throw bpErr('Path: letters, digits and - . _ ~ ! $ & \' ( ) + , ; = : @ / * only');
  if (!path.startsWith('/') && !path.startsWith('**/')) throw bpErr('Path: must start with / or **/');
  const rest = path.startsWith('**/') ? path.slice(2) : path;
  if (rest.includes('**')) throw bpErr('Path: ** only at the start, as **/');
  if (/\/\//.test(rest)) throw bpErr('Path: no empty segment (//)');
  if (rest.split('/').some((seg) => seg === '.' || seg === '..')) throw bpErr('Path: no . or .. segments');
  if ((path.match(/[A-Za-z0-9]/g) ?? []).length < BP_LITERAL_MIN) throw bpErr(`Path: at least ${BP_LITERAL_MIN} letters or digits`);
  if (rest.split('/').some((seg) => seg.indexOf('*') !== seg.lastIndexOf('*'))) throw bpErr('Path: at most one * per segment');
  if (ORDINARY_PATHS.some((p) => banPathHits(path, p))) throw bpErr('This pattern hits paths ordinary visitors request');
  const note = raw.note ?? '';
  if (typeof note !== 'string' || note.length > BP_NOTE_MAX || NOTE_BAD.test(note)) throw bpErr(`Note: at most ${BP_NOTE_MAX} characters`);
  const by = raw.by ?? null;
  if (by !== null && (typeof by !== 'string' || !by || by.length > 200 || NOTE_BAD.test(by))) throw bpErr('Invalid user');
  const at = raw.at ?? null;
  if (at !== null && (typeof at !== 'string' || !ISO_RE.test(at))) throw bpErr('Invalid date');
  return { path, note, by, at };
}

/** the whole setting ({ rules }) → clean copy; throws bpErr (status 422) */
export function checkBanPaths(raw) {
  if (!isObj(raw)) throw bpErr('Rules missing');
  if (!Array.isArray(raw.rules)) throw bpErr('Rules are not a list');
  if (raw.rules.length > MAX_BAN_PATHS) throw bpErr(`At most ${MAX_BAN_PATHS} rules`);
  const seen = new Set();
  const rules = [];
  for (const r of raw.rules) {
    const c = checkBanPath(r);
    const key = c.path.toLowerCase();
    if (seen.has(key)) throw bpErr('Duplicate rule');
    seen.add(key);
    rules.push(c);
  }
  return { rules };
}

/** the saved setting (ban-paths.json) → the rules that pass the checks of this version, and the ones left out as
 *  "<path>: <reason>". A rule saved by an older version that the checks no longer accept (more than one "*" in a
 *  segment) must not stop the others from being rendered, nor the dashboard from reading and changing the set. */
export function storedBanPaths(raw) {
  if (!isObj(raw)) throw bpErr('Rules missing');
  if (!Array.isArray(raw.rules)) throw bpErr('Rules are not a list');
  const rules = [];
  const dropped = [];
  const seen = new Set();
  for (const r of raw.rules.slice(0, MAX_BAN_PATHS)) {
    const name = isObj(r) && typeof r.path === 'string' ? r.path.slice(0, BP_PATH_MAX) : '?';
    try {
      const c = checkBanPath(r);
      if (seen.has(c.path.toLowerCase())) throw bpErr('Duplicate rule');
      seen.add(c.path.toLowerCase());
      rules.push(c);
    } catch (e) {
      if (!e.banPaths) throw e;
      dropped.push(`${name}: ${e.message}`);
    }
  }
  return { set: checkBanPaths({ rules }), dropped };
}

/** the set an installation starts with (see DEFAULT_BAN_PATHS) */
export function defaultBanPaths(now = new Date()) {
  const at = now.toISOString().replace(/\.\d{3}Z$/, 'Z');
  return checkBanPaths({ rules: DEFAULT_BAN_PATHS.map((path) => ({ path, note: PRESET_NOTE, by: null, at })) });
}

/** entries of the nginx map (control/ban-paths.conf, included by every site inside a map over "<ok>:$uri", where <ok>
 *  is 1 only for addresses the rules apply to – see trapMaps() in sites.mjs). Every entry is anchored at that "1:": for
 *  an address of the own network, the allowlist or one already banned no expression runs over the path. */
export function renderBanPaths(raw) {
  const { rules } = checkBanPaths(raw);
  const L = ['# ban paths – written by cordon-control from ban-paths.json, do not edit (changes are overwritten)'];
  for (const r of rules) L.push(`"~*^1:${banPathRegex(r.path)}" 1;`);
  return L.join('\n') + '\n';
}
