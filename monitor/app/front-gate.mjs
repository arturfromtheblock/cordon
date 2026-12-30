// The dashboard under a domain of its own (Cordon → Settings → Access): what the front door (launch.mjs) lets through on the
// socket nginx uses. Everything here is decided before a byte reaches Next.js:
//   - only the domain of the switched-on address in sites.json is answered (switching it off works at once, whatever nginx does)
//   - without a session that was opened with a passkey under exactly this domain only the pages and calls needed to open one
//     answer; everything else is sent to the sign-in page (pages) or refused (all else)
//   - without such a session no framework headers and only small bodies pass
// Next.js checks the session again on every request (lib/auth.ts). No framework imports: tested in test/front-gate.test.ts.
import crypto from 'node:crypto';
import fs from 'node:fs';

export const COOKIE = 'cordon_session';
export const OPEN_BODY = 64 * 1024;
const HOST_RE = /^(?=.{3,253}$)[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/;

/** content of sites.json → the domain of the dashboard while its address is switched on, else null */
export function domainOf(raw) {
  let j;
  try { j = JSON.parse(raw); } catch { return null; }
  const list = Array.isArray(j) ? j : Array.isArray(j?.sites) ? j.sites : [];
  const s = list.find((x) => x && typeof x === 'object' && x.kind === 'dashboard');
  const d = s?.enabled === true && Array.isArray(s.domains) ? s.domains[0] : null;
  return typeof d === 'string' && HOST_RE.test(d) ? d : null;
}
/** () → that domain, read again when the file changed */
export function domainReader(file) {
  let seen = '', domain = null;
  return () => {
    try {
      const st = fs.statSync(file), now = `${st.ino}:${st.mtimeMs}:${st.size}`;
      if (now !== seen) { domain = domainOf(fs.readFileSync(file, 'utf8')); seen = now; }
    } catch { seen = ''; domain = null; }
    return domain;
  };
}

/** the session cookie; two different ones = none (a second one can only be set by somebody else) */
export function sessionToken(header) {
  const found = new Set();
  for (const part of String(header ?? '').split(';')) {
    const i = part.indexOf('=');
    if (i > 0 && part.slice(0, i).trim() === COOKIE) found.add(part.slice(i + 1).trim());
  }
  const [v] = found;
  return found.size === 1 && /^[A-Za-z0-9_-]{20,100}$/.test(v) ? v : null;
}
const SQL = `SELECT 1 FROM sessions s JOIN users u ON u.id = s.user_id
  WHERE s.id = ? AND s.expires_at > ? AND s.method = 'passkey' AND s.via = ? AND u.disabled_at IS NULL`;
/** does this request bring a session opened with a passkey under this domain? Any error = no. */
export function signedIn(db, cookie, domain, now = Date.now()) {
  const t = sessionToken(cookie);
  if (!t) return false;
  try { return !!db.prepare(SQL).get(crypto.createHash('sha256').update(t).digest('hex'), now, domain); } catch { return false; }
}

const PAGES = new Set(['/login', '/enroll', '/invite', '/reset']);
const FILES = new Set(['/icon.svg', '/apple-icon.png', '/api/health']);
const CALLS = new Set(['/api/auth/passkey', '/api/enroll', '/api/invite', '/api/reset']);
const STATIC = /^\/_next\/static(?:\/(?!\.{1,2}(?:\/|$))[\w.~-]+)+$/;
/** a request without a session: 'pass' = answer it, 'login' = to the sign-in page, 'refuse' = 401. Only exact paths, taken as
 *  sent: whatever is written differently is not one of them. */
export function openPath(method, url) {
  const path = String(url ?? '').split('?')[0];
  if (method === 'GET' || method === 'HEAD') {
    if (PAGES.has(path) || FILES.has(path) || STATIC.test(path)) return 'pass';
    return path.startsWith('/') && !path.startsWith('//') && !path.startsWith('/api/') && !path.startsWith('/_next/') ? 'login' : 'refuse';
  }
  return method === 'POST' && CALLS.has(path) ? 'pass' : 'refuse';
}

/** headers only the framework itself reads: nothing a visitor without a session needs */
export const frameworkHeader = (name) => name === 'rsc' || name.startsWith('next-') || name.startsWith('x-next') || name.startsWith('x-middleware-') || name.startsWith('x-invoke') || name.startsWith('x-matched-') || name === 'x-now-route-matches';
