// Sign-in: email + password (scrypt), session as httpOnly cookie (only its SHA-256 is stored in the DB).
import crypto from 'node:crypto';
import { cookies, headers } from 'next/headers';
import { redirect } from 'next/navigation';
import { db, get, run, setSetting, setting } from './db';
import { audit } from './audit';
import { failureKey, loadUser, sessionCookieOptions, sessionIdOf, SESSION_MS, stepUpFailKey, type User } from './auth-db';
import { emailOk } from './email';
import { can, type Permission } from './permissions';
import { ROLE_ADMIN } from './schema';
import { hashPassword, verifyPassword, passwordProblem, MIN_PASSWORD } from './password-rules';
import { setUserPassword } from './tokens';
import { demoRefuses } from './demo-flag';
import { checkDemoConflict } from './demo-guard';
import { originOk } from './origin';
import { passkeyCount, passwordSignInAllowed, sessionGate, type SignInMethod } from './passkey-rule';
import { noteDashboardSignIn } from './signins';
import { isLocale, localeKey } from './i18n';
import { viaTunnel } from './hosted';
import { isPrivate } from './ip-private';
import { firstStart } from './setup-state';
import { accountFailures, accountPaused, MAX_FAILS_ACCOUNT } from './login-limit';

export const COOKIE = 'cordon_session';
const MAX_FAILS = 5;
const FAIL_WINDOW_MS = 15 * 60000;

const SEEN_EVERY_MS = 5 * 60000;

/** Someone signed in. enrol: the role allows only passkeys and this person has none yet – this session may create one and
 *  nothing else; viaPasskey: the session was opened with a passkey */
export interface SessionUser extends User { enrol: boolean; viaPasskey: boolean }
export type { User };

// ── Passwords ─────────────────────────────────────────────────
// hashing and rules live in lib/password-rules.ts (pure); re-exported so existing imports keep working
export { hashPassword, verifyPassword, passwordProblem, MIN_PASSWORD };
// same computing time even if the email is unknown
const DUMMY = hashPassword(crypto.randomBytes(16).toString('hex'));

/** Creates the initial account on first start (password must be changed after signing in).
 *  There is no default password: setup.sh generates a random one – a known default would let whoever
 *  reaches the sign-in page first take the account. */
const WEAK_INITIAL = new Set(['123456', '12345678', 'password', 'changeme', 'admin']);
export function seedAdmin() {
  if (checkDemoConflict(db())) return;
  const n = get<{ n: number }>('SELECT COUNT(*) AS n FROM users')!.n;
  if (n > 0) return;
  // a new installation: optional parts off, the setup assistant opens (before anything runs in the background)
  if (firstStart(db())) console.log('[setup] new installation – optional features are off, the setup assistant is open');
  const email = (process.env.ADMIN_EMAIL || '').trim().toLowerCase();
  const pw = process.env.ADMIN_INITIAL_PASSWORD || '';
  if (!emailOk(email) || pw.length < MIN_PASSWORD || WEAK_INITIAL.has(pw)) {
    console.error(`[auth] NO initial account created: set ADMIN_EMAIL and a random ADMIN_INITIAL_PASSWORD (at least ${MIN_PASSWORD} characters) in monitor/.env – monitor/setup.sh generates one`);
    return;
  }
  const now = Date.now();
  run('INSERT INTO users(email, pw_hash, must_change, created_at, updated_at, role_id) VALUES (?,?,1,?,?,?)', email, hashPassword(pw), now, now, ROLE_ADMIN);
  // language chosen in setup.sh
  const lang = process.env.LANG_UI, id = get<{ id: number }>('SELECT id FROM users WHERE email = ?', email)!.id;
  if (isLocale(lang) && setting(localeKey(id)) === null) setSetting(localeKey(id), lang);
  console.log(`[auth] initial account ${email} created – password must be changed after the first sign-in`);
}

// ── Sign-in ───────────────────────────────────────────────────
// The front door (launch.mjs) passes the real client address as x-cordon-client-ip; Next.js itself only listens on
// 127.0.0.1, so the header cannot come from outside. Limits within 15 minutes: 5 failures per email address from the
// same client address and 10 per client address. Counting per email alone would let anyone on the LAN lock an
// operator out (5 wrong guesses → even the correct password is refused). The overall count only slows failing attempts down (failureDelay) – it never blocks
// correct credentials, otherwise anyone on the LAN could lock every operator out.
// Per account across all addresses (lib/login-limit.ts): 20 failures pause password sign-in for that account, so
// rotating addresses no longer gives unbounded guesses. The pause never applies from the address of the account's
// last successful sign-in, and passkey sign-in only counts per address – the person keeps a way in.
const MAX_FAILS_IP = 10;
const MAX_FAILS_TOTAL = 30;
export async function clientIp(): Promise<string> {
  const ip = (await headers()).get('x-cordon-client-ip') ?? '';
  return /^[0-9a-fA-F:.]{2,45}$/.test(ip) ? ip : '-';
}
/** The dashboard's own domain when the request came through nginx (Settings › Access), else null. Set by launch.mjs like the
 *  client address; a header of that name from outside is dropped. */
export async function requestVia(): Promise<string | null> {
  const v = (await headers()).get('x-cordon-via') ?? '';
  return /^[a-z0-9.-]{3,253}$/.test(v) ? v : null;
}
/** email = null: per-address limit only (passkeys – nothing to guess per account) */
export function tooManyFailures(email: string | null, ip = '-'): boolean {
  const since = Date.now() - FAIL_WINDOW_MS;
  const e = email === null ? { n: 0 } : get<{ n: number }>('SELECT COUNT(*) AS n FROM login_failures WHERE ts > ? AND email = ? AND ip = ?', since, email.trim().toLowerCase(), ip)!;
  const i = ip === '-' ? { n: 0 } : get<{ n: number }>('SELECT COUNT(*) AS n FROM login_failures WHERE ts > ? AND ip = ?', since, ip)!;
  // through a tunnel everybody has the same address: there only the limits per account count
  return e.n >= MAX_FAILS || (i.n >= MAX_FAILS_IP && !(viaTunnel() && isPrivate(ip))) || (email !== null && accountPaused(db(), email, ip));
}
/** After a failed password sign-in: true once, when this failure paused the account (for the audit log) */
export function accountJustPaused(email: string): boolean {
  return accountFailures(db(), email) === MAX_FAILS_ACCOUNT;
}
/** Many failures overall: answer failing attempts a little later (does not affect correct sign-ins) */
export async function failureDelay() {
  const t = get<{ n: number }>('SELECT COUNT(*) AS n FROM login_failures WHERE ts > ?', Date.now() - FAIL_WINDOW_MS)!;
  if (t.n >= MAX_FAILS_TOTAL) await new Promise((r) => setTimeout(r, 1500));
}
export function recordFailure(email: string, ip = '-') {
  run('INSERT INTO login_failures(ts, ip, email) VALUES (?,?,?)', Date.now(), ip, failureKey(email));
}

/** The person with current role and permissions; null when unknown or blocked */
export function userById(id: number): User | null {
  // demo data and real data never mix: on a conflict (lib/demo-guard.ts) nobody is signed in
  if (checkDemoConflict(db())) return null;
  return loadUser(db(), id);
}

/** A blocked person gets the same answer as a wrong password (and counts as a failure). 'disabled' = right password
 *  of a disabled account, 'passkey' = right password, but the role allows only passkeys (lib/passkey-rule.ts): both
 *  refusals are already in the audit log, so the caller writes no 'Sign-in failed' row. To the client all look alike. */
export function checkCredentials(email: string, pw: string, ip = '-'): User | 'disabled' | 'passkey' | null {
  const u = get<{ id: number; email: string; pw_hash: string; disabled_at: number | null }>(
    'SELECT id, email, pw_hash, disabled_at FROM users WHERE email = ?', email.trim().toLowerCase());
  // a non-scrypt hash (pending reset: 'disabled$') still costs one scrypt run, so it is not observable by timing
  const ok = verifyPassword(pw, u && u.pw_hash.startsWith('scrypt$') ? u.pw_hash : DUMMY) && !!u;
  const user = ok ? userById(u!.id) : null;
  if (!user) {
    recordFailure(email, ip);
    if (ok && u!.disabled_at !== null) {
      audit(u!.email, 'Sign-in refused (disabled)', ip === '-' ? null : ip, null, false);
      return 'disabled';
    }
    return null;
  }
  if (!passwordSignInAllowed(db(), user.id)) {
    recordFailure(email, ip);
    // worth a look: someone knows this person's password
    audit(user.email, 'Sign-in refused (passkey required)', ip === '-' ? null : ip, null, false, 'right password without passkey');
    return 'passkey';
  }
  return user;
}

export async function createSession(userId: number, userAgent: string | null, ip: string, method: SignInMethod) {
  const via = await requestVia();
  // under its own domain the dashboard opens with a passkey and nothing else
  if (via && method !== 'passkey') throw new Error('this address needs a passkey');
  const token = crypto.randomBytes(32).toString('base64url');
  const id = sessionIdOf(token);
  const now = Date.now();
  const addr = ip === '-' ? null : ip;
  run('INSERT INTO sessions(id, user_id, created_at, expires_at, agent, ip, last_seen, method, via) VALUES (?,?,?,?,?,?,?,?,?)',
    id, userId, now, now + SESSION_MS, userAgent ? userAgent.slice(0, 200) : null, addr, now, method, via);
  run('UPDATE users SET last_login_at = ?, last_login_ip = ? WHERE id = ?', now, addr, userId);
  noteDashboardSignIn(addr);
  (await cookies()).set(COOKIE, token, sessionCookieOptions(process.env.COOKIE_SECURE === '1' || via !== null));
}

export async function destroySession() {
  const c = await cookies();
  const t = c.get(COOKIE)?.value;
  if (t) run('DELETE FROM sessions WHERE id = ?', sessionIdOf(t));
  c.delete(COOKIE);
}

/** Current user or null (also null when blocked). Sessions end 12 h after sign-in – the cookie has the same lifetime
 *  and is not renewed, so extending the session in the database only kept stolen cookies alive (no sliding expiry).
 *  last_seen is only for the session list; written at most every 5 minutes. A role with "only with a passkey" is checked
 *  here on every request, so the rule also applies to sessions that were already open. */
export async function currentUser(): Promise<SessionUser | null> {
  const t = (await cookies()).get(COOKIE)?.value;
  if (!t) return null;
  const id = sessionIdOf(t);
  const now = Date.now();
  const s = get<{ user_id: number; expires_at: number; last_seen: number | null; method: string | null; via: string | null }>(
    'SELECT user_id, expires_at, last_seen, method, via FROM sessions WHERE id = ?', id);
  if (!s || s.expires_at < now) return null;
  // a session belongs to the way it was opened: a cookie taken from one address opens nothing under the other
  const via = await requestVia();
  if (s.via !== via || (via && s.method !== 'passkey')) return null;
  const u = userById(s.user_id);
  if (!u) return null;
  const gate = u.passkeyOnly && !via ? sessionGate({ rule: true, passkeys: passkeyCount(db(), u.id), method: s.method }) : 'ok';
  if (gate === 'ended') return null;
  if (s.last_seen === null || s.last_seen < now - SEEN_EVERY_MS) run('UPDATE sessions SET last_seen = ? WHERE id = ?', now, id);
  return { ...u, enrol: gate === 'enrol', viaPasskey: s.method === 'passkey' };
}

/** For pages: redirect to sign-in when not signed in */
export async function requireUser(): Promise<SessionUser> {
  const u = await currentUser();
  if (!u) redirect('/login');
  return u;
}

/** For dashboard pages: every page.tsx calls this itself. The (dash) layout is skipped when the browser navigates
 *  between pages (Next.js only renders the changed segment), so a check in the layout alone does not protect pages.
 *  null = initial password not changed yet, or a passkey is still to be created (the layout shows the dialog for it,
 *  pages show nothing). */
export async function pageUser(): Promise<SessionUser | null> {
  const u = await requireUser();
  return u.must_change || u.enrol ? null : u;
}

export { originOk };

/** originOk for the request headers */
export function sameOrigin(h: Headers, read = false): boolean {
  return originOk(h.get('origin'), h.get('host'), h.get('sec-fetch-site'), read);
}

/** 403 (and an audit entry) when the role lacks the permission, else null. For routes whose need depends on the
 *  request body (/api/control); everything else passes `need` to apiUser. */
export async function requirePermission(u: User, need: Permission): Promise<Response | null> {
  if (can(u.perms, need)) return null;
  audit(u.email, `Action refused (${need})`, null, null, false, 'role');
  return refusal('err.api.notAllowed', 403);
}

/** { error } in the language of the person asking (session setting, else Accept-Language). Imported on demand:
 *  lib/i18n/server.ts itself imports this module. */
async function refusal(key: 'err.api.notAllowed' | 'err.api.origin' | 'err.api.signIn' | 'err.api.setPassword' | 'err.api.createPasskey' | 'demo.blocked', status: number): Promise<Response> {
  const { getT } = await import('./i18n/server');
  return Response.json({ error: (await getT()).t(key) }, { status });
}

/** Steps still open before a session may do anything else: the first own password, then (role with "only with a passkey")
 *  the first passkey. allowMustChange: the few routes that work before both (sign out, own password, language,
 *  appearance); allowEnrol: creating the passkey itself. */
function openStep(u: SessionUser, opts: { allowMustChange?: boolean; allowEnrol?: boolean }): Promise<Response> | null {
  if (opts.allowMustChange) return null;
  if (u.must_change) return refusal('err.api.setPassword', 403);
  if (u.enrol && !opts.allowEnrol) return refusal('err.api.createPasskey', 403);
  return null;
}

/** For APIs: signed in, same origin, no open step (openStep) and the permission `need`
 *  (null = only signed in, e.g. the own account). `need` is required so every route decides.
 *  `read: true` only in GET handlers (lib/origin.ts: reads over plain HTTP carry no Origin). */
export async function apiUser(opts: { need: Permission | null; allowMustChange?: boolean; allowEnrol?: boolean; read?: true }): Promise<SessionUser | Response> {
  const h = await headers();
  if (!sameOrigin(h, opts.read === true)) return refusal('err.api.origin', 403);
  const u = await currentUser();
  if (!u) return refusal('err.api.signIn', 401);
  const open = openStep(u, opts);
  if (open) return open;
  if (opts.need !== null) return (await requirePermission(u, opts.need)) ?? u;
  return u;
}

/** After the request body was read: the same checks as apiUser once more, on the session and the person as they are
 *  now. apiUser answers when the headers arrive; the body can follow up to two minutes later (launch.mjs), and a person
 *  locked, signed out or given a smaller role meanwhile must not finish the request on that earlier answer.
 *  Returns the current person (use it from here on) or the refusal. */
export async function stillAllowed(u: User, opts: { need: Permission | null; allowMustChange?: boolean; allowEnrol?: boolean; demoOk?: boolean }): Promise<SessionUser | Response> {
  // demo mode: every route that changes something passes here after reading its body – refused, except the person's own
  // language and appearance, and the site check of the new-site wizard, which writes nothing (demoOk). The public
  // link routes (invite, reset) refuse in lib/link-pages.ts.
  if (demoRefuses(opts)) return refusal('demo.blocked', 403);
  const now = await currentUser();
  if (!now || now.id !== u.id) return refusal('err.api.signIn', 401);
  const open = openStep(now, opts);
  if (open) return open;
  if (opts.need !== null) return (await requirePermission(now, opts.need)) ?? now;
  return now;
}

/** Sets the person's own password and invalidates their open reset links (lib/tokens.ts setUserPassword) */
export function setPassword(userId: number, pw: string) {
  setUserPassword(db(), userId, pw);
}

/** Full id of the session this request uses (SHA-256 of the cookie; '' cookie when there is none) */
export async function currentSessionId(): Promise<string> {
  return sessionIdOf((await cookies()).get(COOKIE)?.value ?? '');
}

/** Password re-check for sensitive actions; after 10 wrong entries in 15 minutes it refuses for a while,
 *  so a stolen session cannot be used to guess the password. */
const MAX_STEPUP_FAILS = 10;
export function passwordOk(userId: number, pw: string): boolean {
  // a key no sign-in attempt can write (lib/auth-db.ts stepUpFailKey): with 'step-up:<id>', anonymous sign-ins with
  // that text as email counted here and refused the person's correct password
  const key = stepUpFailKey(userId);
  const fails = get<{ n: number }>('SELECT COUNT(*) AS n FROM login_failures WHERE ts > ? AND email = ?', Date.now() - FAIL_WINDOW_MS, key)!.n;
  if (fails >= MAX_STEPUP_FAILS) return false;
  // a locked person's password no longer confirms anything (a request opened before the lock must not finish)
  const u = get<{ pw_hash: string }>('SELECT pw_hash FROM users WHERE id = ? AND disabled_at IS NULL', userId);
  const ok = !!u && typeof pw === 'string' && pw.length <= 200 && verifyPassword(pw, u.pw_hash);
  // not through recordFailure: it lower-cases, which would put the key back within reach of sign-in input
  if (!ok) run('INSERT INTO login_failures(ts, ip, email) VALUES (?,?,?)', Date.now(), '-', key);
  return ok;
}
