// The session cookie must survive opening the dashboard from a link, a home-screen icon or another app.
// SameSite=Strict withholds it on such navigations (Safari keeps the cross-site state even across reloads), so the
// person lands on the sign-in page with a valid session. Lax sends it on top-level GET navigations only; changes
// stay protected by the Origin check (originOk) on every POST/DELETE, which does not rely on the cookie.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { sessionCookieOptions, SESSION_MS } from '../lib/auth-db.ts';

test('session cookie: Lax, httpOnly, whole site, lifetime of the session', () => {
  const o = sessionCookieOptions(false);
  assert.equal(o.sameSite, 'lax');
  assert.equal(o.httpOnly, true);
  assert.equal(o.path, '/');
  assert.equal(o.maxAge, SESSION_MS / 1000);
  assert.equal(o.secure, false);
  assert.equal(sessionCookieOptions(true).secure, true);
});
