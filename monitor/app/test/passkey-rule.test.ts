// "Sign in only with a passkey" per role: when it can be switched on, what it does to sessions and to the password
// sign-in, that nobody can lock themselves out, and that a reset leaves a way in.
import { afterEach, beforeEach, test } from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { migrate, ROLE_ADMIN, ROLE_VIEWER } from '../lib/schema.ts';
import { SCHEMA } from '../lib/db.ts';
import { loadUser } from '../lib/auth-db.ts';
import { AdminRuleError } from '../lib/admin-rules.ts';
import { listRoles, RoleError } from '../lib/roles.ts';
import { setRole } from '../lib/users-admin.ts';
import { createReset, redeemReset } from '../lib/tokens.ts';
import { addPasskey, anyPasskeyRule, passwordSignInAllowed, removePasskey, sessionGate, setPasskeyRule } from '../lib/passkey-rule.ts';

let d: DatabaseSync, anna: number, ben: number, vera: number;
const person = (email: string, role: number, disabled = false) => Number(d.prepare('INSERT INTO users(email, pw_hash, must_change, created_at, updated_at, role_id, disabled_at) VALUES (?,?,0,1,1,?,?)')
  .run(email, 'scrypt$x', role, disabled ? 1 : null).lastInsertRowid);
const passkey = (user: number, id = `k${user}`) => d.prepare("INSERT INTO passkeys(id, user_id, public_key, counter, name, created_at) VALUES (?,?,x'00',0,'P',1)").run(id, user);
const session = (user: number, id: string, method: string | null) => d.prepare('INSERT INTO sessions(id, user_id, created_at, expires_at, method) VALUES (?,?,1,9e15,?)').run(id, user, method);
const sessions = () => (d.prepare('SELECT id FROM sessions ORDER BY id').all() as { id: string }[]).map((s) => s.id);
const code = (c: string) => (e: unknown) => (e instanceof RoleError || e instanceof AdminRuleError) && e.code === c;
const on = { on: true, available: true, viaPasskey: true };

beforeEach(() => {
  d = new DatabaseSync(':memory:'); d.exec('PRAGMA foreign_keys = ON'); d.exec(SCHEMA); migrate(d);
  anna = person('anna@example.com', ROLE_ADMIN); ben = person('ben@example.com', ROLE_ADMIN); vera = person('vera@example.com', ROLE_VIEWER);
});
afterEach(() => d.close());

test('gate of a session: password sessions end once a passkey exists, without one only enrolment is left', () => {
  assert.equal(sessionGate({ rule: false, passkeys: 0, method: null }), 'ok');
  assert.equal(sessionGate({ rule: false, passkeys: 2, method: 'password' }), 'ok');
  assert.equal(sessionGate({ rule: true, passkeys: 1, method: 'passkey' }), 'ok');
  assert.equal(sessionGate({ rule: true, passkeys: 0, method: 'password' }), 'enrol');
  assert.equal(sessionGate({ rule: true, passkeys: 1, method: 'password' }), 'ended');
  assert.equal(sessionGate({ rule: true, passkeys: 1, method: null }), 'ended');   // a session from before the update
  // a passkey session whose passkeys an admin removed meanwhile: a new one is needed
  assert.equal(sessionGate({ rule: true, passkeys: 0, method: 'passkey' }), 'enrol');
});

test('switching on: only over HTTPS, only when every active person of the role has a passkey', () => {
  passkey(anna);
  assert.throws(() => setPasskeyRule(d, anna, ROLE_ADMIN, { ...on, available: false }), code('passkey_unavailable'));
  assert.throws(() => setPasskeyRule(d, anna, ROLE_ADMIN, on), (e: unknown) => e instanceof RoleError && e.code === 'passkey_missing' && /ben@example\.com/.test(e.message) && !/anna/.test(e.message));
  assert.deepEqual(listRoles(d).find((r) => r.id === ROLE_ADMIN)!.withoutPasskey, ['ben@example.com']);
  d.prepare('UPDATE users SET disabled_at = 1 WHERE id = ?').run(ben);          // a disabled person does not count
  setPasskeyRule(d, anna, ROLE_ADMIN, on);
  const r = listRoles(d).find((x) => x.id === ROLE_ADMIN)!;
  assert.equal(r.passkeyOnly, true); assert.deepEqual(r.withoutPasskey, []);
  assert.equal(anyPasskeyRule(d), true);
  assert.equal(loadUser(d, anna)!.passkeyOnly, true);
  assert.equal(loadUser(d, vera)!.passkeyOnly, false);
});

test('switching on for the own role needs a session that was opened with a passkey – proof that it works', () => {
  passkey(anna); passkey(ben);
  assert.throws(() => setPasskeyRule(d, anna, ROLE_ADMIN, { ...on, viaPasskey: false }), code('passkey_session'));
  passkey(vera);
  setPasskeyRule(d, anna, ROLE_VIEWER, { ...on, viaPasskey: false });           // another role: not needed
  assert.equal(anyPasskeyRule(d), true);
});

test('switching on ends the password sessions of the role, and only those', () => {
  passkey(anna); passkey(ben);
  session(anna, 'a-key', 'passkey'); session(anna, 'a-pw', 'password'); session(ben, 'b-old', null); session(vera, 'v-pw', 'password');
  setPasskeyRule(d, anna, ROLE_ADMIN, on);
  assert.deepEqual(sessions(), ['a-key', 'v-pw']);
});

test('only an active admin may switch; an unknown role is refused; off needs nothing', () => {
  assert.throws(() => setPasskeyRule(d, vera, ROLE_VIEWER, on), code('not_admin'));
  assert.throws(() => setPasskeyRule(d, anna, 99, on), code('not_found'));
  passkey(anna); passkey(ben); setPasskeyRule(d, anna, ROLE_ADMIN, on);
  setPasskeyRule(d, anna, ROLE_ADMIN, { on: false, available: false, viaPasskey: false });
  assert.equal(anyPasskeyRule(d), false);
});

test('password sign-in: refused with the rule and a passkey, allowed without one (to create it)', () => {
  passkey(anna); passkey(ben);
  assert.equal(passwordSignInAllowed(d, anna), true);
  setPasskeyRule(d, anna, ROLE_ADMIN, on);
  assert.equal(passwordSignInAllowed(d, anna), false);
  const neu = person('neu@example.com', ROLE_ADMIN);
  assert.equal(passwordSignInAllowed(d, neu), true);
  assert.equal(passwordSignInAllowed(d, vera), true);
});

test('the last passkey stays while the rule applies', () => {
  passkey(anna, 'a1'); passkey(anna, 'a2'); passkey(ben);
  setPasskeyRule(d, anna, ROLE_ADMIN, on);
  assert.equal(removePasskey(d, anna, 'nope'), 'not_found');
  assert.equal(removePasskey(d, anna, `k${ben}`), 'not_found');                  // someone else's
  assert.equal(removePasskey(d, anna, 'a1'), 'removed');
  assert.equal(removePasskey(d, anna, 'a2'), 'last');
  setPasskeyRule(d, anna, ROLE_ADMIN, { on: false, available: true, viaPasskey: true });
  assert.equal(removePasskey(d, anna, 'a2'), 'removed');
});

test('reset by an admin (lost device): with the rule the old passkeys go too, otherwise they stay', () => {
  passkey(anna); passkey(ben); passkey(vera);
  createReset(d, { actorId: anna, userId: vera });
  const count = (u: number) => (d.prepare('SELECT COUNT(*) AS n FROM passkeys WHERE user_id = ?').get(u) as { n: number }).n;
  assert.equal(count(vera), 1);
  setPasskeyRule(d, anna, ROLE_ADMIN, on);
  const { token } = createReset(d, { actorId: anna, userId: ben });
  assert.equal(count(ben), 0);
  redeemReset(d, token, 'Ein-langes-Passwort-2026');
  assert.equal(passwordSignInAllowed(d, ben), true, 'the new password opens the way to a new passkey');
  assert.equal(count(anna), 1);
});

// vera joined after the rule was switched on, so there is no passkey yet
const ruled = () => d.prepare('UPDATE roles SET passkey_only = 1 WHERE id = ?').run(ROLE_VIEWER);

test('first passkey: whoever comes second with only the password gets nothing', () => {
  ruled();
  session(vera, 'owner', 'password'); session(vera, 'thief', 'password');
  const k = (id: string) => ({ id, userId: vera, publicKey: new Uint8Array(1), counter: 0, transports: null, name: id });
  addPasskey(d, k('first'), 'owner');
  // both requests had been let through before the first key was stored
  assert.throws(() => addPasskey(d, k('second'), 'thief'), /passkey/);
  assert.throws(() => addPasskey(d, k('second'), 'gone'), /passkey/);
  assert.deepEqual(d.prepare('SELECT id FROM passkeys WHERE user_id = ?').all(vera).map((r) => r.id), ['first']);
  addPasskey(d, k('spare'), 'owner');                                          // the owner's session counts as opened with a passkey
});

test('moved into a role with the rule: password sessions end for good, passkey sessions stay', () => {
  ruled();
  passkey(ben); session(ben, 'pw', 'password'); session(ben, 'old', null); session(ben, 'pk', 'passkey');
  setRole(d, anna, ben, ROLE_VIEWER);
  assert.deepEqual(sessions(), ['pk']);
});
