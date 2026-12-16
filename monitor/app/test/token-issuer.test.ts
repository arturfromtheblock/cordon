// Invitation and reset links depend on the admin who created them. Before, a link stayed redeemable for 24 h after
// that admin was demoted, locked or removed – a way back in (a new admin account, or another person's password).
// Now demoting, locking or removing an admin withdraws the open links they created, and redeeming checks that the
// creator is still an active admin (covers links from before the update and any race).
import { test, beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { migrate, ROLE_ADMIN, ROLE_OPERATOR, ROLE_VIEWER } from '../lib/schema.ts';
import { SCHEMA } from '../lib/db.ts';
import { hashPassword } from '../lib/password-rules.ts';
import { createInvite, createReset, peekToken, redeemInvite, redeemReset, TokenError } from '../lib/tokens.ts';
import { disableUser, enableUser, listInvites, removeUser, setRole } from '../lib/users-admin.ts';

const PW = 'correct horse battery';
let d: DatabaseSync;
beforeEach(() => {
  d = new DatabaseSync(':memory:');
  d.exec('PRAGMA foreign_keys = ON');
  d.exec(SCHEMA);
  migrate(d);
});
afterEach(() => d.close());

function addUser(email: string, role: number): number {
  const now = Date.now();
  return Number(d.prepare('INSERT INTO users(email, pw_hash, must_change, created_at, updated_at, role_id) VALUES (?,?,0,?,?,?)')
    .run(email, hashPassword(PW), now, now, role).lastInsertRowid);
}
const invalid = (e: unknown) => e instanceof TokenError && e.code === 'invalid';

/** Admin A issues an admin invitation and a reset for C; admin B issues one invitation of its own */
function scene() {
  const a = addUser('Rogue@Example.com', ROLE_ADMIN);
  const b = addUser('boss@example.com', ROLE_ADMIN);
  const c = addUser('carol@example.com', ROLE_ADMIN);
  const inv = createInvite(d, { actorId: a, email: 'alt@example.com', roleId: ROLE_ADMIN }).token;
  const rst = createReset(d, { actorId: a, userId: c }).token;
  const own = createInvite(d, { actorId: b, email: 'new@example.com', roleId: ROLE_VIEWER }).token;
  return { a, b, c, inv, rst, own };
}
function assertGone(s: ReturnType<typeof scene>) {
  assert.equal(peekToken(d, 'invite', s.inv), null);
  assert.equal(peekToken(d, 'reset', s.rst), null);
  assert.throws(() => redeemInvite(d, s.inv, PW), invalid);
  assert.throws(() => redeemReset(d, s.rst, PW), invalid);
  assert.equal((d.prepare("SELECT COUNT(*) AS n FROM users WHERE email = 'alt@example.com'").get() as { n: number }).n, 0);
  // the other admin's link is untouched
  assert.ok(peekToken(d, 'invite', s.own));
  assert.deepEqual(listInvites(d).map((i) => i.email), ['new@example.com']);
}

test('the issuer is stored as the actor\'s own address', () => {
  scene();
  assert.deepEqual(d.prepare("SELECT DISTINCT created_by FROM user_tokens WHERE email != 'new@example.com'").all().map((r) => r.created_by), ['Rogue@Example.com']);
});

test('demoting the issuer withdraws their open links', () => {
  const s = scene();
  setRole(d, s.b, s.a, ROLE_VIEWER);
  assertGone(s);
  // promoted again: the links stay gone
  setRole(d, s.b, s.a, ROLE_ADMIN);
  assert.equal(peekToken(d, 'invite', s.inv), null);
});

test('locking the issuer withdraws their open links', () => {
  const s = scene();
  disableUser(d, s.b, s.a);
  assertGone(s);
  enableUser(d, s.b, s.a);
  assert.equal(peekToken(d, 'reset', s.rst), null);
});

test('removing the issuer withdraws their open links', () => {
  const s = scene();
  removeUser(d, s.b, s.a);
  assertGone(s);
});

test('a role change that keeps the issuer an admin, or of a non-admin, withdraws nothing', () => {
  const s = scene();
  setRole(d, s.b, s.a, ROLE_ADMIN);
  const v = addUser('viewer@example.com', ROLE_VIEWER);
  setRole(d, s.b, v, ROLE_OPERATOR);
  assert.ok(peekToken(d, 'invite', s.inv));
  assert.ok(peekToken(d, 'reset', s.rst));
});

test('redeeming checks the issuer is still an active admin (rows left by an older version or a race)', () => {
  for (const change of [
    (a: number) => d.prepare('UPDATE users SET role_id = ? WHERE id = ?').run(ROLE_VIEWER, a),
    (a: number) => d.prepare('UPDATE users SET disabled_at = 1 WHERE id = ?').run(a),
    (a: number) => d.prepare('DELETE FROM users WHERE id = ?').run(a),
  ]) {
    d.exec('DELETE FROM user_tokens; DELETE FROM users;');
    const s = scene();
    change(s.a);
    assert.equal(peekToken(d, 'invite', s.inv), null);
    assert.equal(peekToken(d, 'reset', s.rst), null);
    assert.throws(() => redeemInvite(d, s.inv, PW), invalid);
    assert.throws(() => redeemReset(d, s.rst, PW), invalid);
    assert.ok(peekToken(d, 'invite', s.own));
  }
  // an issuer that is still an active admin: both links work
  d.exec('DELETE FROM user_tokens; DELETE FROM users;');
  const s = scene();
  assert.ok(redeemInvite(d, s.inv, PW).userId > 0);
  assert.equal(redeemReset(d, s.rst, PW).userId, s.c);
});
