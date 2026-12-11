import { test, beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { migrate, ROLE_ADMIN, ROLE_VIEWER } from '../lib/schema.ts';
import { SCHEMA } from '../lib/db.ts';
import { hashPassword, verifyPassword } from '../lib/password-rules.ts';
import {
  createInvite, createReset, peekToken, redeemInvite, redeemReset, revokeInvite, revokeResets, setUserPassword, TokenError,
} from '../lib/tokens.ts';
import { AdminRuleError } from '../lib/admin-rules.ts';

const H24 = 24 * 3600000;
const PW = 'correct horse battery';
const sha = (t: string) => crypto.createHash('sha256').update(t).digest('hex');

let d: DatabaseSync;
let admin: number | null = null;
beforeEach(() => {
  admin = null;
  d = new DatabaseSync(':memory:');
  d.exec('PRAGMA foreign_keys = ON');
  d.exec(SCHEMA);
  migrate(d);
});
afterEach(() => d.close());

const count = (table: string) => (d.prepare(`SELECT COUNT(*) AS n FROM ${table}`).get() as { n: number }).n;
function addUser(email: string, pw = PW, disabled = false): number {
  const now = Date.now();
  const r = d.prepare('INSERT INTO users(email, pw_hash, must_change, created_at, updated_at, role_id, disabled_at) VALUES (?,?,0,?,?,?,?)')
    .run(email, hashPassword(pw), now, now, ROLE_VIEWER, disabled ? now : null);
  return Number(r.lastInsertRowid);
}
function addSession(userId: number) {
  const now = Date.now();
  d.prepare('INSERT INTO sessions(id, user_id, created_at, expires_at) VALUES (?,?,?,?)').run(crypto.randomUUID(), userId, now, now + H24);
}
const invalid = (e: unknown) => e instanceof TokenError && e.code === 'invalid';
const rule = (code: string) => (e: unknown) => e instanceof AdminRuleError && e.code === code;
/** The acting admin for resets, created on first use (tests that count users never call it) */
function adminId(): number {
  if (admin === null) {
    const now = Date.now();
    admin = Number(d.prepare('INSERT INTO users(email, pw_hash, must_change, created_at, updated_at, role_id) VALUES (?,?,0,?,?,?)')
      .run('admin@example.com', 'scrypt$x', now, now, ROLE_ADMIN).lastInsertRowid);
  }
  return admin;
}

test('invite stores only the SHA-256 and expires after 24 h', () => {
  const now = 1_000_000;
  const { token, expiresAt } = createInvite(d, { actorId: adminId(), email: 'new@example.com', roleId: ROLE_VIEWER, by: 'admin@example.com' }, now);
  assert.equal(expiresAt, now + H24);
  assert.match(token, /^[A-Za-z0-9_-]{43}$/);
  const row = d.prepare('SELECT * FROM user_tokens').get() as { id: string; kind: string; email: string; role_id: number };
  assert.notEqual(row.id, token);
  assert.equal(row.id, sha(token));
  assert.equal(row.kind, 'invite');
  assert.equal(row.role_id, ROLE_VIEWER);
});

test('invite email is trimmed and lower-cased; bad format is rejected', () => {
  createInvite(d, { actorId: adminId(), email: '  New@Example.COM ', roleId: ROLE_VIEWER, by: 'a' });
  assert.equal((d.prepare('SELECT email FROM user_tokens').get() as { email: string }).email, 'new@example.com');
  assert.throws(() => createInvite(d, { actorId: adminId(), email: 'not-an-email', roleId: ROLE_VIEWER, by: 'a' }), (e) => e instanceof TokenError && e.code === 'email');
  for (const email of ['Name <x@example.com>', 'a,b@example.com', '"q"@example.com', 'a@b@example.com']) {
    assert.throws(() => createInvite(d, { actorId: adminId(), email, roleId: ROLE_VIEWER, by: 'a' }), (e) => e instanceof TokenError && e.code === 'email', email);
  }
  assert.equal(count('user_tokens'), 1);
});

test('invite: existing user -> exists, unknown role -> role, admin role allowed', () => {
  addUser('taken@example.com');
  assert.throws(() => createInvite(d, { actorId: adminId(), email: 'TAKEN@example.com', roleId: ROLE_VIEWER, by: 'a' }), (e) => e instanceof TokenError && e.code === 'exists');
  assert.throws(() => createInvite(d, { actorId: adminId(), email: 'x@example.com', roleId: 9999, by: 'a' }), (e) => e instanceof TokenError && e.code === 'role');
  assert.doesNotThrow(() => createInvite(d, { actorId: adminId(), email: 'adm@example.com', roleId: ROLE_ADMIN, by: 'a' }));
});

test('peek shows email and role of a valid token, null otherwise', () => {
  const now = 5000;
  const { token } = createInvite(d, { actorId: adminId(), email: 'p@example.com', roleId: ROLE_VIEWER, by: 'a' }, now);
  assert.deepEqual(peekToken(d, 'invite', token, now + 1), { email: 'p@example.com', role: 'Viewer' });
  assert.equal(peekToken(d, 'reset', token, now + 1), null);
  assert.equal(peekToken(d, 'invite', 'nope', now + 1), null);
  assert.equal(peekToken(d, 'invite', token, now + H24 + 1), null);
});

test('redeemInvite creates the user with role and must_change = 0, token becomes used', () => {
  const now = 10_000;
  const { token } = createInvite(d, { actorId: adminId(), email: 'in@example.com', roleId: ROLE_VIEWER, by: 'a' }, now);
  const { userId } = redeemInvite(d, token, PW, now + 5);
  const u = d.prepare('SELECT email, role_id, must_change, pw_hash FROM users WHERE id = ?').get(userId) as { email: string; role_id: number; must_change: number; pw_hash: string };
  assert.equal(u.email, 'in@example.com');
  assert.equal(u.role_id, ROLE_VIEWER);
  assert.equal(u.must_change, 0);
  assert.ok(verifyPassword(PW, u.pw_hash));
  assert.equal((d.prepare('SELECT used_at FROM user_tokens WHERE id = ?').get(sha(token)) as { used_at: number }).used_at, now + 5);
  assert.equal(peekToken(d, 'invite', token, now + 6), null);
});

test('expired invite (24 h + 1 ms) is invalid', () => {
  const now = 10_000;
  const { token } = createInvite(d, { actorId: adminId(), email: 'e@example.com', roleId: ROLE_VIEWER, by: 'a' }, now);
  assert.throws(() => redeemInvite(d, token, PW, now + H24 + 1), invalid);
  assert.equal(count('users'), 1); // only the acting admin
});

test('second redeem with the same token is invalid and creates no user', () => {
  const { token } = createInvite(d, { actorId: adminId(), email: 'once@example.com', roleId: ROLE_VIEWER, by: 'a' });
  redeemInvite(d, token, PW);
  const before = count('users');
  assert.throws(() => redeemInvite(d, token, PW), invalid);
  assert.equal(count('users'), before);
});

test('unknown token and wrong kind are invalid', () => {
  assert.throws(() => redeemInvite(d, 'unknown', PW), invalid);
  const id = addUser('r@example.com');
  const { token } = createReset(d, { actorId: adminId(), userId: id, by: 'a' });
  assert.throws(() => redeemInvite(d, token, PW), invalid);
  const inv = createInvite(d, { actorId: adminId(), email: 'i@example.com', roleId: ROLE_VIEWER, by: 'a' });
  assert.throws(() => redeemReset(d, inv.token, PW), invalid);
});

test('a new invite for the same email invalidates the first', () => {
  const a = createInvite(d, { actorId: adminId(), email: 'dup@example.com', roleId: ROLE_VIEWER, by: 'a' });
  const b = createInvite(d, { actorId: adminId(), email: 'DUP@example.com', roleId: ROLE_ADMIN, by: 'a' });
  assert.equal(count('user_tokens'), 1);
  assert.throws(() => redeemInvite(d, a.token, PW), invalid);
  const { userId } = redeemInvite(d, b.token, PW);
  assert.equal((d.prepare('SELECT role_id FROM users WHERE id = ?').get(userId) as { role_id: number }).role_id, ROLE_ADMIN);
});

test('revokeInvite makes the token invalid and reports whether anything was open', () => {
  const { token } = createInvite(d, { actorId: adminId(), email: 'rv@example.com', roleId: ROLE_VIEWER, by: 'a' });
  assert.equal(revokeInvite(d, 'RV@example.com'), true);
  assert.equal(revokeInvite(d, 'rv@example.com'), false);
  assert.throws(() => redeemInvite(d, token, PW), invalid);
});

test('weak password: plain Error with the passwordProblem text, token stays unused', () => {
  const { token } = createInvite(d, { actorId: adminId(), email: 'weak@example.com', roleId: ROLE_VIEWER, by: 'a' });
  assert.throws(() => redeemInvite(d, token, 'short'), (e) => e instanceof Error && !(e instanceof TokenError) && e.message === 'At least 12 characters.');
  assert.throws(() => redeemInvite(d, token, 'weak@example.com'), (e) => e instanceof Error && !(e instanceof TokenError) && /email address/.test(e.message));
  assert.equal(count('users'), 1); // only the acting admin
  assert.equal((d.prepare('SELECT used_at FROM user_tokens').get() as { used_at: number | null }).used_at, null);
  assert.doesNotThrow(() => redeemInvite(d, token, PW));
});

test('createReset disables the old password, ends sessions, forces must_change', () => {
  const id = addUser('u@example.com');
  const other = addUser('o@example.com');
  addSession(id); addSession(id); addSession(other);
  const { token, expiresAt } = createReset(d, { actorId: adminId(), userId: id, by: 'admin@example.com' }, 7000);
  assert.equal(expiresAt, 7000 + H24);
  const u = d.prepare('SELECT pw_hash, must_change FROM users WHERE id = ?').get(id) as { pw_hash: string; must_change: number };
  assert.equal(u.pw_hash, 'disabled$');
  assert.equal(u.must_change, 1);
  assert.equal(verifyPassword(PW, u.pw_hash), false);
  assert.equal(verifyPassword('', u.pw_hash), false);
  assert.equal((d.prepare('SELECT COUNT(*) AS n FROM sessions WHERE user_id = ?').get(id) as { n: number }).n, 0);
  assert.equal((d.prepare('SELECT COUNT(*) AS n FROM sessions WHERE user_id = ?').get(other) as { n: number }).n, 1);
  assert.equal((d.prepare('SELECT id FROM user_tokens').get() as { id: string }).id, sha(token));
});

test('a newer reset replaces the older open one', () => {
  const id = addUser('u@example.com');
  const a = createReset(d, { actorId: adminId(), userId: id, by: 'a' });
  const b = createReset(d, { actorId: adminId(), userId: id, by: 'a' });
  assert.equal(count('user_tokens'), 1);
  assert.throws(() => redeemReset(d, a.token, PW), invalid);
  assert.doesNotThrow(() => redeemReset(d, b.token, PW));
});

test('redeemReset sets the new password, must_change = 0, token single use', () => {
  const id = addUser('u@example.com');
  const { token } = createReset(d, { actorId: adminId(), userId: id, by: 'a' }, 100);
  assert.deepEqual(peekToken(d, 'reset', token, 101), { email: 'u@example.com', role: 'Viewer' });
  const NEW = 'another long passphrase';
  assert.deepEqual(redeemReset(d, token, NEW, 102), { userId: id });
  const u = d.prepare('SELECT pw_hash, must_change FROM users WHERE id = ?').get(id) as { pw_hash: string; must_change: number };
  assert.ok(verifyPassword(NEW, u.pw_hash));
  assert.equal(u.must_change, 0);
  assert.throws(() => redeemReset(d, token, NEW, 103), invalid);
});

test('reset of a disabled user is invalid (also when disabled after the reset was issued)', () => {
  const id = addUser('u@example.com');
  const { token } = createReset(d, { actorId: adminId(), userId: id, by: 'a' });
  d.prepare('UPDATE users SET disabled_at = ? WHERE id = ?').run(Date.now(), id);
  assert.equal(peekToken(d, 'reset', token), null);
  assert.throws(() => redeemReset(d, token, PW), invalid);
  assert.equal((d.prepare('SELECT pw_hash FROM users WHERE id = ?').get(id) as { pw_hash: string }).pw_hash, 'disabled$');
});

test('expired reset is invalid; weak reset password leaves token unused', () => {
  const id = addUser('u@example.com');
  const { token } = createReset(d, { actorId: adminId(), userId: id, by: 'a' }, 1000);
  assert.throws(() => redeemReset(d, token, PW, 1000 + H24 + 1), invalid);
  assert.throws(() => redeemReset(d, token, '111111111111', 1001), (e) => e instanceof Error && !(e instanceof TokenError) && e.message === 'Please choose a less simple password.');
  assert.equal((d.prepare('SELECT used_at FROM user_tokens').get() as { used_at: number | null }).used_at, null);
});

test('createReset for a disabled user is refused (disabled) and changes nothing', () => {
  const id = addUser('u@example.com', PW, true);
  addSession(id);
  assert.throws(() => createReset(d, { actorId: adminId(), userId: id, by: 'a' }), (e) => e instanceof TokenError && e.code === 'disabled');
  const u = d.prepare('SELECT pw_hash, must_change FROM users WHERE id = ?').get(id) as { pw_hash: string; must_change: number };
  assert.ok(verifyPassword(PW, u.pw_hash));
  assert.equal(u.must_change, 0);
  assert.equal(count('user_tokens'), 0);
  assert.equal((d.prepare('SELECT COUNT(*) AS n FROM sessions WHERE user_id = ?').get(id) as { n: number }).n, 1);
});

test('createReset for an unknown user is not_found', () => {
  assert.throws(() => createReset(d, { actorId: adminId(), userId: 424242, by: 'a' }), rule('not_found'));
});

test('createReset on yourself is refused (self) and changes nothing', () => {
  const a = adminId();
  addSession(a);
  assert.throws(() => createReset(d, { actorId: a, userId: a, by: 'admin@example.com' }), rule('self'));
  assert.equal((d.prepare('SELECT pw_hash FROM users WHERE id = ?').get(a) as { pw_hash: string }).pw_hash, 'scrypt$x');
  assert.equal(count('user_tokens'), 0);
  assert.equal(count('sessions'), 1);
});

test('createReset by someone who is no longer an active admin is refused (not_admin)', () => {
  const id = addUser('u@example.com');
  const viewer = addUser('v@example.com');
  assert.throws(() => createReset(d, { actorId: viewer, userId: id, by: 'v@example.com' }), rule('not_admin'));
  const a = adminId();
  d.prepare('UPDATE users SET disabled_at = ? WHERE id = ?').run(Date.now(), a);
  assert.throws(() => createReset(d, { actorId: a, userId: id, by: 'admin@example.com' }), rule('not_admin'));
  assert.ok(verifyPassword(PW, (d.prepare('SELECT pw_hash FROM users WHERE id = ?').get(id) as { pw_hash: string }).pw_hash));
  assert.equal(count('user_tokens'), 0);
});

test('setting the password another way (passkey sign-in, must_change dialog) kills the open reset link', () => {
  const id = addUser('u@example.com');
  const other = addUser('o@example.com');
  const { token } = createReset(d, { actorId: adminId(), userId: id, by: 'admin@example.com' });
  const o = createReset(d, { actorId: adminId(), userId: other, by: 'admin@example.com' });
  const NEW = 'a fresh own passphrase';
  setUserPassword(d, id, NEW, 5000);
  const u = d.prepare('SELECT pw_hash, must_change, updated_at FROM users WHERE id = ?').get(id) as { pw_hash: string; must_change: number; updated_at: number };
  assert.ok(verifyPassword(NEW, u.pw_hash));
  assert.equal(u.must_change, 0);
  assert.equal(u.updated_at, 5000);
  assert.equal(peekToken(d, 'reset', token), null);
  assert.throws(() => redeemReset(d, token, 'an attacker passphrase'), invalid);
  assert.ok(verifyPassword(NEW, (d.prepare('SELECT pw_hash FROM users WHERE id = ?').get(id) as { pw_hash: string }).pw_hash));
  assert.notEqual(peekToken(d, 'reset', o.token), null);
});

test('revokeResets invalidates open resets; disable/enable does not revive them', () => {
  const id = addUser('u@example.com');
  const other = addUser('o@example.com');
  const { token } = createReset(d, { actorId: adminId(), userId: id, by: 'a' });
  const o = createReset(d, { actorId: adminId(), userId: other, by: 'a' });
  d.prepare('UPDATE users SET disabled_at = ? WHERE id = ?').run(Date.now(), id);
  assert.equal(revokeResets(d, id), 1);
  d.prepare('UPDATE users SET disabled_at = NULL WHERE id = ?').run(id);
  assert.equal(peekToken(d, 'reset', token), null);
  assert.throws(() => redeemReset(d, token, PW), invalid);
  assert.equal(revokeResets(d, id), 0);
  assert.notEqual(peekToken(d, 'reset', o.token), null);
});

test('redeemReset ends sessions created between reset and redeem (e.g. passkey sign-in)', () => {
  const id = addUser('u@example.com');
  const other = addUser('o@example.com');
  const { token } = createReset(d, { actorId: adminId(), userId: id, by: 'a' });
  addSession(id); addSession(other);
  redeemReset(d, token, PW);
  assert.equal((d.prepare('SELECT COUNT(*) AS n FROM sessions WHERE user_id = ?').get(id) as { n: number }).n, 0);
  assert.equal((d.prepare('SELECT COUNT(*) AS n FROM sessions WHERE user_id = ?').get(other) as { n: number }).n, 1);
});

test('redeemInvite: user created after the invite -> exists, token stays unused', () => {
  const { token } = createInvite(d, { actorId: adminId(), email: 'late@example.com', roleId: ROLE_VIEWER, by: 'a' });
  addUser('late@example.com');
  const before = count('users');
  assert.throws(() => redeemInvite(d, token, PW), (e) => e instanceof TokenError && e.code === 'exists');
  assert.equal(count('users'), before);
  assert.equal((d.prepare('SELECT used_at FROM user_tokens').get() as { used_at: number | null }).used_at, null);
});

test('redeemInvite: role deleted after issuing -> role error, no user created', () => {
  d.prepare("INSERT INTO roles(name, permissions, builtin, created_at, updated_at) VALUES ('Temp', '[]', 0, 1, 1)").run();
  const roleId = Number((d.prepare("SELECT id FROM roles WHERE name = 'Temp'").get() as { id: number }).id);
  const { token } = createInvite(d, { actorId: adminId(), email: 'nr@example.com', roleId, by: 'a' });
  d.exec('PRAGMA foreign_keys = OFF');
  d.prepare('DELETE FROM roles WHERE id = ?').run(roleId);
  d.exec('PRAGMA foreign_keys = ON');
  assert.throws(() => redeemInvite(d, token, PW), (e) => e instanceof TokenError && e.code === 'role');
  assert.equal(count('users'), 1); // only the acting admin
  assert.equal((d.prepare('SELECT used_at FROM user_tokens').get() as { used_at: number | null }).used_at, null);
});

test('createInvite needs an actor who is still an active admin (locked or demoted meanwhile -> not_admin)', () => {
  const a = adminId();
  d.prepare('UPDATE users SET disabled_at = ? WHERE id = ?').run(Date.now(), a);
  assert.throws(() => createInvite(d, { actorId: a, email: 'late-admin@example.com', roleId: ROLE_ADMIN, by: 'admin@example.com' }), rule('not_admin'));
  d.prepare('UPDATE users SET disabled_at = NULL, role_id = ? WHERE id = ?').run(ROLE_VIEWER, a);
  assert.throws(() => createInvite(d, { actorId: a, email: 'late-admin@example.com', roleId: ROLE_ADMIN, by: 'admin@example.com' }), rule('not_admin'));
  assert.equal(count('user_tokens'), 0);
});
