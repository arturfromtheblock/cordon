import { test, beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { migrate, ROLE_ADMIN, ROLE_OPERATOR, ROLE_VIEWER } from '../lib/schema.ts';
import { SCHEMA } from '../lib/db.ts';
import { createRole, deleteRole, listRoles, RoleError, updateRole } from '../lib/roles.ts';
import { AdminRuleError } from '../lib/admin-rules.ts';

let d: DatabaseSync;
beforeEach(() => {
  actor = null;
  d = new DatabaseSync(':memory:');
  d.exec('PRAGMA foreign_keys = ON');
  d.exec(SCHEMA);
  migrate(d);
});
afterEach(() => d.close());

const fails = (code: string, count?: number) => (e: unknown) =>
  e instanceof RoleError && e.code === code && (count === undefined || e.count === count);
function addUser(email: string, roleId: number | null): void {
  const now = Date.now();
  d.prepare('INSERT INTO users(email, pw_hash, must_change, created_at, updated_at, role_id) VALUES (?,?,?,?,?,?)')
    .run(email, 'scrypt$x', 0, now, now, roleId);
}
function addInvite(id: string, roleId: number, o: { used?: boolean; expired?: boolean } = {}): void {
  const now = Date.now();
  d.prepare('INSERT INTO user_tokens(id, kind, email, role_id, created_by, created_at, expires_at, used_at) VALUES (?,?,?,?,?,?,?,?)')
    .run(id, 'invite', `${id}@example.com`, roleId, 'a@example.com', now - 1000, o.expired ? now - 1 : now + 3600000, o.used ? now : null);
}
let actor: number | null = null;
/** the acting admin, created on first use (tests that count people never call it) */
function act(): number {
  if (actor === null) {
    const now = Date.now();
    actor = Number(d.prepare('INSERT INTO users(email, pw_hash, must_change, created_at, updated_at, role_id) VALUES (?,?,?,?,?,?)')
      .run('actor@example.com', 'scrypt$x', 0, now, now, ROLE_ADMIN).lastInsertRowid);
  }
  return actor;
}
const roleCount = () => (d.prepare('SELECT COUNT(*) AS n FROM roles').get() as { n: number }).n;

test('create stores trimmed name and deduplicated permissions in catalogue order', () => {
  const id = createRole(d, act(), '  Firewall ', ['ban_rules', 'bans', 'bans']);
  const r = listRoles(d).find(x => x.id === id)!;
  assert.equal(r.name, 'Firewall');
  assert.deepEqual(r.permissions, ['bans', 'ban_rules']);
  assert.equal(r.builtin, false);
  assert.equal(r.people, 0);
});

test('listRoles is ordered by id and counts people', () => {
  addUser('a@example.com', ROLE_ADMIN);
  addUser('b@example.com', ROLE_VIEWER);
  addUser('c@example.com', ROLE_VIEWER);
  addUser('d@example.com', null);
  const l = listRoles(d);
  assert.deepEqual(l.map(r => r.id), [ROLE_ADMIN, ROLE_OPERATOR, ROLE_VIEWER]);
  assert.deepEqual(l.map(r => r.people), [1, 0, 2]);
  assert.equal(l[0].builtin, true);
  assert.ok(l[0].permissions.includes('admin'));
});

test('duplicate name in any case is refused, also on rename', () => {
  createRole(d, act(), 'Firewall', ['bans']);
  assert.throws(() => createRole(d, act(), 'FIREWALL', []), fails('name'));
  assert.throws(() => createRole(d, act(), ' operator ', []), fails('name'));
  const id = createRole(d, act(), 'Other', []);
  assert.throws(() => updateRole(d, act(), id, 'firewall', []), fails('name'));
  updateRole(d, act(), id, 'OTHER', ['abuse']); // own name in other case is fine
  assert.equal(listRoles(d).find(r => r.id === id)!.name, 'OTHER');
});

test('invalid names and permissions are refused', () => {
  assert.throws(() => createRole(d, act(), '', []), fails('name'));
  assert.throws(() => createRole(d, act(), 'x'.repeat(41), []), fails('name'));
  assert.throws(() => createRole(d, act(), 'Bad\u0001', []), fails('name'));
  assert.throws(() => createRole(d, act(), 'Sneaky', ['admin']), fails('permissions'));
  assert.throws(() => createRole(d, act(), 'Sneaky', ['nope'] as never), fails('permissions'));
  const id = createRole(d, act(), 'Mine', []);
  assert.throws(() => updateRole(d, act(), id, 'Mine', ['bans', 'admin']), fails('permissions'));
  assert.equal(roleCount(), 4);
});

test('update changes name and permissions', () => {
  const id = createRole(d, act(), 'Mine', []);
  updateRole(d, act(), id, 'Mine2', ['abuse', 'bans']);
  const r = listRoles(d).find(x => x.id === id)!;
  assert.equal(r.name, 'Mine2');
  assert.deepEqual(r.permissions, ['bans', 'abuse']);
  updateRole(d, act(), ROLE_OPERATOR, 'Operator', ['bans']); // templates are editable
});

test('builtin and missing roles', () => {
  assert.throws(() => updateRole(d, act(), ROLE_ADMIN, 'Root', []), fails('builtin'));
  assert.throws(() => deleteRole(d, act(), ROLE_ADMIN), fails('builtin'));
  assert.throws(() => updateRole(d, act(), 999, 'X', []), fails('not_found'));
  assert.throws(() => deleteRole(d, act(), 999), fails('not_found'));
  assert.equal(roleCount(), 3);
});

test('delete is refused while users or open invites use the role', () => {
  const id = createRole(d, act(), 'Mine', []);
  addUser('a@example.com', id);
  assert.throws(() => deleteRole(d, act(), id), fails('in_use', 1));
  addInvite('t1', id);
  assert.throws(() => deleteRole(d, act(), id), fails('in_use', 2));
  d.prepare('UPDATE users SET role_id = ? WHERE email = ?').run(ROLE_VIEWER, 'a@example.com');
  assert.throws(() => deleteRole(d, act(), id), fails('in_use', 1));
  assert.equal(roleCount(), 4);
});

test('delete of an unused role succeeds and removes used and expired invites', () => {
  const id = createRole(d, act(), 'Mine', []);
  addInvite('used', id, { used: true });
  addInvite('old', id, { expired: true });
  addInvite('other', ROLE_VIEWER);
  deleteRole(d, act(), id);
  assert.equal(roleCount(), 3);
  const left = d.prepare('SELECT id FROM user_tokens').all() as { id: string }[];
  assert.deepEqual(left.map(t => t.id), ['other']);
  const id2 = createRole(d, act(), 'Plain', []);
  deleteRole(d, act(), id2);
  assert.equal(roleCount(), 3);
});

test('role changes need an actor who is still an active admin (locked or demoted meanwhile -> not_admin)', () => {
  const a = act();
  const id = createRole(d, a, 'Mine', ['bans']);
  const notAdmin = (e: unknown) => e instanceof AdminRuleError && e.code === 'not_admin';
  d.prepare('UPDATE users SET disabled_at = ? WHERE id = ?').run(Date.now(), a);
  assert.throws(() => createRole(d, a, 'Other', []), notAdmin);
  assert.throws(() => updateRole(d, a, id, 'Mine', ['bans', 'allowlist']), notAdmin);
  assert.throws(() => deleteRole(d, a, id), notAdmin);
  d.prepare('UPDATE users SET disabled_at = NULL, role_id = ? WHERE id = ?').run(ROLE_OPERATOR, a);
  assert.throws(() => updateRole(d, a, id, 'Mine', ['bans', 'allowlist']), notAdmin);
  assert.deepEqual(listRoles(d).find((r) => r.id === id)!.permissions, ['bans']);
});
