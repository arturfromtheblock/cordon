import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { DatabaseSync } from 'node:sqlite';

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'auth-roles-'));
process.env.DATA_DIR = dir;

let d: DatabaseSync;
let loadUser: typeof import('../lib/auth-db.ts').loadUser;
let ROLE_ADMIN: number, ROLE_OPERATOR: number, ROLE_VIEWER: number;

before(async () => {
  const dbm = await import('../lib/db.ts');
  ({ loadUser } = await import('../lib/auth-db.ts'));
  ({ ROLE_ADMIN, ROLE_OPERATOR, ROLE_VIEWER } = await import('../lib/schema.ts'));
  d = dbm.db();
});
after(() => {
  try { d.close(); } catch { /* already closed */ }
  fs.rmSync(dir, { recursive: true, force: true });
});

let seq = 0;
function addUser(roleId: number | null, disabled = false): number {
  const now = Date.now();
  const r = d.prepare('INSERT INTO users(email, pw_hash, must_change, created_at, updated_at, role_id, disabled_at) VALUES (?,?,0,?,?,?,?)')
    .run(`user${++seq}@example.com`, 'x', now, now, roleId, disabled ? now : null);
  return Number(r.lastInsertRowid);
}
const sorted = (s: Set<string>) => [...s].sort();

test('viewer only sees the action log', () => {
  const u = loadUser(d, addUser(ROLE_VIEWER))!;
  assert.equal(u.role_id, ROLE_VIEWER);
  assert.equal(u.role, 'Viewer');
  assert.deepEqual(sorted(u.perms), ['action_log']);
});

test('operator has bans, threat lists, abuse and the action log', () => {
  const u = loadUser(d, addUser(ROLE_OPERATOR))!;
  assert.equal(u.role, 'Operator');
  assert.deepEqual(sorted(u.perms), ['abuse', 'action_log', 'bans', 'threat_lists']);
});

test('admin has every permission including admin', () => {
  const u = loadUser(d, addUser(ROLE_ADMIN))!;
  assert.ok(u.perms.has('admin') && u.perms.has('services') && u.perms.size === 11 && u.perms.has('action_log') && u.perms.has('allowlist') && u.perms.has('sites'));
});

test('the built-in role has the whole catalogue whatever its stored JSON says; other roles do not', async () => {
  const { PERMISSIONS } = await import('../lib/permissions.ts');
  const all = PERMISSIONS.map((p) => p.key).sort();
  const id = addUser(ROLE_ADMIN);
  const saved = (d.prepare('SELECT permissions FROM roles WHERE id = ?').get(ROLE_ADMIN) as { permissions: string }).permissions;
  try {
    for (const stored of ['[]', '["bans"]', 'not json', '{"admin":true}']) {
      d.prepare('UPDATE roles SET permissions = ? WHERE id = ?').run(stored, ROLE_ADMIN);
      assert.deepEqual(sorted(loadUser(d, id)!.perms), all, stored);
    }
    // the flag decides, not the name or id: a non-builtin role with an admin-like name gets only what it stores
    const now = Date.now();
    const other = Number(d.prepare('INSERT INTO roles(name, permissions, builtin, created_at, updated_at) VALUES (?, ?, 0, ?, ?)')
      .run('Admins too', '["bans"]', now, now).lastInsertRowid);
    assert.deepEqual(sorted(loadUser(d, addUser(other))!.perms), ['bans']);
  } finally {
    d.prepare('UPDATE roles SET permissions = ? WHERE id = ?').run(saved, ROLE_ADMIN);
  }
});

test('a role change takes effect on the next load', () => {
  const now = Date.now();
  const role = Number(d.prepare('INSERT INTO roles(name, permissions, builtin, created_at, updated_at) VALUES (?,?,0,?,?)')
    .run('Helpers', '["bans"]', now, now).lastInsertRowid);
  const id = addUser(role);
  assert.ok(loadUser(d, id)!.perms.has('bans'));
  d.prepare("UPDATE roles SET permissions = '[]' WHERE id = ?").run(role);
  assert.equal(loadUser(d, id)!.perms.has('bans'), false);
});

test('a disabled user is not loaded', () => {
  assert.equal(loadUser(d, addUser(ROLE_ADMIN, true)), null);
});

test('no role means no permissions', () => {
  const u = loadUser(d, addUser(null))!;
  assert.equal(u.role_id, null);
  assert.equal(u.role, null);
  assert.deepEqual(sorted(u.perms), []);
});

test('an unknown user is null', () => {
  assert.equal(loadUser(d, 999999), null);
});
