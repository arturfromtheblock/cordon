// Rights matrix for the allowlist: every built-in role template × the allowlist action, plus the catalogue entry.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { DatabaseSync } from 'node:sqlite';
import { CONTROL_NEED, PERMISSIONS, can } from '../lib/permissions.ts';

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'allow-rights-'));
process.env.DATA_DIR = dir;
let d: DatabaseSync;
let loadUser: typeof import('../lib/auth-db.ts').loadUser;
let ids: { ROLE_ADMIN: number; ROLE_OPERATOR: number; ROLE_VIEWER: number };

before(async () => {
  d = (await import('../lib/db.ts')).db();
  ({ loadUser } = await import('../lib/auth-db.ts'));
  ids = await import('../lib/schema.ts');
});
after(() => { try { d.close(); } catch { /* closed */ } fs.rmSync(dir, { recursive: true, force: true }); });

function userWithRole(roleId: number) {
  const now = Date.now();
  const r = d.prepare('INSERT INTO users(email, pw_hash, must_change, created_at, updated_at, role_id) VALUES (?,?,0,?,?,?)')
    .run(`r${roleId}@example.com`, 'x', now, now, roleId);
  return loadUser(d, Number(r.lastInsertRowid))!;
}

test('catalogue: allowlist permission needs the password; the action maps to it', () => {
  const p = PERMISSIONS.find((x) => x.key === 'allowlist');
  assert.ok(p);
  assert.equal(p.password, true);
  assert.equal(CONTROL_NEED['allowlist'], 'allowlist');
});

test('the route asks for the password on the allowlist action (not in the no-password list)', () => {
  const src = fs.readFileSync(new URL('../app/api/control/route.ts', import.meta.url), 'utf8');
  const m = src.match(/const NO_PASSWORD = \[([^\]]*)\]/);
  assert.ok(m);
  assert.doesNotMatch(m[1], /allowlist/);
});

test('every built-in role template × allowlist: Admin allowed, Operator and Viewer refused', () => {
  const need = CONTROL_NEED['allowlist'];
  assert.equal(can(userWithRole(ids.ROLE_ADMIN).perms, need), true);
  assert.equal(can(userWithRole(ids.ROLE_OPERATOR).perms, need), false);
  assert.equal(can(userWithRole(ids.ROLE_VIEWER).perms, need), false);
  // a person without any role has nothing
  const now = Date.now();
  const r = d.prepare('INSERT INTO users(email, pw_hash, must_change, created_at, updated_at, role_id) VALUES (?,?,0,?,?,NULL)').run('none@example.com', 'x', now, now);
  assert.equal(can(loadUser(d, Number(r.lastInsertRowid))!.perms, need), false);
});

test('all built-in templates in the database are covered', () => {
  const rows = d.prepare('SELECT id FROM roles').all() as { id: number }[];
  assert.deepEqual(rows.map((x) => x.id).sort(), [ids.ROLE_ADMIN, ids.ROLE_OPERATOR, ids.ROLE_VIEWER].sort());
});
