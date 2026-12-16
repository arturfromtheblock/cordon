// The action log on Control needs the action_log permission. Schema step 9 gives it to every role that existed
// (before, everyone signed in saw the log); roles made later start without it; the built-in Admin always has it.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import { SCHEMA } from '../lib/db.ts';
import { migrate, ROLE_ADMIN, ROLE_OPERATOR, ROLE_VIEWER } from '../lib/schema.ts';
import { loadUser } from '../lib/auth-db.ts';
import { createRole } from '../lib/roles.ts';

function fresh(): DatabaseSync {
  const d = new DatabaseSync(':memory:');
  d.exec(SCHEMA);
  migrate(d, 1);
  return d;
}
const perms = (d: DatabaseSync, id: number) =>
  (d.prepare('SELECT permissions FROM roles WHERE id = ?').get(id) as { permissions: string }).permissions;
function user(d: DatabaseSync, roleId: number): number {
  const r = d.prepare('INSERT INTO users(email, pw_hash, must_change, created_at, updated_at, role_id) VALUES (?,?,0,1,1,?)')
    .run(`u${roleId}-${Math.random()}@example.com`, 'x', roleId);
  return Number(r.lastInsertRowid);
}

test('step 9: every existing role gets action_log once; a broken list stays as it is', () => {
  const d = fresh();
  // back to a version-8 database with the role lists as they were before the step
  d.prepare('UPDATE roles SET permissions = ? WHERE id = ?').run('["bans","threat_lists","abuse"]', ROLE_OPERATOR);
  d.prepare('UPDATE roles SET permissions = ? WHERE id = ?').run('[]', ROLE_VIEWER);
  const ins = d.prepare('INSERT INTO roles(name, permissions, builtin, created_at, updated_at) VALUES (?,?,0,1,1)');
  const custom = Number(ins.run('Firewall', '["countries"]').lastInsertRowid);
  const has = Number(ins.run('Has it', '["action_log","bans"]').lastInsertRowid);
  const broken = Number(ins.run('Broken', 'not json').lastInsertRowid);
  const object = Number(ins.run('Object', '{"bans":true}').lastInsertRowid);
  d.exec('PRAGMA user_version = 8');
  migrate(d, 2);
  assert.deepEqual(JSON.parse(perms(d, ROLE_OPERATOR)), ['bans', 'threat_lists', 'abuse', 'action_log']);
  assert.deepEqual(JSON.parse(perms(d, ROLE_VIEWER)), ['action_log']);
  assert.deepEqual(JSON.parse(perms(d, custom)), ['countries', 'action_log']);
  assert.deepEqual(JSON.parse(perms(d, has)), ['action_log', 'bans']);
  assert.equal(perms(d, broken), 'not json');
  assert.equal(perms(d, object), '{"bans":true}');
  // a second run changes nothing
  const before = d.prepare('SELECT * FROM roles ORDER BY id').all();
  d.exec('PRAGMA user_version = 8');
  migrate(d, 3);
  assert.deepEqual(d.prepare('SELECT * FROM roles ORDER BY id').all(), before);
});

test('allowed: existing roles and the built-in Admin; refused: a role without the permission', () => {
  const d = fresh();
  assert.ok(loadUser(d, user(d, ROLE_VIEWER))!.perms.has('action_log'));
  assert.ok(loadUser(d, user(d, ROLE_OPERATOR))!.perms.has('action_log'));
  d.prepare('UPDATE roles SET permissions = ? WHERE id = ?').run('[]', ROLE_ADMIN);
  assert.ok(loadUser(d, user(d, ROLE_ADMIN))!.perms.has('action_log'));
  const adminId = user(d, ROLE_ADMIN);
  const without = createRole(d, adminId, 'No log', ['bans']);
  assert.equal(loadUser(d, user(d, without))!.perms.has('action_log'), false);
  const withLog = createRole(d, adminId, 'With log', ['action_log']);
  assert.ok(loadUser(d, user(d, withLog))!.perms.has('action_log'));
  d.prepare('UPDATE roles SET permissions = ? WHERE id = ?').run('["bans"]', ROLE_VIEWER);
  assert.equal(loadUser(d, user(d, ROLE_VIEWER))!.perms.has('action_log'), false);
});

test('Control reads and shows the action log only with the permission', () => {
  const src = readFileSync(new URL('../app/(dash)/control/page.tsx', import.meta.url), 'utf8');
  assert.match(src, /const canLog = me\.perms\.has\('action_log'\);/);
  assert.match(src, /const auditPage = canLog \? paginate\(auditCount\(\), parsePaging\(sp\)\) : null;/);
  assert.match(src, /const audit = auditPage \? auditList\(auditPage\.per, auditPage\.offset\) : \[\];/);
  assert.equal([...src.matchAll(/audit(List|Count)\(/g)].length, 2, 'no other read of the log');
  assert.match(src, /\{auditPage \? <section className="card">\s*<h2>\{t\('pg\.control\.logTitle'\)\}<\/h2>/);
});

