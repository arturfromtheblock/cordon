import { test, beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Worker } from 'node:worker_threads';
import { DatabaseSync } from 'node:sqlite';
import { migrate, ROLE_ADMIN, ROLE_OPERATOR, ROLE_VIEWER } from '../lib/schema.ts';
import { SCHEMA } from '../lib/db.ts';
import { createInvite, createReset, peekToken } from '../lib/tokens.ts';
import { createAccessLink, peekAccessLink } from '../lib/access.ts';
import { sessionIdOf } from '../lib/auth-db.ts';
import {
  activity, AdminRuleError, disableUser, enableUser, isSessionPrefix, listInvites, listPeople, ownSessions, removeUser, sessionsOf,
  setRole, signOutOthers, signOutUser, adminSignOut, SESSION_PREFIX,
} from '../lib/users-admin.ts';

const H12 = 12 * 3600000;
let d: DatabaseSync;
beforeEach(() => {
  d = new DatabaseSync(':memory:');
  d.exec('PRAGMA foreign_keys = ON');
  d.exec(SCHEMA);
  migrate(d);
});
afterEach(() => d.close());

const rule = (code: string) => (e: unknown) => e instanceof AdminRuleError && e.code === code;
const n = (sql: string, ...p: (string | number)[]) => (d.prepare(sql).get(...p) as { n: number }).n;
function addUser(db: DatabaseSync, email: string, roleId: number | null, o: { disabled?: boolean; mustChange?: boolean } = {}): number {
  const now = Date.now();
  const r = db.prepare('INSERT INTO users(email, pw_hash, must_change, created_at, updated_at, role_id, disabled_at) VALUES (?,?,?,?,?,?,?)')
    .run(email, 'scrypt$secret-hash', o.mustChange ? 1 : 0, now, now, roleId, o.disabled ? now : null);
  return Number(r.lastInsertRowid);
}
function addSession(userId: number, o: { created?: number; expires?: number; ip?: string } = {}): string {
  const id = crypto.createHash('sha256').update(crypto.randomUUID()).digest('hex');
  const created = o.created ?? Date.now();
  d.prepare('INSERT INTO sessions(id, user_id, created_at, expires_at, agent, ip) VALUES (?,?,?,?,?,?)')
    .run(id, userId, created, o.expires ?? created + H12, 'Mozilla/5.0 Test', o.ip ?? '192.0.2.10');
  return id;
}
const roleOf = (id: number) => (d.prepare('SELECT role_id FROM users WHERE id = ?').get(id) as { role_id: number | null }).role_id;

test('changes to oneself are refused (role, disable, enable, remove)', () => {
  const a = addUser(d, 'a@example.com', ROLE_ADMIN);
  addUser(d, 'b@example.com', ROLE_ADMIN);
  assert.throws(() => setRole(d, a, a, ROLE_VIEWER), rule('self'));
  assert.throws(() => disableUser(d, a, a), rule('self'));
  assert.throws(() => enableUser(d, a, a), rule('self'));
  assert.throws(() => removeUser(d, a, a), rule('self'));
  assert.equal(roleOf(a), ROLE_ADMIN);
  assert.equal(n('SELECT COUNT(*) AS n FROM users WHERE disabled_at IS NULL'), 2);
});

test('self check comes before last_admin', () => {
  const a = addUser(d, 'a@example.com', ROLE_ADMIN);
  assert.throws(() => setRole(d, a, a, ROLE_VIEWER), rule('self'));
});

test('the last active admin cannot be demoted, disabled or removed (only admins may act, and not on themselves)', () => {
  const op = addUser(d, 'op@example.com', ROLE_OPERATOR);
  const a = addUser(d, 'a@example.com', ROLE_ADMIN);
  const gone = addUser(d, 'gone@example.com', ROLE_ADMIN, { disabled: true }); // disabled admins do not count
  for (const actor of [op, gone]) {
    assert.throws(() => setRole(d, actor, a, ROLE_VIEWER), rule('not_admin'));
    assert.throws(() => disableUser(d, actor, a), rule('not_admin'));
    assert.throws(() => removeUser(d, actor, a), rule('not_admin'));
  }
  assert.throws(() => setRole(d, a, a, ROLE_VIEWER), rule('self'));
  assert.equal(roleOf(a), ROLE_ADMIN);
  assert.equal(n('SELECT COUNT(*) AS n FROM users WHERE id = ? AND disabled_at IS NULL', a), 1);
});

test('keeping the admin role is not a removal', () => {
  const a = addUser(d, 'a@example.com', ROLE_ADMIN);
  const b = addUser(d, 'b@example.com', ROLE_ADMIN);
  assert.doesNotThrow(() => setRole(d, a, b, ROLE_ADMIN));
  assert.equal(roleOf(b), ROLE_ADMIN);
});

test('an actor demoted or disabled after the route check cannot act (not_admin)', () => {
  const a = addUser(d, 'a@example.com', ROLE_ADMIN);
  const b = addUser(d, 'b@example.com', ROLE_ADMIN);
  const c = addUser(d, 'c@example.com', ROLE_ADMIN);
  const v = addUser(d, 'v@example.com', ROLE_VIEWER);
  setRole(d, b, a, ROLE_OPERATOR); // a passed its route check before this
  assert.throws(() => setRole(d, a, v, ROLE_OPERATOR), rule('not_admin'));
  assert.throws(() => disableUser(d, a, v), rule('not_admin'));
  assert.throws(() => enableUser(d, a, v), rule('not_admin'));
  assert.throws(() => removeUser(d, a, v), rule('not_admin'));
  disableUser(d, b, c);
  assert.throws(() => setRole(d, c, v, ROLE_OPERATOR), rule('not_admin'));
  assert.equal(roleOf(v), ROLE_VIEWER);
  assert.equal(n('SELECT COUNT(*) AS n FROM users WHERE id = ? AND disabled_at IS NULL', v), 1);
  assert.throws(() => setRole(d, 4242, v, ROLE_OPERATOR), rule('not_admin')); // unknown actor
});

test('a disabled admin may be demoted or removed while another admin is active', () => {
  const a = addUser(d, 'a@example.com', ROLE_ADMIN);
  const off = addUser(d, 'off@example.com', ROLE_ADMIN, { disabled: true });
  setRole(d, a, off, ROLE_VIEWER);
  assert.equal(roleOf(off), ROLE_VIEWER);
  removeUser(d, a, off);
  assert.equal(n('SELECT COUNT(*) AS n FROM users WHERE id = ?', off), 0);
});

test('two admins: A demotes B, then B can no longer demote A', () => {
  const a = addUser(d, 'a@example.com', ROLE_ADMIN);
  const b = addUser(d, 'b@example.com', ROLE_ADMIN);
  setRole(d, a, b, ROLE_VIEWER);
  assert.equal(roleOf(b), ROLE_VIEWER);
  assert.throws(() => setRole(d, b, a, ROLE_VIEWER), rule('not_admin'));
  assert.equal(roleOf(a), ROLE_ADMIN);
});

test('unknown user -> not_found, unknown role -> role', () => {
  const a = addUser(d, 'a@example.com', ROLE_ADMIN);
  const v = addUser(d, 'v@example.com', ROLE_VIEWER);
  assert.throws(() => setRole(d, a, 4242, ROLE_VIEWER), rule('not_found'));
  assert.throws(() => disableUser(d, a, 4242), rule('not_found'));
  assert.throws(() => enableUser(d, a, 4242), rule('not_found'));
  assert.throws(() => removeUser(d, a, 4242), rule('not_found'));
  assert.throws(() => setRole(d, a, v, 999), rule('role'));
  assert.equal(roleOf(v), ROLE_VIEWER);
});

test('disable ends all sessions and open resets of that person only; enable clears disabled_at', () => {
  const a = addUser(d, 'a@example.com', ROLE_ADMIN);
  const v = addUser(d, 'v@example.com', ROLE_VIEWER);
  const w = addUser(d, 'w@example.com', ROLE_VIEWER);
  const { token } = createReset(d, { actorId: a, userId: v });
  const other = createReset(d, { actorId: a, userId: w });
  addSession(v); addSession(v); addSession(w); addSession(a);
  disableUser(d, a, v);
  assert.ok((d.prepare('SELECT disabled_at FROM users WHERE id = ?').get(v) as { disabled_at: number | null }).disabled_at);
  assert.equal(n('SELECT COUNT(*) AS n FROM sessions WHERE user_id = ?', v), 0);
  assert.equal(n('SELECT COUNT(*) AS n FROM sessions WHERE user_id = ?', w), 1);
  assert.equal(n('SELECT COUNT(*) AS n FROM sessions WHERE user_id = ?', a), 1);
  assert.equal(n("SELECT COUNT(*) AS n FROM user_tokens WHERE kind = 'reset' AND user_id = ?", v), 0);
  enableUser(d, a, v);
  assert.equal((d.prepare('SELECT disabled_at FROM users WHERE id = ?').get(v) as { disabled_at: number | null }).disabled_at, null);
  assert.equal(peekToken(d, 'reset', token), null);
  assert.notEqual(peekToken(d, 'reset', other.token), null);
});

test('disable of a second admin is allowed', () => {
  const a = addUser(d, 'a@example.com', ROLE_ADMIN);
  const b = addUser(d, 'b@example.com', ROLE_ADMIN);
  disableUser(d, a, b);
  assert.throws(() => disableUser(d, b, a), rule('not_admin'));
});

test('remove deletes the user with sessions, passkeys and tokens; audit rows stay', () => {
  const a = addUser(d, 'a@example.com', ROLE_ADMIN);
  const v = addUser(d, 'v@example.com', ROLE_VIEWER);
  addSession(v);
  d.prepare('INSERT INTO passkeys(id, user_id, public_key, name, created_at) VALUES (?,?,?,?,?)').run('cred1', v, Buffer.from([1]), 'Key', 1);
  createReset(d, { actorId: a, userId: v });
  d.prepare("INSERT INTO settings(key, value) VALUES (?, '{}'), (?, '{}'), (?, 'de')").run(`appearance:${v}`, `appearance:${a}`, `locale:${v}`);
  d.prepare('INSERT INTO audit(ts, actor, action, target, reason, ok) VALUES (?,?,?,?,?,?)').run(1, 'v@example.com', 'Sign-in', null, null, 1);
  removeUser(d, a, v);
  assert.equal(n('SELECT COUNT(*) AS n FROM users WHERE id = ?', v), 0);
  assert.equal(n('SELECT COUNT(*) AS n FROM sessions WHERE user_id = ?', v), 0);
  assert.equal(n('SELECT COUNT(*) AS n FROM passkeys WHERE user_id = ?', v), 0);
  assert.equal(n('SELECT COUNT(*) AS n FROM user_tokens WHERE user_id = ?', v), 0);
  assert.equal(n("SELECT COUNT(*) AS n FROM audit WHERE actor = 'v@example.com'"), 1);
  // per-person settings go with the person; other people's stay
  assert.equal(n('SELECT COUNT(*) AS n FROM settings WHERE key = ?', `appearance:${v}`), 0);
  assert.equal(n('SELECT COUNT(*) AS n FROM settings WHERE key = ?', `appearance:${a}`), 1);
  assert.equal(n('SELECT COUNT(*) AS n FROM settings WHERE key = ?', `locale:${v}`), 0);
});

test('signOutUser ends all sessions, or one addressed by its 12-hex prefix', () => {
  const v = addUser(d, 'v@example.com', ROLE_VIEWER);
  const w = addUser(d, 'w@example.com', ROLE_VIEWER);
  const s1 = addSession(v); addSession(v); addSession(v);
  const sw = addSession(w);
  assert.equal(signOutUser(d, v, s1.slice(0, 12)), 1);
  assert.equal(n('SELECT COUNT(*) AS n FROM sessions WHERE id = ?', s1), 0);
  assert.equal(n('SELECT COUNT(*) AS n FROM sessions WHERE user_id = ?', v), 2);
  // another person's session cannot be addressed through this user
  assert.equal(signOutUser(d, v, sw.slice(0, 12)), 0);
  assert.equal(n('SELECT COUNT(*) AS n FROM sessions WHERE id = ?', sw), 1);
  assert.equal(signOutUser(d, v), 2);
  assert.equal(n('SELECT COUNT(*) AS n FROM sessions WHERE user_id = ?', v), 0);
  assert.equal(n('SELECT COUNT(*) AS n FROM sessions WHERE user_id = ?', w), 1);
});

test('signOutUser for an unknown user is not_found', () => {
  assert.throws(() => signOutUser(d, 4242), rule('not_found'));
  assert.throws(() => signOutUser(d, 4242, 'abcdef012345'), rule('not_found'));
});

test('signOutUser rejects anything but exactly 12 lowercase hex chars', () => {
  const v = addUser(d, 'v@example.com', ROLE_VIEWER);
  const s = addSession(v);
  for (const bad of ['', '%', s.slice(0, 11), s.slice(0, 13), s.slice(0, 12).toUpperCase(), '_'.repeat(12), `${s.slice(0, 11)}%`, s]) {
    assert.throws(() => signOutUser(d, v, bad), rule('not_found'), bad);
  }
  assert.equal(n('SELECT COUNT(*) AS n FROM sessions WHERE user_id = ?', v), 1);
});

test('sessionsOf lists one person\'s live sessions like listPeople, newest first', () => {
  const now = 1_700_000_000_000;
  const v = addUser(d, 'v@example.com', ROLE_VIEWER);
  const w = addUser(d, 'w@example.com', ROLE_VIEWER);
  const old = addSession(v, { created: now - 2000 });
  const fresh = addSession(v, { created: now - 1000 });
  addSession(v, { created: now - H12 - 10, expires: now - 10 });
  addSession(w, { created: now });
  const list = sessionsOf(d, v, now);
  assert.deepEqual(list.map((s) => s.id), [fresh.slice(0, SESSION_PREFIX), old.slice(0, SESSION_PREFIX)]);
  assert.deepEqual(list, listPeople(d, now).find((p) => p.id === v)!.sessions);
});

test('signOutOthers ends every session of the person except the kept one', () => {
  const v = addUser(d, 'v@example.com', ROLE_VIEWER);
  const w = addUser(d, 'w@example.com', ROLE_VIEWER);
  const keep = addSession(v); addSession(v); addSession(v);
  addSession(w);
  assert.equal(signOutOthers(d, v, keep), 2);
  assert.equal(n('SELECT COUNT(*) AS n FROM sessions WHERE user_id = ?', v), 1);
  assert.equal(n('SELECT COUNT(*) AS n FROM sessions WHERE id = ?', keep), 1);
  assert.equal(n('SELECT COUNT(*) AS n FROM sessions WHERE user_id = ?', w), 1);
});

test('ownSessions marks the session of the current cookie; sessionIdOf is the SHA-256 hex of the cookie', () => {
  const v = addUser(d, 'v@example.com', ROLE_VIEWER);
  const cookie = 'cookie-value-abc';
  const id = sessionIdOf(cookie);
  assert.equal(id, crypto.createHash('sha256').update(cookie).digest('hex'));
  const now = Date.now();
  d.prepare('INSERT INTO sessions(id, user_id, created_at, expires_at) VALUES (?,?,?,?)').run(id, v, now - 1000, now + H12);
  addSession(v, { created: now });
  const list = ownSessions(d, v, id, now);
  assert.equal(list.length, 2);
  assert.deepEqual(list.map((x) => x.current), [false, true]);
  assert.equal(list[1].id, id.slice(0, SESSION_PREFIX));
  assert.ok(ownSessions(d, v, sessionIdOf('other'), now).every((x) => !x.current));
});

test('isSessionPrefix accepts exactly 12 lowercase hex characters', () => {
  assert.equal(SESSION_PREFIX, 12);
  assert.equal(isSessionPrefix('0123456789ab'), true);
  for (const bad of ['', '0123456789a', '0123456789abc', '0123456789AB', '0123456789ag', '0123456789a%', 12, null, undefined]) {
    assert.equal(isSessionPrefix(bad), false, String(bad));
  }
});

test('listPeople: status, role, last login, passkey count, live sessions newest first; no secrets', () => {
  const now = 1_700_000_000_000;
  const a = addUser(d, 'a@example.com', ROLE_ADMIN);
  const v = addUser(d, 'v@example.com', ROLE_VIEWER, { mustChange: true });
  const off = addUser(d, 'off@example.com', ROLE_OPERATOR, { disabled: true, mustChange: true });
  const none = addUser(d, 'none@example.com', null);
  d.prepare('UPDATE users SET last_login_at = ?, last_login_ip = ? WHERE id = ?').run(now - 5000, '198.51.100.7', a);
  d.prepare('INSERT INTO passkeys(id, user_id, public_key, name, created_at) VALUES (?,?,?,?,?)').run('k1', a, Buffer.from([1]), 'K1', 1);
  d.prepare('INSERT INTO passkeys(id, user_id, public_key, name, created_at) VALUES (?,?,?,?,?)').run('k2', a, Buffer.from([2]), 'K2', 1);
  const older = addSession(a, { created: now - 3000 });
  const newer = addSession(a, { created: now - 1000, ip: '2001:db8::1' });
  addSession(a, { created: now - H12 - 10, expires: now - 10 }); // expired
  const people = listPeople(d, now);
  const by = Object.fromEntries(people.map((p) => [p.email, p]));
  assert.equal(by['a@example.com'].status, 'active');
  assert.equal(by['v@example.com'].status, 'must_change');
  assert.equal(by['off@example.com'].status, 'disabled');
  assert.equal(by['a@example.com'].role, 'Admin');
  assert.equal(by['a@example.com'].role_id, ROLE_ADMIN);
  assert.equal(by['none@example.com'].role, null);
  assert.equal(by['none@example.com'].role_id, null);
  assert.equal(by['a@example.com'].last_login_at, now - 5000);
  assert.equal(by['a@example.com'].last_login_ip, '198.51.100.7');
  assert.equal(by['a@example.com'].passkeys, 2);
  assert.equal(by['v@example.com'].passkeys, 0);
  assert.deepEqual(by['a@example.com'].sessions.map((s) => s.id), [newer.slice(0, 12), older.slice(0, 12)]);
  assert.deepEqual(by['a@example.com'].sessions[0], { id: newer.slice(0, 12), agent: 'Mozilla/5.0 Test', ip: '2001:db8::1', created_at: now - 1000, last_seen: null });
  assert.deepEqual(by['v@example.com'].sessions, []);
  assert.deepEqual(people.map((p) => p.id).sort(), [a, v, off, none].sort());
  const json = JSON.stringify(people);
  assert.ok(!json.includes('pw_hash') && !json.includes('scrypt$'));
  assert.ok(!json.includes(older) && !json.includes(newer));
  for (const p of people) assert.deepEqual(Object.keys(p).sort(), ['email', 'id', 'last_login_at', 'last_login_ip', 'passkeys', 'role', 'role_id', 'sessions', 'status']);
});

test('listInvites returns only open invitations with role name', () => {
  const now = 1_000_000;
  const a = addUser(d, 'a@example.com', ROLE_ADMIN);
  createInvite(d, { actorId: a, email: 'open@example.com', roleId: ROLE_OPERATOR }, now);
  createInvite(d, { actorId: a, email: 'old@example.com', roleId: ROLE_VIEWER }, now - 25 * 3600000);
  createInvite(d, { actorId: a, email: 'used@example.com', roleId: ROLE_VIEWER }, now);
  d.prepare("UPDATE user_tokens SET used_at = ? WHERE email = 'used@example.com'").run(now);
  const v = addUser(d, 'v@example.com', ROLE_VIEWER);
  createReset(d, { actorId: a, userId: v }, now);
  assert.deepEqual(listInvites(d, now + 1), [{ email: 'open@example.com', role: 'Operator', expires_at: now + 24 * 3600000 }]);
});

test('activity uses the audit_actor_ts index (no full scan of the audit table)', () => {
  const plan = d.prepare(
    'EXPLAIN QUERY PLAN SELECT ts, action, target, ok FROM audit WHERE actor = ? COLLATE NOCASE ORDER BY ts DESC, id DESC LIMIT ?',
  ).all('a@example.com', 10) as { detail: string }[];
  assert.ok(plan.some((r) => /USING (COVERING )?INDEX audit_actor_ts\b/.test(r.detail)), JSON.stringify(plan));
});

test('activity: newest first, limited, only this actor', () => {
  const ins = d.prepare('INSERT INTO audit(ts, actor, action, target, reason, ok, detail) VALUES (?,?,?,?,?,?,?)');
  for (let i = 1; i <= 12; i++) ins.run(i * 1000, 'a@example.com', `Action ${i}`, `t${i}`, 'r', i % 2, 'secret detail');
  ins.run(99_000, 'b@example.com', 'Other', null, null, 1, null);
  const rows = activity(d, 'a@example.com');
  assert.equal(rows.length, 10);
  assert.deepEqual(rows[0], { ts: 12000, action: 'Action 12', target: 't12', ok: false });
  assert.equal(rows[9].action, 'Action 3');
  assert.equal(activity(d, 'a@example.com', 3).length, 3);
  assert.deepEqual(activity(d, 'nobody@example.com'), []);
});

// ---- concurrency: two handles on the same file ----

function fileDb(file: string): DatabaseSync {
  const h = new DatabaseSync(file);
  h.exec('PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;');
  return h;
}
function tempFile(): { dir: string; file: string } {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'users-admin-'));
  return { dir, file: path.join(dir, 'test.db') };
}

test('mutation holds the write lock: while another handle writes, it waits (busy) instead of acting on stale reads', () => {
  const { dir, file } = tempFile();
  const h1 = fileDb(file);
  h1.exec(SCHEMA); migrate(h1);
  const a = addUser(h1, 'a@example.com', ROLE_ADMIN);
  const b = addUser(h1, 'b@example.com', ROLE_ADMIN);
  const h2 = fileDb(file);
  h2.exec('PRAGMA busy_timeout = 50');
  try {
    // Both see two admins before either acts (the pre-check outside the transaction would pass for both).
    const admins = (h: DatabaseSync) => (h.prepare('SELECT COUNT(*) AS n FROM users WHERE role_id = 1 AND disabled_at IS NULL').get() as { n: number }).n;
    assert.equal(admins(h1), 2);
    assert.equal(admins(h2), 2);
    // h1 demotes b but has not committed yet: h2's opposing demotion must not get in.
    h1.exec('BEGIN IMMEDIATE');
    h1.prepare('UPDATE users SET role_id = ? WHERE id = ?').run(ROLE_VIEWER, b);
    assert.throws(() => setRole(h2, b, a, ROLE_VIEWER), /locked|busy/i);
    h1.exec('COMMIT');
    // after the commit h2 sees the new state: b is no longer an admin
    assert.throws(() => setRole(h2, b, a, ROLE_VIEWER), rule('not_admin'));
    assert.equal(admins(h1), 1);
    assert.equal((h1.prepare('SELECT role_id FROM users WHERE id = ?').get(a) as { role_id: number }).role_id, ROLE_ADMIN);
  } finally {
    h1.close(); h2.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('race: two threads, two handles, opposing demotions at the same moment -> exactly one succeeds', async () => {
  for (let round = 0; round < 5; round++) {
    const { dir, file } = tempFile();
    const h = fileDb(file);
    h.exec(SCHEMA); migrate(h);
    const a = addUser(h, 'a@example.com', ROLE_ADMIN);
    const b = addUser(h, 'b@example.com', ROLE_ADMIN);
    h.close();
    const gate = new Int32Array(new SharedArrayBuffer(4));
    const ready: Promise<void>[] = [];
    const run = (actor: number, target: number) => new Promise<string>((resolve, reject) => {
      const w = new Worker(new URL('./users-admin-race.worker.ts', import.meta.url), { workerData: { file, actor, target, gate } });
      ready.push(new Promise((r, fail) => {
        w.once('message', () => { w.once('message', resolve); r(); });
        w.once('error', fail); // a worker that dies before it is ready must fail the test, not hang it
      }));
      w.once('error', reject);
    });
    const both = Promise.all([run(a, b), run(b, a)]);
    let results: string[];
    try {
      await Promise.all(ready); // both handles are open and about to park at the gate
    } finally {
      Atomics.store(gate, 0, 1); // also on failure, or the other worker would wait for ever
      Atomics.notify(gate, 0);
      results = await both;
    }
    try {
      // the loser waited for the write lock, then saw that it is no longer an admin
      assert.deepEqual([...results].sort(), ['not_admin', 'ok'], `round ${round}: ${results}`);
      const c = fileDb(file);
      assert.equal((c.prepare('SELECT COUNT(*) AS n FROM users WHERE role_id = 1 AND disabled_at IS NULL').get() as { n: number }).n, 1);
      c.close();
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }
});

test('adminSignOut needs an actor who is still an active admin; the own-account signOutUser does not', () => {
  const a = addUser(d, 'a@example.com', ROLE_ADMIN);
  const b = addUser(d, 'b@example.com', ROLE_ADMIN);
  addSession(b); addSession(b);
  assert.equal(adminSignOut(d, a, b), 2);
  addSession(b);
  d.prepare('UPDATE users SET disabled_at = ? WHERE id = ?').run(Date.now(), a);
  assert.throws(() => adminSignOut(d, a, b), rule('not_admin'));
  d.prepare('UPDATE users SET disabled_at = NULL, role_id = ? WHERE id = ?').run(ROLE_OPERATOR, a);
  assert.throws(() => adminSignOut(d, a, b), rule('not_admin'));
  assert.equal(n('SELECT COUNT(*) AS n FROM sessions WHERE user_id = ?', b), 1);
  assert.throws(() => adminSignOut(d, a, b, 'not-a-prefix'), rule('not_found'));
});

test('locking a person ends their open passkey links too', () => {
  const boss = addUser(d, 'boss@example.com', ROLE_ADMIN), ben = addUser(d, 'ben-link@example.com', ROLE_VIEWER);
  const { token } = createAccessLink(d, { userId: ben, host: 'cordon.example.com' });
  assert.ok(peekAccessLink(d, token, 'cordon.example.com'));
  disableUser(d, boss, ben); enableUser(d, boss, ben);
  assert.equal(peekAccessLink(d, token, 'cordon.example.com'), null);
});
