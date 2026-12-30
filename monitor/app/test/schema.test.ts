import { test, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { migrate, SCHEMA_VERSION, ROLE_ADMIN, cordonLogPath } from '../lib/schema.ts';
import { SCHEMA } from '../lib/db.ts';

// users/sessions/audit exactly as shipped in v0.7 (lib/db.ts)
const V07 = `
CREATE TABLE users (
  id INTEGER PRIMARY KEY,
  email TEXT NOT NULL UNIQUE COLLATE NOCASE,
  pw_hash TEXT NOT NULL,
  must_change INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE TABLE sessions (
  id TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  agent TEXT
);
CREATE INDEX sessions_user ON sessions(user_id);
CREATE TABLE audit (
  id INTEGER PRIMARY KEY,
  ts INTEGER NOT NULL,
  actor TEXT NOT NULL,
  action TEXT NOT NULL,
  target TEXT,
  reason TEXT,
  ok INTEGER NOT NULL,
  detail TEXT
);
CREATE INDEX audit_ts ON audit(ts);
`;

const cleanups: (() => void)[] = [];
afterEach(() => { while (cleanups.length) cleanups.pop()!(); });

function openFile(dir: string): DatabaseSync {
  const d = new DatabaseSync(path.join(dir, 'test.db'));
  cleanups.push(() => { try { d.close(); } catch { /* already closed */ } });
  return d;
}
function open(sql: string): DatabaseSync {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'schema-test-'));
  cleanups.push(() => fs.rmSync(dir, { recursive: true, force: true }));
  const d = openFile(dir);
  d.exec('PRAGMA foreign_keys = ON;');
  if (sql) d.exec(sql);
  return d;
}
const version = (d: DatabaseSync) => (d.prepare('PRAGMA user_version').get() as { user_version: number }).user_version;

function v07WithUsers(): DatabaseSync {
  const d = open(V07);
  const ins = d.prepare('INSERT INTO users(email, pw_hash, must_change, created_at, updated_at) VALUES (?, ?, 0, 1, 1)');
  ins.run('a@example.com', 'x');
  ins.run('b@example.net', 'y');
  return d;
}

test('existing users become admin', () => {
  const d = v07WithUsers();
  assert.equal(migrate(d), SCHEMA_VERSION);
  const rows = d.prepare('SELECT role_id FROM users').all() as { role_id: number }[];
  assert.equal(rows.length, 2);
  assert.ok(rows.every((r) => r.role_id === ROLE_ADMIN));
  assert.equal(version(d), SCHEMA_VERSION);
});

test('second run changes nothing', () => {
  const d = v07WithUsers();
  migrate(d, 1000);
  const before = d.prepare('SELECT * FROM roles ORDER BY id').all();
  assert.equal(migrate(d, 2000), SCHEMA_VERSION);
  assert.deepEqual(d.prepare('SELECT * FROM roles ORDER BY id').all(), before);
  assert.equal((d.prepare('SELECT count(*) AS n FROM roles').get() as { n: number }).n, 3);
  assert.equal(version(d), SCHEMA_VERSION);
});

test('user inserted without role has no role', () => {
  const d = v07WithUsers();
  migrate(d);
  d.prepare('INSERT INTO users(email, pw_hash, created_at, updated_at) VALUES (?, ?, 1, 1)').run('c@example.org', 'z');
  const r = d.prepare('SELECT role_id FROM users WHERE email = ?').get('c@example.org') as { role_id: number | null };
  assert.equal(r.role_id, null);
});

test('roles seeded', () => {
  const d = open(V07);
  migrate(d, 1234);
  const roles = d.prepare('SELECT id, name, permissions, builtin, created_at, updated_at FROM roles ORDER BY id').all() as
    { id: number; name: string; permissions: string; builtin: number; created_at: number; updated_at: number }[];
  assert.deepEqual(roles.map((r) => r.name), ['Admin', 'Operator', 'Viewer']);
  assert.deepEqual(roles.map((r) => r.builtin), [1, 0, 0]);
  // step 9 gives every role that existed the action log permission (before, everyone saw the log)
  assert.deepEqual(JSON.parse(roles[0].permissions),
    ['bans', 'threat_lists', 'abuse', 'modes', 'services', 'ban_rules', 'countries', 'admin', 'action_log']);
  assert.deepEqual(JSON.parse(roles[1].permissions), ['bans', 'threat_lists', 'abuse', 'action_log']);
  assert.deepEqual(JSON.parse(roles[2].permissions), ['action_log']);
  assert.ok(roles.every((r) => r.created_at === 1234 && r.updated_at === 1234));
});

test('user_tokens rejects unknown kind', () => {
  const d = open(V07);
  migrate(d);
  const ins = d.prepare('INSERT INTO user_tokens(id, kind, email, created_by, created_at, expires_at) VALUES (?, ?, ?, ?, 1, 2)');
  ins.run('t1', 'invite', 'a@example.com', 'admin@example.com');
  assert.throws(() => ins.run('t2', 'x', 'a@example.com', 'admin@example.com'));
});

test('failed step rolls back and leaves version untouched', () => {
  // users table missing -> ALTER fails halfway; nothing may remain
  const d = open('');
  assert.throws(() => migrate(d));
  assert.equal(version(d), 0);
  assert.equal(d.prepare("SELECT name FROM sqlite_master WHERE name = 'roles'").get(), undefined);
});

test('fresh database', () => {
  const fresh = open(SCHEMA);
  assert.equal(migrate(fresh), SCHEMA_VERSION);
  const upgraded = open(V07 + SCHEMA);
  migrate(upgraded);
  const shape = (d: DatabaseSync) => {
    const tables = d.prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name").all() as { name: string }[];
    return tables.map((t) => [t.name, (d.prepare(`PRAGMA table_info(${t.name})`).all() as { name: string }[]).map((c) => c.name).sort()]);
  };
  assert.deepEqual(shape(fresh), shape(upgraded));
  const names = shape(fresh).map((t) => t[0]);
  assert.ok(names.includes('roles') && names.includes('user_tokens'));
  assert.equal(version(fresh), SCHEMA_VERSION);
});

test('concurrent starter: step already applied by another handle is skipped', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'schema-test-'));
  cleanups.push(() => fs.rmSync(dir, { recursive: true, force: true }));
  const first = openFile(dir);
  first.exec(V07);
  const second = openFile(dir);
  // the other process commits step 1 after `second` decided it must run, before it gets the lock
  let raced = false;
  const racing = new Proxy(second, {
    get(t, prop) {
      if (prop === 'exec') {
        return (sql: string) => {
          if (sql === 'BEGIN IMMEDIATE' && !raced) { raced = true; migrate(first); }
          return t.exec(sql);
        };
      }
      const v = Reflect.get(t, prop, t);
      return typeof v === 'function' ? v.bind(t) : v;
    },
  });
  assert.equal(migrate(racing), SCHEMA_VERSION);
  assert.ok(raced);
  assert.equal(version(second), SCHEMA_VERSION);
  assert.equal((second.prepare('SELECT count(*) AS n FROM roles').get() as { n: number }).n, 3);
});

const indexes = (d: DatabaseSync) =>
  d.prepare("SELECT name, sql FROM sqlite_master WHERE type = 'index' AND sql IS NOT NULL ORDER BY name").all() as { name: string; sql: string }[];

test('step 2 on a v1 database adds audit_actor_ts; a second run changes nothing', () => {
  assert.equal(SCHEMA_VERSION, 19);
  const d = v07WithUsers();
  // a v1 database (step 1 only): everything of step 1, no step 2
  migrate(d);
  d.exec('DROP INDEX audit_actor_ts; PRAGMA user_version = 1;');
  assert.equal(version(d), 1);
  assert.equal(indexes(d).find((i) => i.name === 'audit_actor_ts'), undefined);
  assert.equal(migrate(d), SCHEMA_VERSION);
  const ix = indexes(d).find((i) => i.name === 'audit_actor_ts');
  assert.ok(ix && /audit\s*\(\s*actor COLLATE NOCASE,\s*ts\s*\)/.test(ix.sql), ix?.sql);
  const before = indexes(d);
  assert.equal(migrate(d), SCHEMA_VERSION);
  assert.deepEqual(indexes(d), before);
  assert.equal(version(d), SCHEMA_VERSION);
});

test('step 3 adds requests.allow (NULL for old rows); a second run changes nothing', () => {
  const d = open(V07 + SCHEMA);
  d.exec('PRAGMA user_version = 2');
  d.prepare('INSERT INTO requests(ts, ip, status) VALUES (1, ?, 200)').run('1.2.3.4');
  assert.equal(migrate(d), SCHEMA_VERSION);
  const cols = (d.prepare('PRAGMA table_info(requests)').all() as { name: string }[]).map((c) => c.name);
  assert.ok(cols.includes('allow'));
  assert.equal((d.prepare('SELECT allow FROM requests').get() as { allow: string | null }).allow, null);
  assert.equal(migrate(d), SCHEMA_VERSION);
});

test('step 4 marks stored "[client …] ModSecurity:" error lines as ModSecurity, leaves real nginx errors alone', () => {
  const d = open(V07 + SCHEMA);
  d.exec('PRAGMA user_version = 3');
  const ins = d.prepare('INSERT INTO nginx_errors(ts, level, msg, client, modsec) VALUES (1, ?, ?, ?, 0)');
  ins.run('error', '[client 192.0.2.16] ModSecurity: Access denied with code 403 (phase 2). [id "949110"], client: 192.0.2.16', '192.0.2.16');
  ins.run('error', 'ModSecurity: Warning. Matched [id "920350"], client: 192.0.2.17', '192.0.2.17');
  ins.run('error', 'upstream timed out (110: Connection timed out), client: 192.0.2.18', '192.0.2.18');
  ins.run('error', 'open() "/srv/ModSecurity: x" failed (2: No such file or directory), client: 192.0.2.19', '192.0.2.19');
  assert.equal(migrate(d), SCHEMA_VERSION);
  const rows = d.prepare('SELECT client, modsec FROM nginx_errors ORDER BY client').all() as { client: string; modsec: number }[];
  assert.deepEqual(rows.map((r) => r.modsec), [1, 1, 0, 0]);
  assert.equal(migrate(d), SCHEMA_VERSION);
});

test('step 5: the Tor exit node list is added once, enabled, and an existing entry for its address is kept', () => {
  const tor = 'https://check.torproject.org/torbulkexitlist';
  const fresh = open(SCHEMA);
  migrate(fresh, 5000);
  const rows = fresh.prepare('SELECT name, url, interval_h, enabled, created_at FROM threat_lists').all() as { url: string; enabled: number; interval_h: number; created_at: number }[];
  assert.equal(rows.length, 1);
  assert.equal(rows[0].url, tor);
  assert.equal(rows[0].enabled, 1);
  assert.equal(rows[0].interval_h, 1);
  assert.equal(rows[0].created_at, 5000);
  // switched off by hand before the step runs: stays off, no second row
  const old = open(SCHEMA);
  old.exec('PRAGMA user_version = 4');
  old.prepare('INSERT INTO threat_lists(name, url, interval_h, enabled, created_at) VALUES (?, ?, 6, 0, 1)').run('Tor (own)', tor);
  migrate(old);
  const kept = old.prepare('SELECT name, enabled FROM threat_lists').all() as { name: string; enabled: number }[];
  assert.deepEqual(kept.map((r) => ({ ...r })), [{ name: 'Tor (own)', enabled: 0 }]);
  // a database without threat_lists (user-only test databases) is left alone
  assert.equal(migrate(v07WithUsers()), SCHEMA_VERSION);
});

test('step 6 adds requests.uar and requests.bot (NULL for old rows); a second run changes nothing', () => {
  // a database of v0.13.0: requests without the two columns, schema version 5
  const d = open(V07 + SCHEMA.replace(/,\n  uar INTEGER,[^\n]*\n  bot TEXT[^\n]*\n/, '\n'));
  d.exec('ALTER TABLE requests ADD COLUMN allow TEXT; PRAGMA user_version = 5');
  const before = (d.prepare('PRAGMA table_info(requests)').all() as { name: string }[]).map((c) => c.name);
  assert.ok(!before.includes('uar') && !before.includes('bot'));
  d.prepare('INSERT INTO requests(ts, ip, status) VALUES (1, ?, 200)').run('192.0.2.4');
  assert.equal(migrate(d), SCHEMA_VERSION);
  const cols = d.prepare('PRAGMA table_info(requests)').all() as { name: string; type: string; notnull: number }[];
  assert.deepEqual(cols.filter((c) => c.name === 'uar' || c.name === 'bot').map((c) => [c.name, c.type, c.notnull]), [['uar', 'INTEGER', 0], ['bot', 'TEXT', 0]]);
  assert.deepEqual({ ...(d.prepare('SELECT uar, bot FROM requests').get() as object) }, { uar: null, bot: null });
  d.prepare("INSERT INTO requests(ts, ip, status, uar, bot) VALUES (2, '192.0.2.5', 403, 2, 'c')").run();
  assert.equal(migrate(d), SCHEMA_VERSION);
  assert.equal((d.prepare('SELECT COUNT(*) AS n FROM requests WHERE bot = ?').get('c') as { n: number }).n, 1);
});

test('a new database has uar and bot from the base schema, and the steps run through on it', () => {
  const d = open(SCHEMA);
  assert.equal(migrate(d), SCHEMA_VERSION);
  const cols = (d.prepare('PRAGMA table_info(requests)').all() as { name: string }[]).map((c) => c.name);
  for (const c of ['allow', 'uar', 'bot']) assert.equal(cols.filter((x) => x === c).length, 1, c);
  // a database without the requests table (tests of the user steps) is left alone
  assert.equal(migrate(v07WithUsers()), SCHEMA_VERSION);
});

test('cordonLogPath: mounts and log files of the stack before Cordon 1.0 get the new names, others stay', () => {
  assert.equal(cordonLogPath('/edge/logs/edge.access.log'), '/cordon/logs/cordon.access.log');
  assert.equal(cordonLogPath('/edge/logs/edge.error.log.1'), '/cordon/logs/cordon.error.log.1');
  assert.equal(cordonLogPath('/edge/logs/modsec_audit.log'), '/cordon/logs/modsec_audit.log');
  assert.equal(cordonLogPath('/edge/fail2ban/fail2ban.log'), '/cordon/fail2ban/fail2ban.log');
  assert.equal(cordonLogPath('/data/edge.access.log'), '/data/edge.access.log');
});

test('step 8 (Cordon 1.0): read positions, ban history and service alerts follow the new names; a second run changes nothing', () => {
  const d = open(V07 + SCHEMA);
  d.exec('PRAGMA user_version = 7');
  const off = d.prepare('INSERT INTO offsets(file, ino, pos) VALUES (?, ?, ?)');
  off.run('/edge/logs/edge.access.log', '11', 500);
  off.run('/edge/fail2ban/fail2ban.log', '12', 70);
  off.run('/edge/logs/edge.error.log', '13', 9);
  off.run('/cordon/logs/cordon.error.log', '13', 40); // the new monitor already read on: its position wins
  const ev = d.prepare("INSERT INTO f2b_events(ts, jail, action, ip) VALUES (1, ?, 'ban', '203.0.113.9')");
  for (const j of ['edge-probe', 'edge-trap', 'edge-recidive', 'sshd', 'edge']) ev.run(j);
  const al = d.prepare("INSERT INTO alert_state(key, event, subject, active, since, data) VALUES (?, 'service_down', ?, 1, 1, '{}')");
  al.run('service_down|edge-nginx', 'edge-nginx');
  al.run('service_down|my-app', 'my-app');
  assert.equal(migrate(d), SCHEMA_VERSION);
  const offs = d.prepare('SELECT file, ino, pos FROM offsets ORDER BY file').all();
  assert.deepEqual(offs.map((o) => ({ ...o })), [
    { file: '/cordon/fail2ban/fail2ban.log', ino: '12', pos: 70 },
    { file: '/cordon/logs/cordon.access.log', ino: '11', pos: 500 },
    { file: '/cordon/logs/cordon.error.log', ino: '13', pos: 40 },
  ]);
  const jails = (d.prepare('SELECT jail FROM f2b_events ORDER BY id').all() as { jail: string }[]).map((r) => r.jail);
  assert.deepEqual(jails, ['cordon-probe', 'cordon-trap', 'cordon-recidive', 'sshd', 'edge']);
  const keys = (d.prepare('SELECT key, subject FROM alert_state ORDER BY key').all() as { key: string; subject: string }[]).map((r) => `${r.key}=${r.subject}`);
  assert.deepEqual(keys, ['service_down|cordon-nginx=cordon-nginx', 'service_down|my-app=my-app']);
  assert.equal(migrate(d), SCHEMA_VERSION);
});

test('step 10: values of cookies and passwords disappear from stored WAF hits', () => {
  const d = open(SCHEMA);
  d.exec(`CREATE TABLE IF NOT EXISTS waf (id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, unique_id TEXT, ip TEXT NOT NULL, cc TEXT, method TEXT, uri TEXT, http_code INTEGER, rule_id TEXT NOT NULL, msg TEXT, severity TEXT, data TEXT, matched TEXT);`);
  const ins = d.prepare("INSERT INTO waf(ts, ip, rule_id, data, matched) VALUES (1, '198.51.100.7', '942100', ?, ?)");
  ins.run('Matched Data: s&sos found within REQUEST_COOKIES:session: geheim', 'detected SQLi using libinjection.');
  ins.run('Matched Data: s&sos found within ARGS:q: 1 or 1', 'detected SQLi using libinjection.');
  ins.run(null, "Matched \"Operator `Rx' with parameter `x' against variable `ARGS:password' (Value: `geheim' )");
  ins.run(null, null);
  assert.equal(migrate(d), SCHEMA_VERSION);
  const rows = d.prepare('SELECT data, matched FROM waf ORDER BY id').all() as { data: string | null; matched: string | null }[];
  assert.equal(rows.length, 4);
  assert.doesNotMatch(JSON.stringify(rows), /geheim/);
  assert.match(rows[0].data!, /REQUEST_COOKIES:session/);
  assert.equal(rows[1].data, 'Matched Data: s&sos found within ARGS:q: 1 or 1');
  assert.match(rows[2].matched!, /ARGS:password/);
  assert.equal(rows[3].data, null);
});

test('step 16: the host column of a WAF hit is added once; rows from before have none', () => {
  const d = open(SCHEMA);
  d.exec(`CREATE TABLE IF NOT EXISTS waf (id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, ip TEXT NOT NULL, rule_id TEXT NOT NULL);
    INSERT INTO waf(ts, ip, rule_id) VALUES (1, '198.51.100.7', '911100'); PRAGMA user_version = 15;`);
  assert.equal(migrate(d), SCHEMA_VERSION);
  assert.deepEqual({ ...d.prepare('SELECT ts, host FROM waf').get() }, { ts: 1, host: null });
  d.exec('PRAGMA user_version = 15'); // the column exists already (new database): nothing to do
  assert.equal(migrate(d), SCHEMA_VERSION);
});
