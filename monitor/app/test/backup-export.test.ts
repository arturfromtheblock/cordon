// The copy of the database for the encrypted backup (monitor/db-export.mjs), taken from the real schema with foreign keys
// on, the way the dashboard runs it – and the check restore.sh makes on it (monitor/db-check.mjs). Dummy data only.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { SCHEMA } from '../lib/db.ts';
import { migrate, ROLE_ADMIN, SCHEMA_VERSION } from '../lib/schema.ts';

const MONITOR = path.join(import.meta.dirname, '..', '..');
const FROM_LOGS = ['requests', 'requests_hourly', 'requests_hourly_state', 'waf', 'waf_watch', 'f2b_events', 'site_signins', 'nginx_errors', 'offsets', 'sessions', 'login_failures', 'webauthn_challenges'];
const tables = (d: DatabaseSync) => (d.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name").all() as { name: string }[]).map((r) => r.name);
const count = (d: DatabaseSync, t: string) => (d.prepare(`SELECT COUNT(*) AS n FROM "${t}"`).get() as { n: number }).n;

test('export: every table of the schema is in the copy, people and roles with content, logs and sessions empty', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cordon-export-test-'));
  const live = new DatabaseSync(path.join(dir, 'monitor.db'));
  live.exec('PRAGMA journal_mode = WAL'); live.exec(SCHEMA); migrate(live);
  live.prepare('INSERT INTO users(id, email, pw_hash, must_change, created_at, updated_at, role_id) VALUES (1, ?, ?, 0, 0, 0, ?)').run('a@example.test', 'x', ROLE_ADMIN);
  live.prepare("INSERT INTO settings(key, value) VALUES ('k', 'v')").run();
  live.prepare("INSERT INTO login_failures(ts, email, ip) VALUES (1, 'a@example.test', '192.0.2.1')").run();
  live.prepare("INSERT INTO f2b_events(ts, jail, action, ip) VALUES (1, 'cordon-probe', 'ban', '192.0.2.1')").run();
  live.prepare("INSERT INTO site_signins(ts, site, host, ip, cc, status, ok) VALUES (1, 'app', 'app.example.test', '192.0.2.1', NULL, 200, 1)").run();
  for (const t of FROM_LOGS) assert.ok(tables(live).includes(t), `${t} is not a table any more – correct EMPTY in db-export.mjs`);

  const r = spawnSync(process.execPath, ['--no-warnings', '--input-type=module', '-'], { input: fs.readFileSync(path.join(MONITOR, 'db-export.mjs')), env: { ...process.env, DATA_DIR: dir }, maxBuffer: 50 * 1024 * 1024 });
  assert.equal(r.status, 0, r.stderr.toString());
  assert.equal(r.stderr.toString().trim().split('\n').at(-1), `ok ${createHash('sha256').update(r.stdout).digest('hex')} ${r.stdout.length}`);
  const file = path.join(dir, 'copy.db');
  fs.writeFileSync(file, r.stdout);
  const copy = new DatabaseSync(file, { readOnly: true });
  assert.deepEqual(tables(copy), tables(live));
  for (const t of tables(live)) assert.equal(count(copy, t), FROM_LOGS.includes(t) ? 0 : count(live, t), t);
  assert.equal(count(copy, 'users'), 1); assert.ok(count(copy, 'roles') >= 3);
  assert.equal((copy.prepare('PRAGMA user_version').get() as { user_version: number }).user_version, SCHEMA_VERSION);
  assert.deepEqual(copy.prepare('PRAGMA foreign_key_check').all(), []);
  copy.close(); live.close();
  const check = spawnSync(process.execPath, ['--no-warnings', path.join(MONITOR, 'db-check.mjs')], { input: r.stdout, encoding: 'utf8', env: { ...process.env, CORDON_TMP: dir } });
  assert.equal(check.status, 0, check.stdout + check.stderr);
  assert.match(check.stdout, /^1 people/);
});
