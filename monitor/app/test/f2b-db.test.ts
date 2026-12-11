import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { DatabaseSync } from 'node:sqlite';

// Each case runs in a child process with a hard timeout: a blocking open() in SQLite would otherwise hang the test
// runner itself instead of failing.
const here = path.dirname(new URL(import.meta.url).pathname);
const lib = path.join(here, '..', 'lib', 'f2b-db.ts');

// the table as Fail2Ban 1.x creates it (server/database.py)
const F2B_BIPS = `CREATE TABLE bips(ip TEXT NOT NULL, jail TEXT NOT NULL, timeofban INTEGER NOT NULL, bantime INTEGER NOT NULL,
  bancount INTEGER NOT NULL default 1, data JSON, PRIMARY KEY(ip, jail), FOREIGN KEY(jail) REFERENCES jails(name))`;
function makeDb(file: string) {
  const d = new DatabaseSync(file);
  d.exec('CREATE TABLE jails(name TEXT NOT NULL UNIQUE, enabled INTEGER NOT NULL DEFAULT 1)');
  d.exec(F2B_BIPS);
  d.prepare("INSERT INTO jails(name) VALUES ('cordon-probe')").run();
  d.prepare('INSERT INTO bips (ip, jail, timeofban, bantime, bancount) VALUES (?, ?, ?, ?, ?)').run('198.51.100.9', 'cordon-probe', 1793000000, 600, 1);
  d.close();
}

function read(file: string): { ms: number; status: number | null; out: string } {
  const code = `import { readF2bBans } from ${JSON.stringify(lib)};
    const m = readF2bBans(${JSON.stringify(file)});
    process.stdout.write(JSON.stringify([...m.keys()]));`;
  const t = Date.now();
  const r = spawnSync(process.execPath, ['--experimental-strip-types', '--disable-warning=ExperimentalWarning', '--input-type=module', '-e', code],
    { timeout: 4000, encoding: 'utf8', env: { ...process.env, TMPDIR: os.tmpdir() } });
  return { ms: Date.now() - t, status: r.status, out: r.stdout };
}

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cordon-f2b-test-'));

test('reads the bans of a regular database (Fail2Ban schema: jail column), with jail name and ban time', () => {
  const db = path.join(dir, 'ok.sqlite3'); makeDb(db);
  const r = read(db);
  assert.equal(r.status, 0);
  assert.deepEqual(JSON.parse(r.out), ['198.51.100.9']);
  const code = `import { readF2bBans } from ${JSON.stringify(lib)};
    const b = readF2bBans(${JSON.stringify(db)}).get('198.51.100.9');
    process.stdout.write(JSON.stringify([b?.name, b?.bantime]));`;
  const out = execFileSync(process.execPath, ['--experimental-strip-types', '--disable-warning=ExperimentalWarning', '--input-type=module', '-e', code],
    { timeout: 4000, encoding: 'utf8' });
  assert.deepEqual(JSON.parse(out), ['cordon-probe', 600]);
});

test('a FIFO at <db>-journal does not block (SQLite must not open files next to the shared database)', () => {
  const db = path.join(dir, 'journal.sqlite3'); makeDb(db);
  execFileSync('mkfifo', [`${db}-journal`]);
  const r = read(db);
  assert.equal(r.status, 0, `child did not finish in time (${r.ms} ms)`);
  assert.ok(r.ms < 3000);
  assert.deepEqual(JSON.parse(r.out), ['198.51.100.9']);
});

test('a FIFO named "<db> (deleted)" does not block', () => {
  const db = path.join(dir, 'del.sqlite3'); makeDb(db);
  execFileSync('mkfifo', [`${db} (deleted)`]);
  const r = read(db);
  assert.equal(r.status, 0, `child did not finish in time (${r.ms} ms)`);
  assert.deepEqual(JSON.parse(r.out), ['198.51.100.9']);
});

test('a FIFO, a symlink or a missing file instead of the database gives an empty result at once', () => {
  const fifo = path.join(dir, 'fifo.sqlite3'); execFileSync('mkfifo', [fifo]);
  const real = path.join(dir, 'real.sqlite3'); makeDb(real);
  const link = path.join(dir, 'link.sqlite3'); fs.symlinkSync(real, link);
  for (const f of [fifo, link, path.join(dir, 'missing.sqlite3')]) {
    const r = read(f);
    assert.equal(r.status, 0, `${path.basename(f)}: child did not finish in time`);
    assert.deepEqual(JSON.parse(r.out), []);
  }
});

test('garbage instead of a database gives an empty result and leaves no private copy behind', () => {
  const bad = path.join(dir, 'bad.sqlite3'); fs.writeFileSync(bad, 'not a database');
  const before = fs.readdirSync(os.tmpdir()).filter((n) => n.startsWith('cordon-f2b-copy-')).length;
  const r = read(bad);
  assert.equal(r.status, 0);
  assert.deepEqual(JSON.parse(r.out), []);
  const after = fs.readdirSync(os.tmpdir()).filter((n) => n.startsWith('cordon-f2b-copy-')).length;
  assert.equal(after, before);
});

test('a VIEW named bips (recursive, endless) is not run: empty result at once (audit run 5)', () => {
  const v = path.join(dir, 'view.sqlite3');
  const d = new DatabaseSync(v);
  d.exec(`CREATE VIEW bips AS WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c WHERE x < 1000000000000)
          SELECT '198.51.100.9' AS ip, 'cordon-probe' AS name, x AS timeofban, 600 AS bantime, 1 AS bancount FROM c WHERE x = 0`);
  d.close();
  const r = read(v);
  assert.equal(r.status, 0, `blocked or failed (${r.ms} ms)`);
  assert.deepEqual(JSON.parse(r.out), []);
  assert.ok(r.ms < 2000, `took ${r.ms} ms`);
});

test('generated columns are refused; the newest ban per address wins', () => {
  const g = path.join(dir, 'gen.sqlite3');
  const d = new DatabaseSync(g);
  d.exec("CREATE TABLE bips (ip TEXT, name TEXT, timeofban INTEGER, bantime INTEGER AS (timeofban * 2), bancount INTEGER)");
  d.prepare('INSERT INTO bips (ip, name, timeofban, bancount) VALUES (?, ?, ?, ?)').run('198.51.100.9', 'cordon-probe', 1, 1);
  d.close();
  assert.deepEqual(JSON.parse(read(g).out), []);
  const n = path.join(dir, 'newest.sqlite3');
  const e = new DatabaseSync(n);
  e.exec(F2B_BIPS.replace(', FOREIGN KEY(jail) REFERENCES jails(name)', '').replace('PRIMARY KEY(ip, jail)', 'PRIMARY KEY(ip, jail, timeofban)'));
  for (const [jail, t] of [['old', 1], ['new', 3], ['mid', 2]] as const) {
    e.prepare('INSERT INTO bips (ip, jail, timeofban, bantime, bancount) VALUES (?, ?, ?, ?, ?)').run('198.51.100.9', jail, t, 600, 1);
  }
  e.close();
  const code = `import { readF2bBans } from ${JSON.stringify(lib)};
    process.stdout.write(readF2bBans(${JSON.stringify(n)}).get('198.51.100.9')?.name ?? '');`;
  const out = execFileSync(process.execPath, ['--experimental-strip-types', '--disable-warning=ExperimentalWarning', '--input-type=module', '-e', code],
    { timeout: 4000, encoding: 'utf8' });
  assert.equal(out, 'new');
});
