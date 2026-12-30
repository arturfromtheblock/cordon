// Encrypted backup: backup.sh, backup-store.sh and restore.sh from start to finish. Runs the real scripts in throwaway
// folders with the real age, tar, node and python3; `docker` is a stand-in that runs the containers' commands here, with
// their folders (/out, /tmp, the databases) pointed at the test folder.
// Run: node --test 'monitor/control/test/*.test.mjs'   (needs age; on GitHub it is installed, elsewhere skipped)
import { after, before, test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { DatabaseSync } from 'node:sqlite';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const ROOT = new URL('../../../', import.meta.url).pathname;
const has = (c) => spawnSync('sh', ['-c', `command -v ${c}`]).status === 0;
const skip = has('age') && has('age-keygen') && has('python3') ? false : 'age is not installed';
if (skip && process.env.CI) throw new Error('age and python3 are needed for this test');

let base, repo, bin, env, key, pub, target;
const p = (...a) => path.join(repo, ...a);
const read = (...a) => fs.readFileSync(p(...a), 'utf8');
const put = (file, text, mode = 0o600, dir = repo) => { const f = path.join(dir, file); fs.mkdirSync(path.dirname(f), { recursive: true }); fs.writeFileSync(f, text, { mode }); };
const run = (script, args = [], o = {}) => { const r = spawnSync('sh', [path.join(o.dir ?? repo, script), ...args], { env: { ...env, ...o.env }, encoding: 'utf8', input: o.input ?? '', cwd: o.cwd ?? base }); return { code: r.status, out: r.stdout + r.stderr }; };
const conf = (t = target, r = pub) => put('data/agent/backup.env', `RECIPIENT=${r}\nTARGET=${t}\nSINCE=2026-01-01T00:00:00Z\n`);
const files = (d = target) => fs.readdirSync(d).sort();
const state = (n) => { try { return JSON.parse(read('data/agent', n)); } catch { return null; } };
const SCRIPTS = ['.env.example', 'monitor/.env.example', 'backup.sh', 'restore.sh', 'monitor/db-export.mjs', 'monitor/db-check.mjs', 'monitor/login-export.mjs', 'fail2ban/db-export.py', 'fail2ban/jail.d/cordon.local', 'monitor/control/backup-store.sh', 'monitor/control/Dockerfile'];
const fresh = (name) => { const d = path.join(base, name); for (const f of SCRIPTS) { fs.mkdirSync(path.dirname(path.join(d, f)), { recursive: true }); fs.copyFileSync(path.join(ROOT, f), path.join(d, f)); } return d; };

before(() => {
  if (skip) return;
  base = fs.mkdtempSync(path.join(os.tmpdir(), 'cordon-backup-'));
  bin = path.join(base, 'bin'); target = path.join(base, 'NAS Backup'); fs.mkdirSync(bin); fs.mkdirSync(target);
  repo = fresh('stack');
  const stub = (name, body) => fs.writeFileSync(path.join(bin, name), `#!/bin/bash\n${body}\n`, { mode: 0o755 });
  // containers: "inspect" says what runs (STOPPED names one that does not); exec and run execute the command here
  stub('docker', String.raw`
case "$1 $2" in
  "image inspect") exit 0 ;;
  "container inspect") [ -n "$FRESH" ] && exit 1; exit 0 ;;
esac
if [ "$1" = inspect ]; then
  n="\${@: -1}"
  # like the real one: without "container" an image of that name counts too (it is there once restore.sh has built it)
  if [ -n "$FRESH" ]; then [ "$*" = "inspect cordon-control" ] && exit 0; exit 1; fi
  case "$*" in *cordon.version*) echo v1.1.2 ;; *State.Running*) [ "$STOPPED" = "$n" ] && echo false || echo true ;; esac
  exit 0
fi
if [ "$1" = info ]; then echo "$BASE/docker-root"; exit 0; fi
if [ "$1" = exec ]; then
  shift; [ "$1" = -i ] && shift; shift
  [ -n "$CUT" ] && { "$@" | head -c 5000; exit 0; }
  exec "$@"
fi
if [ "$1" = run ]; then
  shift; entry=; out=
  while [ $# -gt 0 ]; do case $1 in
    --rm|-i|--read-only) shift ;;
    --name|--network|--user|--cap-drop|--cap-add|--security-opt|--tmpfs) shift 2 ;;
    --mount) out=\${2#*source=}; out=\${out%%,target=*}; shift 2 ;;
    --entrypoint) entry=$2; shift 2 ;;
    *) break ;;
  esac; done
  shift
  t=$(mktemp -d "$BASE/tmp.XXXXXX"); export CORDON_OUT="$out" CORDON_TMP="$t" STATE_DIR="$out" TMP_DIR="$t"
  if [ -n "$SENDER_DIES" ] && [ "$3" = store ]; then head -c 3000 | "$entry" "$@"; rc=$?; else "$entry" "$@"; rc=$?; fi
  rm -rf "\${t:?}"; exit $rc
fi
exit 1`.replaceAll('\\$', '$'));
  stub('id', '[ "$1" = -u ] && { echo 0; exit 0; }; exec /usr/bin/id "$@"');
  stub('chown', 'echo "$*" >> "$HOME/chown.log"'); // giving files away needs root
  env = { PATH: `${bin}:${process.env.PATH}`, HOME: base, BASE: base, TMPDIR: base, DATA_DIR: p('monitor/data'), F2B_DB: p('data/fail2ban/db/fail2ban.sqlite3') };
  const k = execFileSync('age-keygen', { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] });
  key = k.match(/^AGE-SECRET-KEY-1\S+$/m)[0]; pub = k.match(/age1\S+/)[0];

  // an installation with a little of everything
  put('.env', 'CORDON_IP=192.0.2.10\nLAN_PARENT=nope0\nPAGES_DIR=./own pages/set\nDESEC_TOKEN=token-stack\n');
  put('monitor/.env', 'MONITOR_IP=192.0.2.11\nMONITOR_PARENT=nope0\nMONITOR_SECRET=secret-monitor\n');
  put('docker-compose.override.yml', 'services: {}\n', 0o644);
  put('own pages/set/__error-403.html', '<p>403</p>', 0o644);
  put('fail2ban/jail.d/zz-policy.local', '[x]\n', 0o644);
  put('data/control/sites.json', '{"sites":[]}', 0o644);
  put('data/agent/cert-state.json', '{}'); put('data/agent/update-job.json', '{"kind":"install"}'); put('data/agent/update.log', 'x');
  put('data/agent/dns.json', '{"provider":"desec"}'); fs.mkdirSync(p('data/acme'), { mode: 0o700 }); // access to the DNS provider: root only, also after a restore
  put('data/acme/account.conf', "ACCOUNT_EMAIL='x'\n"); put('data/certs/fullchain.pem', 'CERT'); put('data/certs/monitor/privkey.pem', 'KEY');
  put('data/sitecerts/shop/fullchain.pem', 'CERT2'); put('data/ingest/shop/server.key', 'KEY2'); put('data/blocklist/manual.conf', '198.51.100.7 1;\n', 0o644);
  // a folder name with a line break: in a list of names it would read "data/control"
  fs.mkdirSync(p('data/blocklist/x\ndata')); fs.symlinkSync('/nowhere', p('data/blocklist/x\ndata/control'));
  put('data/logs/cordon.access.log', 'log'); put('data/geo/allow.conf', 'geo');
  fs.symlinkSync('/etc/passwd', p('data/certs/planted.pem')); // what a container could leave behind
  fs.mkdirSync(p('monitor/data'), { recursive: true });
  const d = new DatabaseSync(p('monitor/data/monitor.db'));
  d.exec(`PRAGMA journal_mode = WAL; PRAGMA user_version = 11;
    CREATE TABLE users(id INTEGER PRIMARY KEY, email TEXT NOT NULL UNIQUE COLLATE NOCASE); CREATE TABLE passkeys(id TEXT, user_id INTEGER REFERENCES users(id));
    CREATE TABLE roles(id INTEGER PRIMARY KEY, name TEXT); CREATE TABLE sessions(id TEXT); CREATE TABLE requests(ts INTEGER, uri TEXT); CREATE INDEX requests_ts ON requests(ts);
    CREATE UNIQUE INDEX "roles name" ON roles(name); CREATE TABLE IF NOT EXISTS later_table(x TEXT);
    INSERT INTO users VALUES (1, 'a@example.com'), (2, 'b@example.com'); INSERT INTO passkeys VALUES ('k', 1); INSERT INTO roles VALUES (1, 'Admin');
    INSERT INTO sessions VALUES ('s'); INSERT INTO requests VALUES (1, '/x?token=in-request'); INSERT INTO later_table VALUES ('kept');`);
  d.close();
  // the sign-in service: settings and people as files, passkeys as a copy of its database
  put('data/agent/login.json', '{"mail":{"pass":"secret-mail"}}'); put('data/login/config/configuration.yml', '{"x":1}\n', 0o640); put('data/login/config/users.yml', '{"users":{}}\n');
  fs.mkdirSync(p('data/login/state')); const l = new DatabaseSync(p('data/login/state/db.sqlite3')); l.exec("CREATE TABLE webauthn_credentials(username TEXT); INSERT INTO webauthn_credentials VALUES ('anna')"); l.close();
  fs.mkdirSync(p('data/login/run'));
  fs.mkdirSync(p('data/fail2ban/db'), { recursive: true });
  const f = new DatabaseSync(p('data/fail2ban/db/fail2ban.sqlite3')); f.exec("CREATE TABLE bips(ip TEXT); INSERT INTO bips VALUES ('198.51.100.9')"); f.close();
});
after(() => { if (base) fs.rmSync(base, { recursive: true, force: true }); });

test('not set up: says so and changes nothing', { skip }, () => {
  const r = run('backup.sh');
  assert.equal(r.code, 3); assert.match(r.out, /not set up yet/);
  assert.equal(state('backup-failed.json'), null);
});

test('a backup: one encrypted file, readable only with the private key, no leftovers', { skip }, () => {
  conf();
  const r = run('backup.sh');
  assert.equal(r.code, 0, r.out);
  const [name] = files(); assert.equal(files().length, 1); assert.match(name, /^cordon-\d{8}-\d{6}\.age$/);
  const raw = fs.readFileSync(path.join(target, name), 'latin1');
  assert.match(raw, /^age-encryption\.org\/v1/);
  for (const s of ['token-stack', 'secret-monitor', 'secret-mail', 'a@example.com']) assert.ok(!raw.includes(s), s);
  assert.deepEqual(fs.readdirSync(p('data/.cordon-work')), []);
  const ok = state('backup-ok.json'); assert.equal(ok.file, name); assert.equal(ok.size, fs.statSync(path.join(target, name)).size); assert.ok(Date.now() - Date.parse(ok.at) < 60000);
});

test('restore.sh --check: tells what is in it, changes nothing', { skip }, () => {
  const before = execFileSync('sh', ['-c', 'find . -type f -exec sha256sum {} + | sort'], { cwd: repo, encoding: 'utf8' });
  const r = run('restore.sh', ['--check', path.join(target, files()[0])], { input: `${key}\n` });
  assert.equal(r.code, 0, r.out);
  assert.match(r.out, /2 people, 1 passkeys, 1 roles/); assert.match(r.out, /2 certificates/); assert.match(r.out, /Version +v1\.1\.2/); assert.match(r.out, /Nothing was changed/);
  assert.ok(!r.out.includes(key));
  assert.equal(execFileSync('sh', ['-c', 'find . -type f -exec sha256sum {} + | sort'], { cwd: repo, encoding: 'utf8' }), before);
});

test('restore: refused where Cordon is set up; complete in a fresh copy', { skip }, () => {
  const file = path.join(target, files()[0]);
  const no = run('restore.sh', [file], { input: `${key}\n` });
  assert.equal(no.code, 1); assert.match(no.out, /already set up/); assert.match(no.out, /Nothing was changed/);
  const alsoNo = run('restore.sh', [file], { dir: fresh('running'), input: `${key}\n` }); // containers exist
  assert.equal(alsoNo.code, 1); assert.match(alsoNo.out, /cordon-nginx/);

  // parts that can run commands as root: named, and only with a "yes"
  const ask = fresh('ask'), a = run('restore.sh', [file], { dir: ask, env: { FRESH: '1' }, input: `${key}\nno\n` });
  assert.equal(a.code, 1); assert.match(a.out, /commands as root[^]*docker-compose\.override\.yml[^]*Not restored/); assert.ok(!fs.existsSync(path.join(ask, '.env')));

  const dir = fresh('new'); put('key.txt', `# created: x\n${key}\n`, 0o600, base);
  const r = run('restore.sh', [path.relative(base, file), '--key-file', 'key.txt'], { dir, env: { FRESH: '1' }, input: 'yes\n' });
  assert.equal(r.code, 0, r.out);
  assert.match(r.out, /no network interface "nope0"/);
  const same = ['.env', 'monitor/.env', 'docker-compose.override.yml', 'own pages/set/__error-403.html', 'fail2ban/jail.d/zz-policy.local', 'data/control/sites.json',
    'data/agent/cert-state.json', 'data/agent/dns.json', 'data/acme/account.conf', 'data/certs/fullchain.pem', 'data/certs/monitor/privkey.pem',
    'data/sitecerts/shop/fullchain.pem', 'data/ingest/shop/server.key', 'data/blocklist/manual.conf',
    'data/agent/login.json', 'data/login/config/configuration.yml', 'data/login/config/users.yml'];
  for (const f of same) {
    assert.equal(fs.readFileSync(path.join(dir, f), 'utf8'), read(f), f);
    assert.equal(fs.statSync(path.join(dir, f)).mode, fs.statSync(p(f)).mode, f);
  }
  assert.equal(fs.statSync(path.join(dir, 'data/acme')).mode & 0o777, 0o700);
  const since = fs.readFileSync(path.join(dir, 'data/agent/backup.env'), 'utf8').match(/^SINCE=(.*)$/m)[1];
  assert.ok(Date.now() - Date.parse(since) < 60000, 'the message about missing backups counts from the restore');
  for (const f of ['data/agent/update-job.json', 'data/agent/update.log', 'data/agent/backup-ok.json', 'data/logs', 'data/geo']) assert.ok(!fs.existsSync(path.join(dir, f)), f);
  // links stay behind (some versions of tar unpack them as a small file with the target's name in it)
  for (const f of ['data/certs/planted.pem', 'data/blocklist/x\ndata/control']) assert.ok(!fs.lstatSync(path.join(dir, f), { throwIfNoEntry: false })?.isSymbolicLink(), f);
  const d = new DatabaseSync(path.join(dir, 'monitor/data/monitor.db'));
  const n = (t) => d.prepare(`SELECT count(*) AS n FROM ${t}`).get().n;
  assert.deepEqual([n('users'), n('passkeys'), n('later_table'), n('sessions'), n('requests')], [2, 1, 1, 0, 0]);
  assert.equal(d.prepare('PRAGMA user_version').get().user_version, 11);
  assert.throws(() => d.exec("INSERT INTO users(email) VALUES ('A@example.com')"), /UNIQUE/); // rules and indexes came along
  d.close();
  const f = new DatabaseSync(path.join(dir, 'data/fail2ban/db/fail2ban.sqlite3')); assert.equal(f.prepare('SELECT ip FROM bips').get().ip, '198.51.100.9'); f.close();
  const l = new DatabaseSync(path.join(dir, 'data/login/state/db.sqlite3')); assert.equal(l.prepare('SELECT username FROM webauthn_credentials').get().username, 'anna'); l.close();
  assert.equal(fs.statSync(path.join(dir, 'data/login/state/db.sqlite3')).mode & 0o777, 0o600); assert.match(fs.readFileSync(path.join(base, 'chown.log'), 'utf8'), /^8201:101 data\/login\/state\/db\.sqlite3 data\/login\/state$/m);
  assert.ok(!fs.existsSync(path.join(dir, 'data/login/run')), 'the socket is not part of it');
  assert.deepEqual(fs.readdirSync(path.join(dir, 'data/.cordon-work')), []);
});

test('sign-in service: a database that cannot be copied is named, the backup is made without it', { skip }, () => {
  const db = p('data/login/state/db.sqlite3'), was = fs.readFileSync(db);
  for (const plant of [() => fs.writeFileSync(db, 'broken'.repeat(200)), () => fs.symlinkSync('/etc/passwd', db)]) {
    fs.rmSync(db); plant();
    const r = run('backup.sh'); assert.equal(r.code, 0, r.out); assert.match(r.out, /NOTE: the database of the sign-in service/);
  }
  fs.rmSync(db); fs.writeFileSync(db, was);
  assert.doesNotMatch(run('backup.sh').out, /NOTE: the database/);
});

test('wrong key, damaged file, another file: refused with the reason, nothing changed', { skip }, () => {
  const file = path.join(target, files()[0]);
  const other = execFileSync('age-keygen', { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).match(/^AGE-SECRET-KEY-1\S+$/m)[0];
  const dir = fresh('refused');
  const go = (f, k) => run('restore.sh', [f], { dir, env: { FRESH: '1' }, input: `${k}\n` });
  assert.match(go(file, other).out, /does not belong to this backup/);
  assert.match(go(file, 'hello').out, /not a private key/);
  const data = fs.readFileSync(file);
  const bad = path.join(base, 'bad.age');
  const flipped = Buffer.from(data); flipped[data.length - 20] ^= 1; fs.writeFileSync(bad, flipped); assert.match(go(bad, key).out, /damaged or incomplete/);
  fs.writeFileSync(bad, data.subarray(0, data.length - 1000)); assert.match(go(bad, key).out, /damaged or incomplete/);
  fs.writeFileSync(bad, 'text'); assert.match(go(bad, key).out, /not an encrypted backup/);
  // made by someone else who knows the public key: paths that backup.sh never collects
  const evil = path.join(base, 'evil');
  put('cordon-backup/manifest', 'cordon-backup 1\ncreated x\nversion v1.1.2\npages \n', 0o600, evil); put('deploy.sh', 'evil', 0o755, evil); put('.env', 'x', 0o600, evil);
  execFileSync('sh', ['-c', `tar -C "${evil}" -c . | sed '' > "${base}/e.tar"; tar -C "${evil}" -cf "${base}/e.tar" cordon-backup deploy.sh .env; age -r ${pub} -o "${bad}.2" "${base}/e.tar"`]);
  assert.match(go(`${bad}.2`, key).out, /Unexpected in the backup: deploy\.sh[\s\S]*not made by backup\.sh/);
  // a link among the known paths never ends up as a link in the restored folder
  put('monitor/.env', 'x', 0o600, evil); put('data/certs/a.pem', 'A', 0o600, evil); fs.symlinkSync('/etc/passwd', path.join(evil, 'data/certs/b.pem'));
  fs.copyFileSync(p('monitor/data/monitor.db'), path.join(evil, 'cordon-backup/monitor.db'));
  execFileSync('sh', ['-c', `tar -C "${evil}" -cf "${base}/l.tar" cordon-backup .env monitor data; age -r ${pub} -o "${bad}.3" "${base}/l.tar"`]);
  const linked = fresh('linked'), l = run('restore.sh', [`${bad}.3`], { dir: linked, env: { FRESH: '1' }, input: `${key}\nyes\n` });
  assert.equal(l.code, 0, l.out); assert.equal(fs.readFileSync(path.join(linked, 'data/certs/a.pem'), 'utf8'), 'A');
  assert.ok(!fs.lstatSync(path.join(linked, 'data/certs/b.pem'), { throwIfNoEntry: false })?.isSymbolicLink());
  assert.deepEqual(fs.readdirSync(dir).sort(), ['.env.example', 'backup.sh', 'data', 'fail2ban', 'monitor', 'restore.sh']);
  assert.deepEqual(fs.readdirSync(path.join(dir, 'data/.cordon-work')), []);
});

test('dashboard stopped, folder missing or forbidden, cut-off copy: clear error, no file, reason kept for the dashboard', { skip }, () => {
  const n = files().length;
  const bad = (code, text, o) => { const r = run('backup.sh', [], o); assert.equal(r.code, 1, r.out); assert.match(r.out, text); assert.equal(state('backup-failed.json').code, code); assert.equal(files().length, n); assert.deepEqual(fs.readdirSync(p('data/.cordon-work')), []); };
  bad('monitor', /dashboard .* is not running/, { env: { STOPPED: 'cordon-monitor' } });
  bad('database', /could not be copied/, { env: { CUT: '1' } });
  conf(path.join(base, 'not there')); bad('missing', /does not exist/);
  fs.mkdirSync(path.join(base, 'docker-root/x/merged'), { recursive: true }); fs.mkdirSync(p('backups'));
  for (const t of [p('data/control'), p('monitor/data'), p('backups'), path.join(base, 'docker-root/x/merged'), '/etc', '/', 'relative']) { conf(t); bad('folder', /folder of the system|not an absolute path/); }
  fs.symlinkSync(p('monitor/data'), path.join(base, 'link')); conf(path.join(base, 'link')); bad('folder', /folder of the system or of Cordon/);
  fs.rmdirSync(p('backups'));
  conf(); bad('store', /did not arrive completely/, { env: { SENDER_DIES: '1' } });
  conf(target, 'age1nonsense'); bad('key', /no valid public key/);
  assert.ok(state('backup-ok.json'), 'the last good backup is still known');
  conf(); const r = run('backup.sh', [], { env: { STOPPED: 'cordon-fail2ban' } });
  assert.equal(r.code, 0, r.out); assert.match(r.out, /NOTE: Fail2Ban is not running/); assert.equal(state('backup-failed.json'), null);
});

test('default folder; the last one of each of 30 days stays, other files are never touched', { skip }, () => {
  const dir = p('data/backups'); fs.mkdirSync(dir, { recursive: true });
  for (let i = 1; i <= 31; i++) for (const h of ['02', '14']) fs.writeFileSync(path.join(dir, `cordon-202001${String(i).padStart(2, '0')}-${h}0000.age`), 'old');
  for (const f of ['cordon-notes.age', 'other.txt', 'cordon-20200101-000001.age.txt']) fs.writeFileSync(path.join(dir, f), 'mine');
  conf('');
  const mine = () => files(dir).filter((f) => /^cordon-\d{8}-\d{6}\.age$/.test(f));
  for (let i = 0; i < 2; i++) { const r = run('backup.sh'); assert.equal(r.code, 0, r.out); }
  const kept = mine();
  // two today count as one day: many runs in a row do not push out the older days
  assert.equal(kept.length, 30); assert.equal(kept[0], 'cordon-20200103-140000.age'); assert.equal(kept.at(-1), state('backup-ok.json').file);
  for (const f of ['cordon-notes.age', 'other.txt', 'cordon-20200101-000001.age.txt']) assert.ok(fs.existsSync(path.join(dir, f)), f);
  assert.match(run('backup.sh', ['--list']).out, /cordon-20200131-140000\.age/);
});

test('approve: key and folder from the dashboard count only after a yes on the server', { skip }, () => {
  const other = path.join(base, 'second'); fs.mkdirSync(other, { recursive: true });
  const next = (t, r = pub) => put('data/agent/backup-new.env', `RECIPIENT=${r}\nTARGET=${t}\nSINCE=2026-01-01T00:00:00Z\n`);
  const env1 = () => { try { return read('data/agent/backup.env'); } catch { return null; } };
  fs.rmSync(p('data/agent/backup.env')); next(other);
  let r = run('backup.sh'); assert.equal(r.code, 3); assert.match(r.out, /--approve/);
  r = run('backup.sh', ['--approve'], { input: 'no\n' }); assert.equal(r.code, 1); assert.ok(r.out.includes(pub) && r.out.includes(other)); assert.match(r.out, /private key stored/);
  assert.equal(run('backup.sh', ['--approve']).code, 1); assert.equal(env1(), null); assert.deepEqual(files(other), []);
  r = run('backup.sh', ['--approve'], { input: 'yes\n' }); assert.equal(r.code, 0, r.out);
  assert.ok(env1().includes(`RECIPIENT=${pub}\nTARGET=${other}\nSINCE=2`)); assert.equal(files(other).length, 1); assert.ok(!fs.existsSync(p('data/agent/backup-new.env')));
  assert.equal(run('backup.sh', ['--approve']).code, 3, 'nothing waits any more');
  // a folder that cannot be used is refused here, and the one in use stays
  next(p('data/control')); r = run('backup.sh', ['--approve'], { input: 'yes\n' }); assert.equal(r.code, 1); assert.match(r.out, /Not approved/); assert.ok(env1().includes(other));
  // only the folder changes: no question about the key
  next(target); r = run('backup.sh', ['--approve'], { input: 'yes\n' }); assert.equal(r.code, 0, r.out); assert.doesNotMatch(r.out, /private key/);
  // what waits is not part of a backup
  next(other); assert.equal(run('backup.sh').code, 0); assert.ok(env1().includes(target));
  fs.rmSync(p('data/agent/backup-new.env'));
});

test('restore: .env lines that are more than a value, missing parts and odd text are named', { skip }, () => {
  const make = (name, edit) => {
    const d = path.join(base, name), file = path.join(target, files().at(-1)), k = path.join(base, 'k.txt'); fs.mkdirSync(d); fs.writeFileSync(k, key);
    execFileSync('sh', ['-c', `age -d -i "${k}" "${file}" | tar -xf - -C "${d}"`]); edit(d);
    execFileSync('sh', ['-c', `cd "${d}" && tar -cf - .env * | age -r ${pub} -o "${d}.age"`]); return `${d}.age`;
  };
  const check = (f) => run('restore.sh', ['--check', f], { input: `${key}\n` });
  let r = check(make('shell', (d) => { fs.rmSync(path.join(d, 'docker-compose.override.yml')); const m = path.join(d, 'cordon-backup/manifest');
    fs.writeFileSync(m, fs.readFileSync(m, 'utf8').replace('has docker-compose.override.yml\n', ''));
    fs.writeFileSync(path.join(d, '.env'), `# note $(x)\nA=1\nB="a b" # why\nC='$x'\nD=\nE=$(id)\nF="\`id\`"\nG=1 id\nid\nH=1;id\nI=a@b.example/x:1,2\n`); }));
  assert.equal(r.code, 0, r.out); assert.match(r.out, /\.env, line 6 7 8 9 10 *\n/); assert.doesNotMatch(r.out, /override/);
  r = check(make('less', (d) => fs.rmSync(path.join(d, 'data/control'), { recursive: true })));
  assert.equal(r.code, 1); assert.match(r.out, /incomplete, missing: data\/control/);
  r = check(make('esc', (d) => fs.writeFileSync(path.join(d, 'x\u001b[2Jy'), ''))); assert.equal(r.code, 1); assert.ok(!r.out.includes('\u001b'));
});

test('restore: names, folders and acme.sh files Cordon does not write are named or refused', { skip }, () => {
  let n = 0;
  const make = (edit) => {
    const d = path.join(base, `odd${n++}`), k = path.join(base, 'k2.txt'); fs.mkdirSync(d); fs.writeFileSync(k, key);
    execFileSync('sh', ['-c', `age -d -i "${k}" "${path.join(target, files().at(-1))}" | tar -xf - -C "${d}"`]);
    fs.writeFileSync(path.join(d, '.env'), 'TZ=UTC\n'); fs.writeFileSync(path.join(d, 'monitor/.env'), '');
    edit(d);
    execFileSync('sh', ['-c', `cd "${d}" && tar -cf - .env * | age -r ${pub} -o "${d}.age"`]); return `${d}.age`;
  };
  const check = (f) => run('restore.sh', ['--check', f], { input: `${key}\n` });
  const env2 = (text) => (d) => fs.appendFileSync(path.join(d, '.env'), text);
  assert.doesNotMatch(check(make(() => {})).out, /\.env|data\/acme/);
  assert.doesNotMatch(check(make(env2('COMPOSE_FILE=docker-compose.yml:docker-compose.hosted.yml\n'))).out, /\.env/);
  assert.match(check(make(env2('PATH=/tmp/x\nCOMPOSE_FILE=evil.yml\nPAGES_DIR=/etc\n'))).out, /commands as root[^]*  \.env: PATH COMPOSE_FILE PAGES_DIR/);
  assert.match(check(make((d) => fs.appendFileSync(path.join(d, 'monitor/.env'), 'CORDON_DATA_DIR=/\n'))).out, /monitor\/\.env: CORDON_DATA_DIR/);
  const acme = (text, f = 'x_ecc/x.conf') => (d) => { const p2 = path.join(d, 'data/acme', f); fs.mkdirSync(path.dirname(p2), { recursive: true }); fs.writeFileSync(p2, text); };
  const reload = (c) => `Le_PreHook=''\nLe_ReloadCmd='__ACME_BASE64__START_${Buffer.from(c).toString('base64')}__ACME_BASE64__END_'\n`;
  const own = [...fs.readFileSync(path.join(ROOT, 'cert.sh'), 'utf8').matchAll(/--reloadcmd "((?:[^"\\]|\\.)*)"/g)].map((m) => m[1].replace(/\\(.)/g, '$1'));
  assert.equal(own.length, 2);
  for (const c of [...own, 'chown 101:101 /certs/x/privkey.pem /certs/x/fullchain.pem; chmod 600 /certs/x/privkey.pem; chmod 644 /certs/x/fullchain.pem']) assert.doesNotMatch(check(make(acme(reload(c)))).out, /data\/acme/, c);
  for (const bad of [reload('chmod 600 /certs/a; id'), reload('echo $(id)'), "Le_PreHook='id'\n", 'A=$(id)\n']) assert.match(check(make(acme(bad))).out, /commands as root[^]*data\/acme\/x_ecc\/x\.conf/, bad);
  assert.match(check(make(acme('id\n', 'dnsapi/x.sh'))).out, /data\/acme\/dnsapi\/x\.sh/);
  const jail = (text) => (d) => fs.writeFileSync(path.join(d, 'fail2ban/jail.d/zz-x.local'), text);
  assert.doesNotMatch(check(make(jail('[DEFAULT]\nbantime = 5m\nignoreip = 192.0.2.1\n'))).out, /jail\.d/);
  for (const bad of ['[a]\nignorecommand = id\n', '[a]\n  action = x\n', '[a]\nbanaction: x\n', '[INCLUDES]\nbefore = /tmp/x\n']) assert.match(check(make(jail(bad))).out, /commands as root[^]*  fail2ban\/jail\.d\/zz-x\.local/, bad);
  // later backups stay readable for the owner of this key only
  assert.doesNotMatch(check(make(() => {})).out, /another key/);
  const other = execFileSync('age-keygen', { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).match(/age1\S+/)[0];
  const envFile = (d) => path.join(d, 'data/agent/backup.env');
  for (const f of [(s) => s.replace(pub, other), (s) => `${s}RECIPIENT=${other}\n`]) assert.match(check(make((d) => fs.writeFileSync(envFile(d), f(fs.readFileSync(envFile(d), 'utf8'))))).out, /backup\.env: later backups would open with another key/);
  // own error pages: a folder of the operator, never a file and never something the fresh copy has
  const pages = (name, dir) => (d) => { const m = path.join(d, 'cordon-backup/manifest'); fs.writeFileSync(m, `${fs.readFileSync(m, 'utf8').replace(/^(?:pages .*|has own pages.*)\n/gm, '')}pages ${name}\n`);
    fs.rmSync(path.join(d, 'own pages'), { recursive: true }); if (dir) { fs.mkdirSync(path.join(d, name)); fs.writeFileSync(path.join(d, name, 'x'), 'x'); } else fs.writeFileSync(path.join(d, name), 'x'); };
  assert.match(check(make(pages('setup.sh', false))).out, /unexpected folder \(setup\.sh\)/);
  const there = fresh('there'); fs.mkdirSync(path.join(there, 'modsecurity'));
  const r = run('restore.sh', [make(pages('modsecurity', true))], { dir: there, env: { FRESH: '1' }, input: `${key}\nyes\n` });
  assert.equal(r.code, 1); assert.match(r.out, /unexpected folder \(modsecurity\)/);
});

test('unencrypted leftovers of a killed run are removed', { skip }, () => {
  for (const n of ['backup.old', 'restore.old', 'backup.now']) put(`data/.cordon-work/${n}/cordon-backup/monitor.db`, 'x');
  const old = new Date(Date.now() - 3 * 3600000); for (const n of ['backup.old', 'restore.old']) fs.utimesSync(p('data/.cordon-work', n), old, old);
  assert.equal(run('backup.sh').code, 0); assert.deepEqual(fs.readdirSync(p('data/.cordon-work')), ['backup.now']);
  fs.rmSync(p('data/.cordon-work/backup.now'), { recursive: true });
});

test('own error pages that restore.sh would refuse are left out with a note', { skip }, () => {
  const keep = read('.env');
  for (const dir of ['nginx/pages-own', 'pages@2x', 'größe']) {
    put(`${dir}/x.html`, 'x'); put('.env', keep.replace(/^PAGES_DIR=.*$/m, `PAGES_DIR=./${dir}`));
    const r = run('backup.sh'); assert.equal(r.code, 0, r.out); assert.match(r.out, /NOTE: own error pages/);
    assert.equal(run('restore.sh', ['--check', path.join(target, files().at(-1))], { input: `${key}\n` }).code, 0);
  }
  put('.env', keep);
});
