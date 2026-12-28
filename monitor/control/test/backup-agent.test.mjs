// The agent's side of the backup: target folder, stored key, when a backup is due, and the private key that is shown once.
// Run: node --test 'monitor/control/test/*.test.mjs'
import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { spawn } from 'node:child_process';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { backupDue, checkTarget, formatConf, parseConf, parseFailed, parseKeygen, parseOk } from '../backup.mjs';

const PUB = `age1${'q'.repeat(58)}`, PUB2 = `age1${'z'.repeat(58)}`;
const KEY = `AGE-SECRET-KEY-1${'Q'.repeat(58)}`, KEY2 = `AGE-SECRET-KEY-1${'Z'.repeat(58)}`;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

test('target folder: default, absolute paths, nothing that leads elsewhere', () => {
  for (const v of ['', null, undefined]) assert.equal(checkTarget(v), '');
  assert.equal(checkTarget('/volume1/Backup Cordon/'), '/volume1/Backup Cordon');
  assert.equal(checkTarget(' /volume2/Sicherung für später '), '/volume2/Sicherung für später');
  for (const bad of ['/', '//', 'relative', './x', '/a/../etc', '/a/./b', '/a//b', '/etc', '/etc/cron.d', '/proc/1', '/usr/local', '/a\nTARGET=/b', '/a,b', '/a"b', "/a'b", '/a\\b', '/a\u202eb', 7, {}, `/${'x'.repeat(400)}`]) {
    assert.throws(() => checkTarget(bad), (e) => e.status === 400 && e.code === 'folder', JSON.stringify(bad));
  }
  assert.equal(checkTarget('/etcetera'), '/etcetera');
});

test('backup.env: written and read back; a damaged one counts as not set up', () => {
  const c = { recipient: PUB, target: '/volume1/Backup Cordon', since: '2026-12-28T03:00:00.000Z' };
  assert.deepEqual(parseConf(formatConf(c)), c);
  assert.deepEqual(parseConf(`RECIPIENT=${PUB}\n`), { recipient: PUB, target: '', since: null });
  for (const bad of ['', null, 'RECIPIENT=', 'RECIPIENT=age1short', `RECIPIENT=${KEY}`]) assert.equal(parseConf(bad), null);
});

test('age-keygen output; an unexpected one never ends up in the error', () => {
  assert.deepEqual(parseKeygen(`# created: 2026-12-28T03:00:00Z\n# public key: ${PUB}\n${KEY}\n`), { identity: KEY, recipient: PUB });
  for (const bad of ['', KEY, `# public key: ${PUB}\n`]) assert.throws(() => parseKeygen(bad), (e) => !e.message.includes('AGE-SECRET'));
});

test('results of backup.sh: only well-formed values', () => {
  const ok = { at: '2026-12-28T03:00:00Z', file: 'cordon-20261228-030000.age', size: 7 };
  assert.deepEqual(parseOk(ok), { ...ok, at: '2026-12-28T03:00:00.000Z' });
  for (const bad of [null, {}, { ...ok, file: '../x' }, { ...ok, size: '7' }, { ...ok, at: 'x' }]) assert.equal(parseOk(bad), null);
  assert.equal(parseFailed({ at: ok.at, code: 'missing' }).code, 'missing'); assert.equal(parseFailed({ at: ok.at, code: '<b>' }).code, 'other'); assert.equal(parseFailed(null), null);
});

test('due: once a day after two, catches up, waits after a failure', () => {
  const at = (d, h, m = 0) => new Date(2026, 11, d, h, m).getTime(), j = (t) => ({ at: new Date(t).toISOString() });
  assert.equal(backupDue({}, at(28, 1)), true, 'none yet');
  assert.equal(backupDue({ ok: j(at(27, 2)) }, at(28, 1, 50)), false);
  assert.equal(backupDue({ ok: j(at(27, 2)) }, at(28, 2, 5)), true, 'the next night');
  assert.equal(backupDue({ ok: j(at(28, 2, 5)) }, at(28, 23)), false, 'only one per day');
  assert.equal(backupDue({ ok: j(at(27, 23)) }, at(28, 2, 5)), true, 'made by hand yesterday evening');
  assert.equal(backupDue({ ok: j(at(25, 2)) }, at(28, 0, 10)), true, 'server was off');
  assert.equal(backupDue({ ok: j(at(27, 2)), failed: j(at(28, 2, 5)) }, at(28, 4)), false, 'just failed');
  assert.equal(backupDue({ ok: j(at(27, 2)), failed: j(at(28, 2, 5)) }, at(28, 5, 10)), true, 'three hours later');
  assert.equal(backupDue({ ok: j(at(27, 2)), tried: at(28, 2, 5) }, at(28, 2, 20)), false, 'started, no result yet');
  assert.equal(backupDue({ failed: j(at(27, 2)) }, at(28, 2)), true);
  assert.equal(backupDue({ ok: j(at(30, 2)) }, at(28, 3)), true, 'clock was wrong');
});

function mockDocker(sock, st) {
  const srv = http.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', () => {
      const send = (code, o) => { res.statusCode = code; res.setHeader('Content-Type', 'application/json'); res.end(o === undefined ? '' : JSON.stringify(o)); };
      if (req.url.startsWith('/containers/cordon-control/json')) return send(200, { State: { Running: true }, Config: { Image: 'cordon-control:latest' },
        Mounts: [{ Destination: st.agentDir, Source: '/host/cordon/data/agent' }, { Destination: '/cordon/f2b-jail', Source: '/host/cordon/fail2ban/jail.d' }] });
      if (req.url.startsWith('/containers/cordon-updater/json')) return st.updater ? send(200, st.updater) : send(404, { message: 'no such container' });
      if (req.method === 'POST' && req.url.startsWith('/containers/create?name=cordon-updater')) { st.created.push(JSON.parse(body).Cmd.slice(12)); st.updater = { State: { Running: false } }; return send(201, { Id: 'u' }); }
      if (req.method === 'POST' && req.url === '/containers/cordon-updater/start') { st.updater.State = { Running: true, Status: 'running', StartedAt: new Date().toISOString() }; return send(204); }
      if (req.method === 'DELETE' && req.url.startsWith('/containers/cordon-updater')) { st.updater = null; return send(204); }
      if (req.method === 'POST' && /restart|start|stop/.test(req.url)) { st.actions.push(req.url); return send(204); }
      if (req.url.startsWith('/images/prune')) { st.pruned = true; return send(200, {}); }
      if (/^\/containers\/[^/]+\/json/.test(req.url)) return send(200, { State: { Status: 'running', Running: true }, Config: { Image: 'x' } });
      send(200, {});
    });
  });
  return new Promise((r) => srv.listen(sock, () => r(srv)));
}

test('agent: set up shows the private key once and keeps it nowhere; runs, results, nightly start', async (t) => {
  const dir = mkdtempSync(path.join(tmpdir(), 'cordon-bak-'));
  for (const d of ['ctl', 'agent', 'bl', 'bin']) mkdirSync(path.join(dir, d));
  const agentDir = path.join(dir, 'agent'), sock = path.join(dir, 'docker.sock');
  const keygen = (k, p) => { const f = path.join(dir, 'bin', 'age-keygen'); writeFileSync(f, `#!/bin/sh\nprintf '# created: x\\n# public key: ${p}\\n${k}\\n'\n`); chmodSync(f, 0o755); };
  keygen(KEY, PUB);
  const st = { updater: null, created: [], actions: [], agentDir };
  const srv = await mockDocker(sock, st);
  const port = 23100 + Math.floor(Math.random() * 800);
  const TOKEN = 'test-token-'.padEnd(40, 'x');
  let out = '';
  const start = (extra = {}) => { const a = spawn(process.execPath, [new URL('../server.mjs', import.meta.url).pathname], {
    env: { ...process.env, PATH: `${dir}/bin:${process.env.PATH}`, DOCKER_SOCKET: sock, CONTROL_TOKEN: TOKEN, PORT: String(port), CONTROL_DIR: path.join(dir, 'ctl'), AGENT_DIR: agentDir,
      BLOCKLIST_DIR: path.join(dir, 'bl'), F2B_JAIL_DIR: '/cordon/f2b-jail', UPDATE_WATCH_MS: '200', ...extra }, stdio: ['ignore', 'pipe', 'pipe'] });
    a.stdout.on('data', (c) => { out += c; }); a.stderr.on('data', (c) => { out += c; }); return a; };
  let agent = start();
  t.after(() => { agent.kill(); srv.close(); });
  const call = async (method, p, body) => { const r = await fetch(`http://127.0.0.1:${port}${p}`, { method, headers: { Authorization: `Bearer ${TOKEN}`, 'Content-Type': 'application/json' }, body: body ? JSON.stringify({ by: 'a@example.com', ...body }) : undefined }); return { status: r.status, data: await r.json() }; };
  const up = async () => { for (let i = 0; i < 50; i++) { try { await call('GET', '/health'); return; } catch { await sleep(100); } } };
  await up();
  const conf = () => readFileSync(path.join(agentDir, 'backup.env'), 'utf8');

  let r = await call('GET', '/backup');
  assert.equal(r.data.configured, false); assert.equal(r.data.defaultTarget, '/host/cordon/data/backups');
  assert.equal((await call('POST', '/backup/run', {})).status, 409);
  assert.equal((await call('POST', '/backup/target', { target: '/volume1/b' })).status, 409);
  assert.equal((await call('POST', '/backup/setup', { target: '/etc' })).status, 400);
  assert.ok(!existsSync(path.join(agentDir, 'backup.env')));

  r = await call('POST', '/backup/setup', { target: '/volume1/Backup Cordon', recipient: PUB2 });
  assert.equal(r.status, 200); assert.equal(r.data.identity, KEY); assert.equal(r.data.recipient, PUB, 'a key from outside is ignored');
  // root has not approved it on the server yet: not in use
  const waits = () => { try { return readFileSync(path.join(agentDir, 'backup-new.env'), 'utf8'); } catch { return ''; } };
  const approve = () => { writeFileSync(path.join(agentDir, 'backup.env'), waits(), { mode: 0o600 }); rmSync(path.join(agentDir, 'backup-new.env')); };  // what backup.sh --approve does
  assert.ok(!existsSync(path.join(agentDir, 'backup.env')));
  r = await call('GET', '/backup'); assert.equal(r.data.configured, false); assert.deepEqual(r.data.pending, { recipient: PUB, target: '/volume1/Backup Cordon' });
  assert.equal((await call('POST', '/backup/run', {})).status, 409);
  assert.match(waits(), /TARGET=\/volume1\/Backup Cordon\n/); assert.equal(statSync(path.join(agentDir, 'backup-new.env')).mode & 0o777, 0o600);
  approve();
  r = await call('GET', '/backup');
  assert.equal(r.data.configured, true); assert.equal(r.data.recipient, PUB); assert.ok(r.data.since); assert.ok(!JSON.stringify(r.data).includes(KEY));

  // a second key only on purpose
  keygen(KEY2, PUB2);
  assert.equal((await call('POST', '/backup/setup', { target: '' })).status, 409); assert.ok(conf().includes(PUB));
  r = await call('POST', '/backup/setup', { target: '', replace: true }); assert.equal(r.data.identity, KEY2);
  assert.equal((await call('POST', '/backup/target', { target: '/volume3/x' })).status, 200);
  assert.match(waits(), new RegExp(`RECIPIENT=${PUB2}\nTARGET=/volume3/x\nSINCE=2`)); assert.ok(conf().includes(PUB) && !conf().includes(PUB2), 'the dashboard alone changes neither key nor folder');
  assert.equal((await call('POST', '/backup/discard', {})).status, 200); assert.equal((await call('GET', '/backup')).data.pending, null);
  // only the folder; choosing the one in use again leaves nothing waiting
  await call('POST', '/backup/target', { target: '/volume4/y' }); assert.match(waits(), new RegExp(`RECIPIENT=${PUB}\nTARGET=/volume4/y`));
  await call('POST', '/backup/target', { target: '/volume1/Backup Cordon' }); assert.equal(waits(), ''); assert.ok(conf().includes('/volume1/Backup Cordon'));

  // a run: fixed script, no input; the update card stays quiet and containers can still be switched meanwhile
  r = await call('POST', '/backup/run', {}); assert.equal(r.status, 202);
  assert.deepEqual(st.created.at(-1), ['/host/cordon', './backup.sh', '', '/host/cordon/data/agent/backup.log']);
  assert.equal((await call('GET', '/backup')).data.running, true); assert.equal((await call('GET', '/update/status')).data.running, false);
  assert.equal((await call('POST', '/update/pull', {})).status, 409);
  assert.equal((await call('POST', '/containers/cordon-fail2ban/restart', {})).status, 200); assert.equal((await call('POST', '/self/cordon-monitor/restart', {})).status, 409);
  // killed without a result: noted as failed
  st.updater.State = { Running: false, Status: 'exited', ExitCode: 137, StartedAt: '2026-12-28T03:00:00Z' };
  r = await call('GET', '/backup'); assert.equal(r.data.running, false); assert.equal(r.data.failed.code, 'other'); assert.ok(!st.pruned, 'no images are removed after a backup');
  // the reason backup.sh gives wins
  await call('POST', '/backup/run', {}); writeFileSync(path.join(agentDir, 'backup-failed.json'), JSON.stringify({ at: new Date().toISOString(), code: 'missing' }));
  st.updater.State = { Running: false, Status: 'exited', ExitCode: 1, StartedAt: '2026-12-28T03:00:00Z' };
  assert.equal((await call('GET', '/backup')).data.failed.code, 'missing');

  // during an update everything waits
  await call('POST', '/update/pull', {}); assert.equal((await call('POST', '/containers/cordon-fail2ban/restart', {})).status, 409); assert.equal((await call('POST', '/backup/run', {})).status, 409);
  st.updater.State = { Running: false, Status: 'exited', ExitCode: 0, StartedAt: '2026-12-28T03:00:00Z' }; await call('GET', '/update/status');

  // nightly: started by the agent itself when none is there yet
  writeFileSync(path.join(agentDir, 'backup-failed.json'), JSON.stringify({ at: '2026-01-01T00:00:00Z', code: 'missing' }));
  agent.kill(); await sleep(200); st.created = []; st.updater = null; agent = start({ BACKUP_TICK_MS: '300' }); await up();
  for (let i = 0; i < 40 && !st.created.some((c) => c[1] === './backup.sh'); i++) await sleep(100);
  assert.ok(st.created.some((c) => c[1] === './backup.sh'));

  // the private keys are in no file and in no log line
  for (const f of readdirSync(agentDir, { recursive: true })) { const p = path.join(agentDir, f); if (statSync(p).isFile()) assert.ok(!readFileSync(p, 'utf8').includes('AGE-SECRET'), f); }
  assert.ok(!out.includes('AGE-SECRET')); assert.match(out, /key created, waits for approval/);
});
