// Update jobs: helper container spec, version list, one job at a time, only fetched tags.
// Run: node --test 'monitor/control/test/*.test.mjs'
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import http from 'node:http';
import { execFileSync, spawn } from 'node:child_process';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { cleanLog, helperSpec, JOBS, hostPaths, newerThan, parseTags, safeHostPath } from '../updates.mjs';

const TOKEN = 'test-token-'.padEnd(40, 'x');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

test('host paths come only from plain absolute mount sources', () => {
  const self = { Mounts: [{ Destination: '/cordon/agent', Source: '/volume2/docker-ssd/edge/data/agent' }, { Destination: '/cordon/f2b-jail', Source: '/volume2/docker-ssd/edge/fail2ban/jail.d' }] };
  assert.deepEqual(hostPaths(self, { agentDir: '/cordon/agent', jailDir: '/cordon/f2b-jail' }), { edge: '/volume2/docker-ssd/edge', agent: '/volume2/docker-ssd/edge/data/agent' });
  for (const bad of ['relative/path', '/a/../b', '/a b', '/a;rm', '/a/$(x)', '', null, '/a/"b']) assert.equal(safeHostPath(bad), null, String(bad));
  assert.equal(hostPaths({ Mounts: [] }, { agentDir: '/cordon/agent', jailDir: '/cordon/f2b-jail' }), null);
  assert.equal(hostPaths({ Mounts: [{ Destination: '/cordon/agent', Source: '/x/data/agent' }, { Destination: '/cordon/f2b-jail', Source: '/x/other' }] }, { agentDir: '/cordon/agent', jailDir: '/cordon/f2b-jail' }), null);
});

test('the helper runs one of the fixed scripts with the argument as a value, never as shell text', () => {
  const base = { image: 'cordon-control:latest', edge: '/e', agent: '/e/data/agent' };
  const s = helperSpec({ ...base, kind: 'install', arg: 'v1.2.3' });
  assert.deepEqual(s.Cmd.slice(0, 11), ['nsenter', '-t', '1', '-m', '-u', '-n', '-i', '--', '/bin/sh', '-c', 'cd "$1" && exec sh "$2" ${3:+"$3"} > "$4" 2>&1']);
  assert.deepEqual(s.Cmd.slice(11), ['cordon-update', '/e', './deploy.sh', 'v1.2.3', '/e/data/agent/update.log']);
  assert.deepEqual(helperSpec({ ...base, kind: 'backup' }).Cmd.slice(11), ['cordon-update', '/e', './backup.sh', '', '/e/data/agent/backup.log']);
  assert.deepEqual(Object.keys(JOBS), ['check', 'install', 'pull', 'backup', 'waf-auto']);
  assert.deepEqual(helperSpec({ ...base, kind: 'waf-auto' }).Cmd.slice(11), ['cordon-update', '/e', './deploy.sh', '--waf-auto', '/e/data/agent/waf-run.log']);
  // the fixed line really hands over values: no argument for an empty one, nothing is evaluated
  const dir = mkdtempSync(path.join(tmpdir(), 'cordon-cmd-'));
  writeFileSync(path.join(dir, 'x.sh'), 'echo "$#|$1"');
  const run = (arg) => { execFileSync('/bin/sh', ['-c', s.Cmd[10], 'cordon-update', dir, './x.sh', arg, path.join(dir, 'log')]); return readFileSync(path.join(dir, 'log'), 'utf8'); };
  assert.equal(run(''), '0|\n'); assert.equal(run('v1; id'), '1|v1; id\n'); assert.equal(run('$(id)'), '1|$(id)\n');
  assert.equal(s.HostConfig.Privileged, true);
  assert.equal(s.HostConfig.PidMode, 'host');
});

test('parseTags keeps only well-formed lines', () => {
  const out = '== Fetching\nCURRENT v0.8.0-3-gabc123\nTAG v0.9.0\nTAG v0.8.0\nTAG v0.8.0\nTAG v1.0.0; rm -rf /\nTAG latest\nIMAGE fail2ban new\nIMAGE nginx current\nIMAGE evil new\nIMAGE acme maybe\nnoise';
  assert.deepEqual(parseTags(out), { current: 'v0.8.0-3-gabc123', tags: ['v0.9.0', 'v0.8.0'], unsigned: [], images: { fail2ban: 'new', nginx: 'current' }, imageVersions: {} });
  assert.deepEqual(parseTags(''), { current: null, tags: [], unsigned: [], images: {}, imageVersions: {} });
});

test('parseTags: versions without a valid signature are kept apart and never installable', () => {
  const r = parseTags('CURRENT v1.1.2\nUNSIGNED v1.1.4\nv1.1.4: not signed\nTAG v1.1.4\nTAG v1.1.3\nUNSIGNED v1.1.4; id\nUNSIGNED main\nTAG v1.1.2');
  assert.deepEqual(r.tags, ['v1.1.3', 'v1.1.2']);
  assert.deepEqual(r.unsigned, ['v1.1.4']);
});

test('parseTags reads the versions of the images (running, latest), "-" = unknown, odd values dropped', () => {
  const out = 'IMAGE nginx new 1.30.7 1.30.9\nIMAGE acme current 2026-12-14 2026-12-14\nIMAGE node current - 22.24.0\n'
    + 'IMAGE fail2ban new 1.1.1 $(id)\nIMAGE evil new 1 2\nIMAGE nginx2 new 1 2 3';
  const r = parseTags(out);
  assert.deepEqual(r.images, { nginx: 'new', acme: 'current', node: 'current' });
  assert.deepEqual(r.imageVersions, { nginx: { running: '1.30.7', latest: '1.30.9' }, acme: { running: '2026-12-14', latest: '2026-12-14' }, node: { running: null, latest: '22.24.0' } });
});

test('newerThan: only forward, numerically', () => {
  assert.equal(newerThan('v0.10.0', 'v0.9.0'), true);
  assert.equal(newerThan('v0.9.0', 'v0.8.0-3-gabc'), true);
  assert.equal(newerThan('v0.8.0', 'v0.8.0'), false);
  assert.equal(newerThan('v0.7.1', 'v0.8.0'), false);
  assert.equal(newerThan('v1.0.0', 'dev'), false);
  assert.equal(newerThan('v1.0.0;x', 'v0.1.0'), false);
});

test('cleanLog removes colour codes and control characters', () => {
  assert.equal(cleanLog('\x1b[1m== Done\x1b[0m\nok\x07\x00'), '== Done\nok');
  assert.equal(cleanLog('x'.repeat(70000)).length, 65536);
});

function mockDocker(sock, st) {
  const srv = http.createServer((req, res) => {
    st.calls.push(`${req.method} ${req.url}`);
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', () => {
      const send = (code, o) => { res.statusCode = code; res.setHeader('Content-Type', 'application/json'); res.end(o === undefined ? '' : JSON.stringify(o)); };
      if (req.url.startsWith('/containers/cordon-control/json')) return send(200, { State: { Running: true }, Config: { Image: 'cordon-control:latest' },
        Mounts: [{ Destination: st.agentDir, Source: '/host/edge/data/agent' }, { Destination: '/cordon/f2b-jail', Source: '/host/edge/fail2ban/jail.d' }] });
      if (req.url.startsWith('/containers/cordon-updater/json') && st.fail) return send(500, { message: 'busy' });
      if (req.url.startsWith('/containers/cordon-updater/json')) return st.updater ? send(200, st.updater) : send(404, { message: 'no such container' });
      if (req.method === 'POST' && req.url.startsWith('/containers/create?name=cordon-updater')) {
        if (st.updater) return send(409, { message: 'Conflict' });
        st.created = JSON.parse(body); st.updater = { State: { Running: false, ExitCode: 0 } }; return send(201, { Id: 'u' });
      }
      if (req.method === 'POST' && req.url === '/containers/cordon-updater/start') { st.updater.State.Running = true; return send(204); }
      if (req.method === 'DELETE' && req.url.startsWith('/containers/cordon-updater')) { st.updater = null; return send(204); }
      if (req.method === 'POST' && req.url.startsWith('/images/prune')) { st.pruned = (st.pruned || 0) + 1; return send(200, { ImagesDeleted: [{ Deleted: 'sha256:a' }], SpaceReclaimed: 3145728 }); }
      if (req.method === 'POST' && req.url === '/containers/cordon-nginx/start') { st.nginxDown = false; return send(204); }
      if (req.url.startsWith('/containers/cordon-nginx/json') && st.nginxDown) return send(200, { State: { Status: 'exited', Running: false }, Config: { Image: 'x' } });
      if (/^\/containers\/[^/]+\/json/.test(req.url)) return send(200, { State: { Status: 'running', Running: true }, Config: { Image: 'x' } });
      if (/\/stats/.test(req.url)) return send(200, {});
      send(404, { message: 'unknown' });
    });
  });
  return new Promise((r) => srv.listen(sock, () => r(srv)));
}

test('check, install and pull: one job at a time, only fetched tags, result after the helper ends', async (t) => {
  const dir = mkdtempSync(path.join(tmpdir(), 'cordon-upd-'));
  for (const d of ['ctl', 'agent', 'bl', 'jail']) mkdirSync(path.join(dir, d));
  const agentDir = path.join(dir, 'agent');
  const sock = path.join(dir, 'docker.sock');
  const st = { calls: [], updater: null, created: null, agentDir };
  const srv = await mockDocker(sock, st);
  const port = 21000 + Math.floor(Math.random() * 2000);
  const agent = spawn(process.execPath, [new URL('../server.mjs', import.meta.url).pathname], {
    env: { ...process.env, DOCKER_SOCKET: sock, CONTROL_TOKEN: TOKEN, PORT: String(port), CONTROL_DIR: path.join(dir, 'ctl'), AGENT_DIR: agentDir,
      BLOCKLIST_DIR: path.join(dir, 'bl'), F2B_JAIL_DIR: '/cordon/f2b-jail', UPDATE_CHECK_MS: '3600000', APP_VERSION: 'v0.8.5' },
    stdio: 'ignore',
  });
  t.after(() => { agent.kill(); srv.close(); });
  const call = (method, p, body) => fetch(`http://127.0.0.1:${port}${p}`, { method, headers: { Authorization: `Bearer ${TOKEN}`, 'Content-Type': 'application/json' }, body: body ? JSON.stringify(body) : undefined });
  for (let i = 0; i < 50; i++) { try { await call('GET', '/health'); break; } catch { await sleep(100); } }

  // install before any check: no version list → refused, nothing started
  let r = await call('POST', '/update/install', { by: 'a@example.com', tag: 'v0.9.0' });
  assert.equal(r.status, 400);
  assert.equal(st.created, null);

  // check: starts the helper with --tags
  r = await call('POST', '/update/check', { by: 'a@example.com' });
  assert.equal(r.status, 202, await r.text());
  assert.deepEqual(st.created.Cmd.slice(11), ['cordon-update', '/host/edge', './deploy.sh', '--check', '/host/edge/data/agent/update-check.log']);
  // while it runs: a second job is refused
  r = await call('POST', '/update/pull', { by: 'a@example.com' });
  assert.equal(r.status, 409);
  let s = await (await call('GET', '/update/status')).json();
  assert.equal(s.running, true);
  assert.equal(s.job.kind, 'check');

  // the helper ends: output in update.log (written by deploy.sh on the host = the agent folder here)
  writeFileSync(path.join(agentDir, 'update-check.log'), '\x1b[1m== Fetching from GitHub\x1b[0m\nCURRENT v0.8.0\nTAG v0.9.0\nTAG v0.8.3\nTAG v0.8.0\nIMAGE fail2ban new\nIMAGE node current\n');
  st.updater.State = { Status: 'exited', Running: false, ExitCode: 0, StartedAt: '2026-11-03T11:59:00Z', FinishedAt: '2026-11-03T12:00:00Z' };
  s = await (await call('GET', '/update/status')).json();
  assert.equal(s.running, false);
  assert.deepEqual(s.versions.tags, ['v0.9.0', 'v0.8.3', 'v0.8.0']);
  assert.equal(s.versions.failedAt, null);
  assert.deepEqual(s.versions.images, { fail2ban: 'new', node: 'current' });
  assert.equal(s.last, null, 'a check is not an update');
  assert.equal(st.updater, null, 'helper removed after the result was kept');

  // install: only a listed, well-formed tag
  // v0.8.0 is listed but not newer than the running v0.8.0: no downgrade or reinstall through the agent
  // v0.8.3 is newer than the checked current (v0.8.0) but older than the agent's own version (v0.8.5): refused too
  for (const tag of ['v1.0.0', 'v0.9.0; reboot', '$(id)', 7, 'v0.8.0', 'v0.8.3']) {
    r = await call('POST', '/update/install', { by: 'a@example.com', tag });
    assert.equal(r.status, 400, String(tag));
  }
  r = await call('POST', '/update/install', { by: 'a@example.com', tag: 'v0.9.0' });
  assert.equal(r.status, 202);
  assert.equal(st.created.Cmd[14], 'v0.9.0');
  assert.equal(readFileSync(path.join(agentDir, 'update.log'), 'utf8'), '', 'log starts empty for a new job');
  writeFileSync(path.join(agentDir, 'update.log'), '\x1b[1m== Building\x1b[0m\nstep\n');
  s = await (await call('GET', '/update/status')).json();
  assert.equal(s.log, '== Building\nstep\n');

  // no self restart while deploy.sh runs
  assert.equal((await call('POST', '/self/cordon-control/restart', { by: 'a@example.com' })).status, 409);
  assert.equal((await call('POST', '/containers/cordon-nginx/stop', { by: 'a@example.com' })).status, 409);
  assert.equal((await call('POST', '/mode', { by: 'a@example.com', mode: 'off' })).status, 409);
  // Docker does not answer for the helper: still counts as running, nothing is finished or deleted
  st.fail = true;
  s = await (await call('GET', '/update/status')).json();
  assert.equal(s.running, true);
  assert.equal((await call('POST', '/self/cordon-monitor/restart', { by: 'a@example.com' })).status, 409);
  assert.ok(existsSync(path.join(agentDir, 'update-job.json')));
  st.fail = false;

  // failed job → ok false, exit code kept
  st.updater.State = { Status: 'exited', Running: false, ExitCode: 1, StartedAt: '2026-11-03T12:01:00Z' };
  s = await (await call('GET', '/update/status')).json();
  assert.equal(s.last.ok, false);
  assert.equal(s.last.exitCode, 1);
  assert.equal(s.last.target, 'v0.9.0');
  assert.ok(!existsSync(path.join(agentDir, 'update-job.json')));

  // a failed check keeps the list and notes the failure
  r = await call('POST', '/update/check', { by: 'a@example.com' });
  assert.equal(r.status, 202);
  writeFileSync(path.join(agentDir, 'update-check.log'), 'fatal: could not read from remote repository\n');
  st.updater.State = { Status: 'exited', Running: false, ExitCode: 1, StartedAt: '2026-11-03T12:02:00Z' };
  s = await (await call('GET', '/update/status')).json();
  assert.deepEqual(s.versions.tags, ['v0.9.0', 'v0.8.3', 'v0.8.0']);
  assert.ok(s.versions.failedAt);
  assert.equal(s.last.target, 'v0.9.0', 'the last update stays');

  // pull: fixed argument
  r = await call('POST', '/update/pull', { by: 'a@example.com' });
  assert.equal(r.status, 202);
  assert.equal(st.created.Cmd[14], '--pull');
  // created but never started (agent gone in between): not a success
  st.updater.State = { Status: 'created', Running: false, ExitCode: 0, StartedAt: '0001-01-01T00:00:00Z' };
  s = await (await call('GET', '/update/status')).json();
  assert.equal(s.last.kind, 'pull');
  assert.equal(s.last.ok, false);
  assert.equal(s.last.exitCode, null);
  assert.equal((await fetch(`http://127.0.0.1:${port}/update/status`)).status, 401);
});

test('a finished job is picked up without anyone asking: helper removed, unused images pruned after install/pull only', async (t) => {
  const dir = mkdtempSync(path.join(tmpdir(), 'cordon-updw-'));
  for (const d of ['ctl', 'agent', 'bl']) mkdirSync(path.join(dir, d));
  const agentDir = path.join(dir, 'agent');
  const sock = path.join(dir, 'docker.sock');
  const st = { calls: [], updater: null, created: null, agentDir };
  const srv = await mockDocker(sock, st);
  const port = 23000 + Math.floor(Math.random() * 2000);
  const env = { ...process.env, DOCKER_SOCKET: sock, CONTROL_TOKEN: TOKEN, PORT: String(port), CONTROL_DIR: path.join(dir, 'ctl'), AGENT_DIR: agentDir,
    BLOCKLIST_DIR: path.join(dir, 'bl'), F2B_JAIL_DIR: '/cordon/f2b-jail', UPDATE_CHECK_MS: '3600000', UPDATE_WATCH_MS: '200', APP_VERSION: 'v0.8.5' };
  let agent = spawn(process.execPath, [new URL('../server.mjs', import.meta.url).pathname], { env, stdio: 'ignore' });
  t.after(() => { agent.kill(); srv.close(); });
  const call = (method, p, body) => fetch(`http://127.0.0.1:${port}${p}`, { method, headers: { Authorization: `Bearer ${TOKEN}`, 'Content-Type': 'application/json' }, body: body ? JSON.stringify(body) : undefined });
  const up = async () => { for (let i = 0; i < 50; i++) { try { await call('GET', '/health'); return; } catch { await sleep(100); } } };
  const until = async (fn, ms = 3000) => { const end = Date.now() + ms; while (Date.now() < end) { if (fn()) return true; await sleep(50); } return false; };
  await up();

  // check: helper ends → removed by the watcher, no prune (a check changes nothing)
  assert.equal((await call('POST', '/update/check', { by: 'a@example.com' })).status, 202);
  writeFileSync(path.join(agentDir, 'update-check.log'), 'CURRENT v0.8.5\nTAG v0.9.0\n');
  st.updater.State = { Status: 'exited', Running: false, ExitCode: 0, StartedAt: '2026-11-06T14:00:00Z' };
  assert.ok(await until(() => st.updater === null), 'helper of the check removed without a status call');
  assert.equal(st.pruned || 0, 0);

  // pull: the agent is replaced while the helper runs (deploy.sh recreates it) – the new agent watches the job again
  assert.equal((await call('POST', '/update/pull', { by: 'a@example.com' })).status, 202);
  agent.kill(); await sleep(200);
  agent = spawn(process.execPath, [new URL('../server.mjs', import.meta.url).pathname], { env, stdio: 'ignore' });
  await up();
  st.updater.State = { Status: 'exited', Running: false, ExitCode: 0, StartedAt: '2026-11-06T14:01:00Z', FinishedAt: '2026-11-06T14:05:00Z' };
  assert.ok(await until(() => st.updater === null), 'helper removed by the restarted agent');
  assert.ok(await until(() => st.pruned === 1), 'unused images pruned once after the pull');
  const last = JSON.parse(readFileSync(path.join(agentDir, 'update-last.json'), 'utf8'));
  assert.equal(last.kind, 'pull');
  assert.equal(last.ok, true);
  assert.ok(!existsSync(path.join(agentDir, 'update-job.json')));
});

test('nightly firewall update: setting, start only with a newer image, result and log, nothing to do keeps the last result', async (t) => {
  const dir = mkdtempSync(path.join(tmpdir(), 'cordon-wafa-'));
  for (const d of ['ctl', 'agent', 'bl']) mkdirSync(path.join(dir, d));
  const agentDir = path.join(dir, 'agent');
  const file = (n) => path.join(agentDir, n);
  const sock = path.join(dir, 'docker.sock');
  const st = { calls: [], updater: null, created: null, agentDir };
  const srv = await mockDocker(sock, st);
  const port = 25000 + Math.floor(Math.random() * 2000);
  const versions = (nginx) => writeFileSync(file('update-versions.json'), JSON.stringify({ current: 'v1.1.3', tags: ['v1.1.3'], images: { nginx }, checkedAt: new Date().toISOString() }));
  versions('current');
  const start = () => spawn(process.execPath, [new URL('../server.mjs', import.meta.url).pathname], { stdio: 'ignore',
    env: { ...process.env, DOCKER_SOCKET: sock, CONTROL_TOKEN: TOKEN, PORT: String(port), CONTROL_DIR: path.join(dir, 'ctl'), AGENT_DIR: agentDir, BLOCKLIST_DIR: path.join(dir, 'bl'),
      F2B_JAIL_DIR: '/cordon/f2b-jail', UPDATE_WATCH_MS: '200', WAF_TICK_MS: '300', APP_VERSION: 'v1.1.3' } });
  let agent = start();
  t.after(() => { agent.kill(); srv.close(); });
  const call = (method, p, body) => fetch(`http://127.0.0.1:${port}${p}`, { method, headers: { Authorization: `Bearer ${TOKEN}`, 'Content-Type': 'application/json' }, body: body ? JSON.stringify(body) : undefined });
  const up = async () => { for (let i = 0; i < 50; i++) { try { await call('GET', '/health'); return; } catch { await sleep(100); } } };
  const until = async (fn, ms = 15000) => { const end = Date.now() + ms; while (Date.now() < end) { if (fn()) return true; await sleep(50); } return false; };
  const started = () => st.created && st.updater?.State.Running; // created comes first: a State set in between would be lost
  const status = async () => (await call('GET', '/update/status')).json();
  const again = async () => { const gone = once(agent, 'exit'); agent.kill(); await gone; st.created = null; st.updater = null; versions('new'); agent = start(); await up(); };
  await up();

  let s = await status();
  assert.deepEqual(s.waf, { enabled: true, hour: 4, result: null, log: '' });
  for (const bad of [{ enabled: true, hour: 24 }, { enabled: 'on', hour: 3 }, {}]) assert.equal((await call('POST', '/update/waf-auto', bad)).status, 400);
  assert.equal((await call('POST', '/update/waf-auto', { enabled: true, hour: new Date().getHours(), by: 'a@example.com' })).status, 200);
  await sleep(700);
  assert.equal(st.created, null, 'no newer image: nothing starts');

  versions('new');
  assert.ok(await until(started), 'started by itself');
  assert.equal(st.created.Cmd[14], '--waf-auto');
  assert.equal((await call('POST', '/mode', { mode: 'off' })).status, 409, 'nginx is being replaced');
  assert.equal((await call('POST', '/containers/cordon-nginx/restart', {})).status, 409);
  assert.notEqual((await call('POST', '/mode', { mode: 'lockdown' })).status, 409, 'an emergency switch does not wait for it');
  writeFileSync(file('waf-run.log'), '\x1b[1m== Trial\x1b[0m\nrefused\n');
  writeFileSync(file('waf-update.json'), JSON.stringify({ at: new Date().toISOString(), code: 'trial', digest: 'sha256:a', from: '1.30.9+crs4.31.0', to: '1.30.9+crs4.32.0' }));
  st.updater.State = { Status: 'exited', Running: false, ExitCode: 1, StartedAt: '2026-11-06T14:00:00Z' };
  assert.ok(await until(() => existsSync(file('waf-update.log'))));
  s = await status();
  assert.equal(s.waf.result.code, 'trial'); assert.equal(s.waf.result.to, '1.30.9+crs4.32.0');
  assert.equal(s.waf.log, '== Trial\nrefused\n');
  assert.equal(s.last, null, 'not shown as the last update');
  st.created = null; await sleep(700);
  assert.equal(st.created, null, 'once per night');

  // the next night the same image is skipped (exit 0, no new result): the reason and its log stay
  writeFileSync(file('waf-update.json'), JSON.stringify({ at: '2026-01-01T04:00:00Z', code: 'trial', from: '-', to: '-' }));
  await again();
  assert.ok(await until(started));
  writeFileSync(file('waf-run.log'), 'already tried\n');
  st.updater.State = { Status: 'exited', Running: false, ExitCode: 0, StartedAt: '2026-11-06T14:00:00Z' };
  assert.ok(await until(() => st.updater === null));
  s = await status();
  assert.equal(s.waf.result.at, '2026-01-01T04:00:00.000Z'); assert.equal(s.waf.log, '== Trial\nrefused\n');

  // cut off without a result
  await again();
  assert.ok(await until(started));
  writeFileSync(file('waf-run.log'), 'half\n');
  st.nginxDown = true;
  st.updater.State = { Status: 'exited', Running: false, ExitCode: 137, StartedAt: '2026-11-06T14:00:00Z' };
  assert.ok(await until(() => st.updater === null));
  s = await status();
  assert.equal(s.waf.result.code, 'other'); assert.equal(s.waf.log, 'half\n');
  assert.equal(st.nginxDown, false, 'nginx was left stopped: started again');

  // "Update images" by hand was refused as well: message and log belong to the same run
  st.updater = null; st.created = null;
  assert.equal((await call('POST', '/update/pull', {})).status, 202);
  writeFileSync(file('update.log'), 'by hand\n');
  writeFileSync(file('waf-update.json'), JSON.stringify({ at: new Date().toISOString(), code: 'trial', from: '-', to: '-' }));
  st.updater.State = { Status: 'exited', Running: false, ExitCode: 1, StartedAt: '2026-11-06T14:00:00Z' };
  assert.ok(await until(() => st.updater === null));
  s = await status();
  assert.equal(s.waf.result.code, 'trial'); assert.equal(s.waf.log, 'by hand\n');

  // another deploy.sh was running: nothing noted, tried again soon
  writeFileSync(file('waf-update.json'), JSON.stringify({ at: '2026-01-01T04:00:00Z', code: 'trial', from: '-', to: '-' }));
  await again();
  assert.ok(await until(started));
  st.created = null;
  st.updater.State = { Status: 'exited', Running: false, ExitCode: 75, StartedAt: '2026-11-06T14:00:00Z' };
  assert.ok(await until(() => st.created), 'started again');
  assert.equal((await status()).waf.result.code, 'trial');
});
