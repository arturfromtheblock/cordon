// Regular check for new versions: the setting (update-check.json) and what the running agent does with it; and that the "off"
// files of a new installation stay in force when the agent starts. Run: node --test 'monitor/control/test/*.test.mjs'
import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { spawn } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { autoCheckConf, autoCheckRuns, checkAutoCheck } from '../update-check.mjs';

const TOKEN = 'test-token-'.padEnd(40, 'x');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

test('no file = on as before, off only when it says so, damaged = off', () => {
  assert.deepEqual(autoCheckConf(null), { enabled: true });
  assert.deepEqual(autoCheckConf({ enabled: false }), { enabled: false });
  assert.deepEqual(autoCheckConf({ enabled: true, x: 1 }), { enabled: true });
  for (const j of [null, [], 'on', {}, { enabled: 1 }]) assert.deepEqual(autoCheckConf(j, true), { enabled: false });
  for (const b of [null, {}, { enabled: 'yes' }, []]) assert.equal(checkAutoCheck(b), null);
  assert.deepEqual(checkAutoCheck({ enabled: false, by: 'x' }), { enabled: false });
  assert.equal(autoCheckRuns({ enabled: false }, { enabled: true }), true, 'the nightly firewall update needs the result');
  assert.equal(autoCheckRuns({ enabled: false }, { enabled: false }), false);
});

async function start(t, prepare = () => {}) {
  const dir = mkdtempSync(path.join(tmpdir(), 'cordon-uc-'));
  for (const d of ['ctl', 'agent', 'bl', 'jail', 'ingest', 'certs']) mkdirSync(path.join(dir, d));
  const f = { ctl: path.join(dir, 'ctl'), agent: path.join(dir, 'agent') };
  prepare(f);
  const sock = path.join(dir, 'docker.sock'), st = { created: 0, updater: null };
  const srv = http.createServer((req, res) => {
    let body = ''; req.on('data', (c) => { body += c; });
    req.on('end', () => {
      const send = (o, code = 200) => { res.statusCode = code; res.setHeader('Content-Type', 'application/json'); res.end(code === 204 ? undefined : JSON.stringify(o)); };
      if (req.url.startsWith('/containers/cordon-control/json')) return send({ State: { Status: 'running', Running: true }, Config: { Image: 'cordon-control:latest' },
        Mounts: [{ Destination: f.agent, Source: '/host/edge/data/agent' }, { Destination: path.join(dir, 'jail'), Source: '/host/edge/fail2ban/jail.d' }] });
      if (req.url.startsWith('/containers/cordon-updater/json')) return st.updater ? send(st.updater) : send({ message: 'no such container' }, 404);
      if (req.url.startsWith('/containers/create?name=cordon-updater')) { st.created++; st.updater = { State: { Status: 'running', Running: true } }; return send({ Id: 'x' }, 201); }
      if (req.method === 'POST' && req.url === '/containers/cordon-updater/start') return send(null, 204);
      if (req.method === 'DELETE') { st.updater = null; return send(null, 204); }
      if (/^\/containers\/[^/]+\/exec/.test(req.url)) return send({ Id: 'e' }, 201);
      if (/^\/exec\/[^/]+\/start/.test(req.url)) return res.end();
      if (/^\/exec\/[^/]+\/json/.test(req.url)) return send({ ExitCode: 0 });
      if (/^\/containers\/[^/]+\/json/.test(req.url)) return send({ State: { Status: 'running', Running: true }, Config: { Image: 'x', Env: [] }, Mounts: [] });
      send({});
    });
  });
  await new Promise((r) => srv.listen(sock, r));
  const port = 25000 + Math.floor(Math.random() * 2000);
  const agent = spawn(process.execPath, [new URL('../server.mjs', import.meta.url).pathname], {
    env: { ...process.env, DOCKER_SOCKET: sock, CONTROL_TOKEN: TOKEN, PORT: String(port), CONTROL_DIR: f.ctl, AGENT_DIR: f.agent, INGEST_DIR: path.join(dir, 'ingest'), SITECERTS_DIR: path.join(dir, 'certs'),
      BLOCKLIST_DIR: path.join(dir, 'bl'), F2B_JAIL_DIR: path.join(dir, 'jail'), HEALTH_TICK_MS: '3600000', UPDATE_CHECK_MS: '1000', UPDATE_WATCH_MS: '200' }, stdio: 'ignore' });
  t.after(() => { agent.kill(); srv.close(); });
  const call = async (method, p, body) => { const r = await fetch(`http://127.0.0.1:${port}${p}`, { method, headers: { Authorization: `Bearer ${TOKEN}`, 'Content-Type': 'application/json' }, body: body ? JSON.stringify(body) : undefined }); return { status: r.status, body: await r.json().catch(() => null) }; };
  for (let i = 0; i < 50; i++) { try { await fetch(`http://127.0.0.1:${port}/health`); break; } catch { await sleep(100); } }
  return { ...f, st, call };
}
const OFF = { 'update-check.json': '{"enabled":false}', 'waf-auto.json': '{"enabled":false,"hour":4}' };
const off = (over = {}) => (f) => { for (const [n, v] of Object.entries({ ...OFF, ...over })) writeFileSync(path.join(f.agent, n), v); };

test('without the file the agent checks by itself, as before', async (t) => {
  const { st, call } = await start(t);
  await sleep(1800); assert.equal(st.created, 1);
  assert.equal((await call('GET', '/update/status')).body.autoCheck, true);
});

test('off: nothing goes out by itself, "Check now" works, switching on starts it', async (t) => {
  const { st, call, agent } = await start(t, off());
  await sleep(2300); assert.equal(st.created, 0);
  assert.equal((await call('GET', '/update/status')).body.autoCheck, false);
  assert.equal((await call('POST', '/update/check', { by: 'a@example.com' })).status, 202); assert.equal(st.created, 1);
  st.updater.State = { Status: 'exited', Running: false, ExitCode: 0, StartedAt: '2026-11-06T14:00:00Z' };
  await call('GET', '/update/status');
  await sleep(1500); assert.equal(st.created, 1);
  assert.equal((await call('POST', '/update/auto-check', { enabled: 'on' })).status, 400);
  assert.equal((await call('POST', '/update/auto-check', { enabled: true, by: 'a@example.com' })).status, 200);
  assert.deepEqual(JSON.parse(readFileSync(path.join(agent, 'update-check.json'), 'utf8')), { enabled: true });
  assert.equal(statSync(path.join(agent, 'update-check.json')).mode & 0o777, 0o600);
  await sleep(1500); assert.equal(st.created, 2);
});

test('off, but the nightly firewall update is on: the check it needs runs', async (t) => {
  const { st } = await start(t, off({ 'waf-auto.json': '{"enabled":true,"hour":4}' }));
  await sleep(1800); assert.equal(st.created, 1);
});

test('the files of a new installation stay in force: no detection, no ban paths, nothing rewritten', async (t) => {
  // the same files as first_start_off in setup.sh (first-start.test.mjs checks what it writes)
  const { ctl, call } = await start(t, (f) => {
    writeFileSync(path.join(f.ctl, 'detect.json'), JSON.stringify({ version: 1, bots: { attack: false, scraper: false, seo: false, ai: false }, decoyPath: false, decoyNames: [], tripwires: [], watch: false, updated: null, updatedBy: null, paths: {} }));
    writeFileSync(path.join(f.ctl, 'ban-paths.json'), JSON.stringify({ version: 1, rules: [], savedAt: null, by: null }));
  });
  await sleep(700);
  const d = (await call('GET', '/detect')).body;
  assert.deepEqual([d.bots, d.decoyPath, d.watch, d.decoyNames, d.tripwires], [{ attack: false, scraper: false, seo: false, ai: false }, false, false, [], []]);
  assert.deepEqual((await call('GET', '/ban-paths')).body.rules, []);
  assert.deepEqual(readFileSync(path.join(ctl, 'ban-paths.conf'), 'utf8').split('\n').filter((l) => l && !l.startsWith('#')), []);
});
