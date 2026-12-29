// /status must answer without waiting for Docker's stats call (it waits for a second sample, 1–2 s per container):
// the load figures come from the background sampler. Runs the agent against a mock Docker socket whose stats call
// takes 1.5 s. Run: node --test 'monitor/control/test/*.test.mjs'
import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { spawn } from 'node:child_process';
import { mkdtempSync, mkdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

const TOKEN = 'test-token-'.padEnd(40, 'x');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function mockDocker(sock, calls = [], st = {}) {
  const srv = http.createServer((req, res) => {
    calls.push(`${req.method} ${req.url}`);
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', () => handle(req, res, body));
  });
  function handle(req, res, body) {
    const send = (o, ms = 0) => setTimeout(() => { res.setHeader('Content-Type', 'application/json'); res.end(JSON.stringify(o)); }, ms);
    if (req.url.startsWith('/containers/cordon-control/json')) return send({ State: { Status: 'running', Running: true }, Config: { Image: 'cordon-control:latest' }, Mounts: [{ Destination: sock, Source: '/var/run/docker.sock' }] });
    if (req.url.startsWith('/containers/cordon-restarter/json')) { if (st.restarter) return send(st.restarter); res.statusCode = 404; return send({ message: 'no such container' }); }
    if (req.method === 'POST' && req.url.startsWith('/containers/create?name=cordon-restarter')) { st.created = JSON.parse(body); st.restarter = { State: { Running: false } }; res.statusCode = 201; return send({ Id: 'r' }); }
    if (req.method === 'POST' && req.url === '/containers/cordon-restarter/start') { st.restarter.State.Running = true; res.statusCode = 204; return res.end(); }
    if (/^\/containers\/cordon-(?:updater|login)\//.test(req.url)) { res.statusCode = 404; return send({ message: 'no such container' }); }
    if (/^\/containers\/[^/]+\/json/.test(req.url)) return send({ State: { Status: 'running', Running: true, StartedAt: '2026-01-01T00:00:00Z' }, RestartCount: 0, Config: { Image: 'img' } });
    if (/^\/containers\/[^/]+\/stats/.test(req.url)) {
      return send({ cpu_stats: { cpu_usage: { total_usage: 2e9 }, system_cpu_usage: 1e11, online_cpus: 4 }, precpu_stats: { cpu_usage: { total_usage: 1e9 }, system_cpu_usage: 9e10 }, memory_stats: { usage: 5e7, stats: { inactive_file: 1e7 } } }, 1500);
    }
    if (req.method === 'POST' && /^\/containers\/[^/]+\/restart/.test(req.url)) { res.statusCode = 204; return res.end(); }
    res.statusCode = 404; send({ message: 'unknown' });
  }
  return new Promise((r) => srv.listen(sock, () => r(srv)));
}

async function status(port) {
  const t = Date.now();
  const r = await fetch(`http://127.0.0.1:${port}/status`, { headers: { Authorization: `Bearer ${TOKEN}` } });
  return { ms: Date.now() - t, body: await r.json() };
}

test('status answers at once; load figures follow from the background sample', async (t) => {
  const dir = mkdtempSync(path.join(tmpdir(), 'cordon-status-'));
  for (const d of ['ctl', 'agent', 'bl', 'jail']) mkdirSync(path.join(dir, d));
  const sock = path.join(dir, 'docker.sock');
  const srv = await mockDocker(sock);
  const port = 17000 + Math.floor(Math.random() * 2000);
  const agent = spawn(process.execPath, [new URL('../server.mjs', import.meta.url).pathname], {
    env: { ...process.env, DOCKER_SOCKET: sock, CONTROL_TOKEN: TOKEN, PORT: String(port), CONTROL_DIR: path.join(dir, 'ctl'), AGENT_DIR: path.join(dir, 'agent'),
      BLOCKLIST_DIR: path.join(dir, 'bl'), F2B_JAIL_DIR: path.join(dir, 'jail'), STATS_TICK_MS: '1000' },
    stdio: 'ignore',
  });
  t.after(() => { agent.kill(); srv.close(); });
  for (let i = 0; i < 50; i++) { try { await status(port); break; } catch { await sleep(100); } }

  const first = await status(port);
  assert.ok(first.ms < 500, `status took ${first.ms} ms`);
  assert.equal(first.body.containers.length, 3);
  assert.ok(first.body.containers.every((c) => c.running && c.cpu === null && c.memory === null), 'no figures before the first sample');

  await sleep(2200);
  const later = await status(port);
  assert.ok(later.ms < 500, `status took ${later.ms} ms`);
  assert.ok(later.body.containers.every((c) => c.cpu === 40 && c.memory === 4e7), JSON.stringify(later.body.containers));
});

test('dashboard and agent: listed in status, restart runs in a separate helper container; others refused', async (t) => {
  const dir = mkdtempSync(path.join(tmpdir(), 'cordon-self-'));
  for (const d of ['ctl', 'agent', 'bl', 'jail']) mkdirSync(path.join(dir, d));
  const sock = path.join(dir, 'docker.sock');
  const calls = [];
  const mock = {};
  const srv = await mockDocker(sock, calls, mock);
  const port = 19000 + Math.floor(Math.random() * 2000);
  const agent = spawn(process.execPath, [new URL('../server.mjs', import.meta.url).pathname], {
    env: { ...process.env, DOCKER_SOCKET: sock, CONTROL_TOKEN: TOKEN, PORT: String(port), CONTROL_DIR: path.join(dir, 'ctl'), AGENT_DIR: path.join(dir, 'agent'),
      BLOCKLIST_DIR: path.join(dir, 'bl'), F2B_JAIL_DIR: path.join(dir, 'jail') },
    stdio: 'ignore',
  });
  t.after(() => { agent.kill(); srv.close(); });
  for (let i = 0; i < 50; i++) { try { await status(port); break; } catch { await sleep(100); } }

  const st = await status(port);
  assert.deepEqual(st.body.self.map((c) => c.name), ['cordon-monitor', 'cordon-control']);

  const post = (p) => fetch(`http://127.0.0.1:${port}${p}`, { method: 'POST', headers: { Authorization: `Bearer ${TOKEN}`, 'Content-Type': 'application/json' }, body: '{"by":"t@example.com"}' });
  // the restart runs in its own container (cordon-restarter) – the agent never restarts a container of its own stack
  // itself, it would be stopped in the middle (both would stay stopped)
  const r = await post('/self/cordon-control/restart');
  assert.equal(r.status, 202);
  assert.deepEqual(mock.created.Cmd, ['node', '/app/restart.mjs', 'cordon-control']);
  assert.deepEqual(mock.created.HostConfig.Binds, ['/var/run/docker.sock:/var/run/docker.sock']);
  assert.equal(mock.created.HostConfig.NetworkMode, 'none');
  assert.ok(!mock.created.HostConfig.Privileged);
  assert.ok(calls.includes('POST /containers/cordon-restarter/start'));
  await sleep(700);
  assert.ok(!calls.some((c) => /\/containers\/cordon-(control|monitor)\/restart/.test(c)), calls.join('\n'));
  // a second restart while the helper runs is refused
  assert.equal((await post('/self/cordon-monitor/restart')).status, 409);

  assert.equal((await post('/self/cordon-nginx/restart')).status, 403);
  assert.equal((await post('/self/..%2Fx/restart')).status, 404);
  assert.equal((await fetch(`http://127.0.0.1:${port}/self/cordon-monitor/restart`, { method: 'POST' })).status, 401);
});
