// Protection service in front in the agent, run against a mock Docker socket: files written, tested and put back together, a
// damaged setting changes nothing, newer networks, and the list the early drop spares.
// Run: node --test 'monitor/control/test/*.test.mjs'
import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { spawn } from 'node:child_process';
import { existsSync, mkdtempSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

const TOKEN = 'test-token-'.padEnd(40, 'x');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const NGINX = { Id: 'a'.repeat(64), State: { Status: 'running', Running: true, StartedAt: '2026-01-01T00:00:00Z' }, RestartCount: 0, HostConfig: { Dns: ['198.51.100.53'] },
  Config: { Image: 'img', Env: [] }, Mounts: ['/opt/cordon', '/etc/nginx/blocklist', '/etc/nginx/control'].map((d) => ({ Destination: d, Source: '/srv/cordon' + d })) };
const frame = (s) => { const b = Buffer.from(s), h = Buffer.alloc(8); h[0] = 1; h.writeUInt32BE(b.length, 4); return Buffer.concat([h, b]); };
function mockDocker(sock, st) {
  const execs = new Map();
  let n = 0;
  const srv = http.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', () => {
      const send = (o, code = 200) => { res.statusCode = code; res.setHeader('Content-Type', 'application/json'); res.end(JSON.stringify(o)); };
      let m;
      if (req.url.startsWith('/containers/create?name=cordon-drop')) { st.calls.push('create'); if (st.refuse) return send({ message: 'not allowed' }, 500); const s = JSON.parse(body); st.drop = { Id: 'd'.repeat(64), Config: { Labels: s.Labels, Image: s.Image }, spec: s, State: { Running: false } }; return send({ Id: st.drop.Id }, 201); }
      if (req.url.startsWith('/containers/cordon-drop')) {
        if (!st.drop) return send({ message: 'no such container' }, 404);
        if (req.method === 'DELETE') { st.calls.push('delete'); st.drop = null; return send({}); }
        if (req.url.includes('/start')) { st.calls.push('start'); st.drop.State.Running = true; return send({}); }
        if (req.url.includes('/stop')) { st.calls.push('stop'); st.drop.State.Running = false; return send({}); }
        if (req.url.includes('/logs')) return res.end(frame('[cordon-drop] state: 12 networks, 1 busy addresses, 0 refused\n'));
        return send(st.drop);
      }
      if (req.method === 'POST' && (m = /^\/containers\/([^/]+)\/exec/.exec(req.url))) { const id = `e${++n}`, cmd = JSON.parse(body).Cmd; execs.set(id, cmd); st.cmds.push(cmd.join(' ')); return send({ Id: id }, 201); }
      if (req.method === 'POST' && /^\/exec\/[^/]+\/start/.test(req.url)) { res.statusCode = 200; return res.end(); }
      if ((m = /^\/exec\/([^/]+)\/json/.exec(req.url))) { const c = execs.get(m[1]); return send({ ExitCode: c[0] === 'test' ? 1 : st.bad && c.includes('-t') ? 1 : 0 }); }
      if (/^\/containers\/cordon-(updater|restarter)\//.test(req.url)) return send({ message: 'no such container' }, 404);
      if (/^\/containers\/[^/]+\/json/.test(req.url)) return send(st.nginx);
      if (/^\/containers\/[^/]+\/stats/.test(req.url)) return send({});
      send({ message: 'unknown' }, 404);
    });
  });
  return new Promise((r) => srv.listen(sock, () => r(srv)));
}
const site = (id, over = {}) => ({ id, enabled: true, domains: [`${id}.example.com`], upstream: 'app:3000', profile: 'generic', waf: 'on', maxBodyMB: 5, cert: 'shared', authPaths: ['/login'], hiddenPaths: [], special: [], ingest: null, ...over });
async function start(t, { sites = null, stored = null, protect = null, tick = 60000, drop = null } = {}) {
  const dir = mkdtempSync(path.join(tmpdir(), 'cordon-prot-'));
  for (const d of ['ctl', 'agent', 'bl', 'jail', 'ingest', 'certs']) mkdirSync(path.join(dir, d));
  const ctl = path.join(dir, 'ctl');
  if (sites) writeFileSync(path.join(ctl, 'sites.json'), JSON.stringify({ version: 1, sites }));
  if (stored) writeFileSync(path.join(ctl, 'front.json'), stored);
  if (protect) writeFileSync(path.join(ctl, 'protect.json'), JSON.stringify(protect));
  const st = { cmds: [], calls: [], nginx: NGINX, drop };
  const sock = path.join(dir, 'docker.sock');
  const srv = await mockDocker(sock, st);
  const port = 25000 + Math.floor(Math.random() * 2000);
  const agent = spawn(process.execPath, [new URL('../server.mjs', import.meta.url).pathname], {
    env: { ...process.env, DOCKER_SOCKET: sock, CONTROL_TOKEN: TOKEN, PORT: String(port), CONTROL_DIR: ctl, AGENT_DIR: path.join(dir, 'agent'), INGEST_DIR: path.join(dir, 'ingest'),
      SITECERTS_DIR: path.join(dir, 'certs'), BLOCKLIST_DIR: path.join(dir, 'bl'), F2B_JAIL_DIR: path.join(dir, 'jail'), HEALTH_TICK_MS: '3600000', SITES_TICK_MS: String(tick) },
    stdio: 'ignore',
  });
  t.after(() => { agent.kill(); srv.close(); });
  const call = async (method, p, body, token = TOKEN) => {
    const r = await fetch(`http://127.0.0.1:${port}${p}`, { method, headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' }, body: body ? JSON.stringify(body) : undefined });
    return { status: r.status, body: await r.json().catch(() => null) };
  };
  for (let i = 0; i < 50; i++) { try { await fetch(`http://127.0.0.1:${port}/health`); break; } catch { await sleep(100); } }
  await sleep(700); // the start tasks have run
  return { ctl, st, call, read: (f) => readFileSync(path.join(ctl, f), 'utf8'), has: (f) => existsSync(path.join(ctl, f)) };
}
const set = (over = {}) => ({ enabled: true, provider: 'cloudflare', header: 'X-Forwarded-For', nets: [], only: [], ...over });

test('off after a start; on: one test and one reload; off again: everything as before', async (t) => {
  const { st, call, read, has } = await start(t, { sites: [site('app'), site('api')] });
  assert.equal((await call('GET', '/front', undefined, 'wrong')).status, 401);
  const g = await call('GET', '/front');
  assert.deepEqual([g.status, g.body.enabled, g.body.inForce.length, has('front.json')], [200, false, 22, false]);
  assert.equal((await call('POST', '/front', set({ enabled: false }))).status, 200);
  const before = read('sites/app.conf');
  assert.ok(!before.includes('cordon_front') && !has('sites/_front.conf'));
  st.cmds.length = 0;
  const r = await call('POST', '/front', { ...set({ only: ['app', 'gone'] }), meta: { by: 'admin@example.com' } });
  assert.deepEqual([r.status, r.body.updatedBy], [200, 'admin@example.com'], JSON.stringify(r.body));
  assert.deepEqual(st.cmds.filter((c) => c.startsWith('nginx')), ['nginx -t -q', 'nginx -s reload']);
  assert.ok(read('sites/_front.conf').includes('CF-Connecting-IP'));
  assert.deepEqual([read('sites/app.conf').includes('front_direct'), read('sites/api.conf').includes('front_direct'), read('sites/api.conf').includes('front_bad')], [true, false, true]);
  // a new site is part of it at once
  assert.equal((await call('POST', '/sites/save', { site: site('new', { domains: ['new.example.net'] }) })).status, 200);
  assert.ok(read('sites/new.conf').includes('front_bad') && read('sites/_front.conf').includes('"1:000:example.net" 0;'));
  assert.equal((await call('POST', '/front', set({ enabled: false }))).status, 200);
  assert.deepEqual([read('sites/app.conf') === before, has('sites/_front.conf')], [true, false]);
});

test('refused by nginx: setting and files stay', async (t) => {
  const { st, call, read, has } = await start(t, { sites: [site('app')] });
  await call('POST', '/front', set({ enabled: false }));
  const was = [read('front.json'), read('sites/app.conf')];
  st.bad = true;
  assert.equal((await call('POST', '/front', set())).status, 409);
  assert.deepEqual([read('front.json'), read('sites/app.conf'), has('sites/_front.conf')], [...was, false]);
  assert.equal((await call('POST', '/front', set({ provider: 'other' }))).status, 422);
});

test('a damaged setting does not switch it off: nothing is rendered until it is saved again', async (t) => {
  const { call, read, has } = await start(t, { sites: [site('app')], stored: '{ "enabled": tr' });
  assert.equal((await call('GET', '/front')).status, 409);
  const r = await call('POST', '/sites/save', { site: site('new') });
  assert.equal(r.status, 409); assert.match(r.body.error, /damaged/);
  assert.equal(has('sites/new.conf'), false);
  assert.equal((await call('POST', '/front', set())).status, 200);
  assert.ok(read('sites/app.conf').includes('front_bad'));
  assert.equal((await call('POST', '/sites/save', { site: site('new') })).status, 200);
});

test('newer networks: applied, unlikely ones refused; the early drop spares them', async (t) => {
  const { call, read } = await start(t, { sites: [site('app')], protect: { auto: false, perMinute: 3000, skipSites: [], drop: 'always', attack: null } });
  assert.ok(!read('drop-keep.txt').includes('104.16.0.0/13'));
  await call('POST', '/front', set());
  assert.ok(read('drop-keep.txt').split('\n').includes('104.16.0.0/13'), 'at once');
  const now = (await call('GET', '/front')).body.inForce;
  assert.equal((await call('POST', '/front/ranges', { nets: now })).body.changed, false);
  const more = await call('POST', '/front/ranges', { nets: [...now, '198.51.100.0/24'] });
  assert.deepEqual([more.body.changed, more.body.before, more.body.now], [true, 22, 23]);
  assert.ok(read('sites/_front.conf').includes('set_real_ip_from 198.51.100.0/24;') && read('drop-keep.txt').includes('198.51.100.0/24'));
  assert.equal((await call('POST', '/front/ranges', { nets: ['203.0.113.0/24'] })).status, 422);
  // choosing the setting again keeps the fetched list
  await call('POST', '/front', set({ only: ['app'] }));
  assert.equal((await call('GET', '/front')).body.inForce.length, 23);
});
