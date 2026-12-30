// Attack protection in the agent, run against a mock Docker socket: the setting, the attack mode in the site files (tested by
// nginx, put back when refused, ended when its time is up) and the container of the early drop.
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
async function start(t, { sites = null, stored = null, tick = 60000, drop = null } = {}) {
  const dir = mkdtempSync(path.join(tmpdir(), 'cordon-prot-'));
  for (const d of ['ctl', 'agent', 'bl', 'jail', 'ingest', 'certs']) mkdirSync(path.join(dir, d));
  const ctl = path.join(dir, 'ctl');
  if (sites) writeFileSync(path.join(ctl, 'sites.json'), JSON.stringify({ version: 1, sites }));
  if (stored) writeFileSync(path.join(ctl, 'protect.json'), typeof stored === 'string' ? stored : JSON.stringify(stored));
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
const set = (over = {}) => ({ auto: false, perMinute: 3000, skipSites: [], drop: 'off', ...over });
const hot = (text) => text.includes('cordon_attack_');

test('off after a start: no file, no container, no trace in the site files', async (t) => {
  const { st, call, has, read } = await start(t, { sites: [site('app')] });
  const r = await call('GET', '/protect');
  assert.equal(r.status, 200);
  assert.deepEqual(r.body, { auto: false, perMinute: 3000, skipSites: [], drop: 'off', updated: null, updatedBy: null, attack: null, pausedUntil: null, dropping: { on: false, running: false, failed: false, held: false, figures: null } });
  assert.deepEqual([has('protect.json'), has('drop.txt'), st.calls], [false, false, []]);
  if (has('sites/app.conf')) assert.ok(!hot(read('sites/app.conf')));
});

test('attack mode: on and off with one test and one reload each, sites left out stay as they are', async (t) => {
  const { st, call, read } = await start(t, { sites: [site('app'), site('api')] });
  assert.equal((await call('POST', '/protect', { ...set({ skipSites: ['api'] }), meta: { by: 'admin@example.com' } })).status, 200);
  const before = read('sites/app.conf');
  st.cmds.length = 0;
  const on = await call('POST', '/protect/attack', { on: true, minutes: 60, meta: { by: 'admin@example.com' } });
  assert.equal(on.status, 200, JSON.stringify(on.body));
  assert.deepEqual([on.body.switched, on.body.attack.auto, on.body.attack.by, on.body.updatedBy], [true, false, 'admin@example.com', 'admin@example.com']);
  assert.deepEqual(st.cmds.filter((c) => c.startsWith('nginx')), ['nginx -t -q', 'nginx -s reload']);
  assert.deepEqual([hot(read('sites/app.conf')), hot(read('sites/api.conf'))], [true, false]);
  // a site saved meanwhile is in attack mode as well, the setting stays
  assert.equal((await call('POST', '/sites/save', { site: site('new') })).status, 200);
  assert.ok(hot(read('sites/new.conf')));
  st.cmds.length = 0;
  assert.equal((await call('POST', '/protect/attack', { on: true, minutes: 15, auto: true })).body.attack.auto, false, 'automatic is off');
  assert.deepEqual(st.cmds, []);
  const off = await call('POST', '/protect/attack', { on: false });
  assert.deepEqual([off.body.switched, off.body.attack], [true, null]);
  assert.equal(read('sites/app.conf'), before);
});

test('automatic: renewed without touching nginx, paused after switching off by hand', async (t) => {
  const { st, call, read } = await start(t, { sites: [site('app')] });
  assert.equal((await call('POST', '/protect', set({ auto: true }))).status, 200);
  const auto = { on: true, minutes: 15, auto: true, meta: { by: 'Cordon' } };
  const a = await call('POST', '/protect/attack', auto);
  assert.deepEqual([a.body.switched, a.body.attack.auto], [true, true]);
  st.cmds.length = 0;
  await sleep(20);
  const b = await call('POST', '/protect/attack', auto);
  assert.deepEqual([b.body.switched, b.body.attack.since], [false, a.body.attack.since]);
  assert.ok(b.body.attack.until > a.body.attack.until);
  assert.deepEqual(st.cmds.filter((c) => c.startsWith('nginx')), []);
  const off = await call('POST', '/protect/attack', { on: false });
  assert.ok(off.body.pausedUntil);
  assert.equal((await call('POST', '/protect/attack', auto)).body.attack, null);
  assert.ok(!hot(read('sites/app.conf')));
});

test('refused: invalid values, wrong token; a configuration nginx rejects changes nothing', async (t) => {
  const { st, call, read } = await start(t, { sites: [site('app')] });
  assert.equal((await call('POST', '/protect', set())).status, 200);
  const files = () => ['protect.json', 'sites/app.conf'].map(read), before = files();
  for (const bad of [{}, set({ drop: 'x' }), set({ perMinute: 1 })]) assert.equal((await call('POST', '/protect', bad)).status, 422);
  for (const bad of [{}, { on: 'yes' }, { on: true }, { on: true, minutes: 1 }, { on: true, minutes: 60, auto: 1 }]) assert.equal((await call('POST', '/protect/attack', bad)).status, 422, JSON.stringify(bad));
  assert.equal((await call('POST', '/protect/attack', { on: true, minutes: 60 }, 'wrong-token-'.padEnd(40, 'x'))).status, 401);
  st.bad = true;
  assert.equal((await call('POST', '/protect/attack', { on: true, minutes: 60 })).status, 409);
  assert.deepEqual(files(), before);
});

test('ends by itself without the dashboard; an unreadable setting never stops the sites', async (t) => {
  const past = { ...set(), attack: { since: '2026-01-01T00:00:00Z', until: '2026-01-01T01:00:00Z', auto: true, by: null } };
  const a = await start(t, { sites: [site('app')], stored: past });
  assert.equal(JSON.parse(a.read('protect.json')).attack, null);
  assert.ok(!hot(a.read('sites/app.conf')));
  const b = await start(t, { sites: [site('app')], stored: '{"auto":' });
  assert.equal((await b.call('GET', '/protect')).status, 500);
  assert.equal((await b.call('POST', '/sites/save', { site: site('new') })).status, 200);
  assert.equal((await b.call('POST', '/protect', set())).status, 200, 'saving again repairs it');
  assert.equal((await b.call('GET', '/protect')).status, 200);
});

test('early drop: container made, renewed with nginx, held back for open webhooks, removed', async (t) => {
  const { st, call, read, has } = await start(t, { sites: [site('app', { upstream: '203.0.113.9:80' })], tick: 1000 });
  const r = await call('POST', '/protect', set({ drop: 'always' }));
  assert.deepEqual(r.body.dropping, { on: true, running: true, failed: false, held: false, figures: { networks: 12, busy: 1, refused: 0 } });
  assert.deepEqual(st.calls, ['create', 'start']);
  assert.deepEqual([read('drop.txt'), read('drop-keep.txt')], ['on\n', '198.51.100.53\n203.0.113.9\n']);
  st.nginx = { ...NGINX, State: { ...NGINX.State, StartedAt: '2026-01-02T00:00:00Z' } };
  await sleep(2500);
  assert.deepEqual(st.calls, ['create', 'start', 'stop', 'delete', 'create', 'start'], 'once for the new start of nginx');
  assert.match(st.drop.spec.Labels['cordon.for'], /2026-01-02/);
  const hook = site('hook', { special: [{ path: '/hook', kind: 'webhook', maxBodyMB: 1, timeoutS: 30, open: true }] });
  assert.equal((await call('POST', '/sites/save', { site: hook })).status, 200);
  await sleep(1300);
  const held = (await call('GET', '/protect')).body.dropping;
  assert.deepEqual([held.on, held.held, read('drop.txt')], [false, true, 'off\n']);
  assert.equal((await call('POST', '/protect', set())).status, 200);
  assert.deepEqual([st.drop, has('drop.txt'), has('drop-keep.txt')], [null, false, false]);
});

test('early drop: Docker refuses – the setting stays, the page says so; a container of somebody else is left alone', async (t) => {
  const other = { Id: 'e'.repeat(64), Config: { Labels: {} }, State: { Running: true } };
  const { st, call } = await start(t, { sites: [site('app')], drop: other });
  st.refuse = true;
  const r = await call('POST', '/protect', set({ drop: 'attack' }));
  assert.equal(r.status, 200);
  assert.equal(r.body.dropping.failed, true);
  assert.equal((await call('POST', '/protect', set())).status, 200);
  assert.equal(st.drop, other);
  assert.deepEqual(st.calls, ['create']);
});
