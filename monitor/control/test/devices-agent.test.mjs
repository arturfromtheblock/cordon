// Device certificates over HTTP: the agent with a stand-in for Docker's socket (nginx accepts every configuration here).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const TOKEN = 'test-token-'.padEnd(40, 'x');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const F = JSON.parse(fs.readFileSync(new URL('../../app/test/fixtures/site-cases.json', import.meta.url), 'utf8'));
const DASH = { kind: 'dashboard', id: 'dashboard', enabled: true, domains: ['cordon.example.com'], waf: 'on', cert: 'shared' };

async function agent(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cordon-devices-agent-'));
  for (const d of ['ctl', 'ctl/sites', 'agent', 'bl', 'jail', 'login', 'ingest', 'certs']) fs.mkdirSync(path.join(dir, d));
  const st = { dir, out: '', refuse: false, names: {}, port: 0 }, sock = path.join(dir, 'docker.sock'), execs = [];
  const srv = http.createServer((req, res) => {
    let body = ''; req.on('data', (c) => { body += c; });
    req.on('end', () => {
      const send = (o, code = 200) => { res.statusCode = code; res.setHeader('Content-Type', 'application/json'); res.end(JSON.stringify(o)); }; let m;
      if (/^\/containers\/cordon-(login|updater)\/json/.test(req.url)) return send({ message: 'no' }, 404);
      if (/^\/containers\/[^/]+\/json/.test(req.url)) return send({ State: { Status: 'running', Running: true, StartedAt: '2026-01-01T00:00:00Z' }, RestartCount: 0, Config: { Image: 'img', Env: [] }, NetworkSettings: { Networks: { n: { IPAddress: '172.18.0.9' } } } });
      if (/\/exec$/.test(req.url)) { execs.push(JSON.parse(body).Cmd.join(' ')); return send({ Id: `e${execs.length - 1}` }, 201); }
      if ((m = /^\/exec\/e(\d+)\/start$/.exec(req.url))) {
        const out = Buffer.from(/getent ahosts (\S+)$/.exec(execs[m[1]]) ? (st.names[RegExp.$1] ?? '') : ''), head = Buffer.alloc(8);
        head[0] = 1; head.writeUInt32BE(out.length, 4); return res.end(out.length ? Buffer.concat([head, out]) : undefined);
      }
      if ((m = /^\/exec\/e(\d+)\/json$/.exec(req.url))) return send({ ExitCode: st.refuse && /nginx.*-t/.test(execs[m[1]]) ? 1 : 0 });
      res.statusCode = 204; res.end();
    });
  });
  await new Promise((r) => srv.listen(sock, r));
  const port = 25000 + Math.floor(Math.random() * 4000);
  const p = spawn(process.execPath, [new URL('../server.mjs', import.meta.url).pathname], { stdio: ['ignore', 'pipe', 'pipe'], env: { ...process.env, DOCKER_SOCKET: sock, CONTROL_TOKEN: TOKEN, PORT: String(port),
    CONTROL_DIR: path.join(dir, 'ctl'), AGENT_DIR: path.join(dir, 'agent'), BLOCKLIST_DIR: path.join(dir, 'bl'), F2B_JAIL_DIR: path.join(dir, 'jail'), LOGIN_DIR: path.join(dir, 'login'), INGEST_DIR: path.join(dir, 'ingest'), SITECERTS_DIR: path.join(dir, 'certs') } });
  for (const s of [p.stdout, p.stderr]) s.on('data', (d) => { st.out += d; });
  t.after(() => { p.kill(); srv.close(); fs.rmSync(dir, { recursive: true, force: true }); });
  st.call = async (route, body, token = TOKEN) => {
    const r = await fetch(`http://127.0.0.1:${port}${route}`, { method: body ? 'POST' : 'GET', headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' }, body: body && JSON.stringify({ by: 'admin@example.com', ...body }) });
    let j = {}; try { j = await r.json(); } catch {} return { status: r.status, ...j };
  };
  st.port = port;
  st.conf = () => { try { return fs.readFileSync(path.join(dir, 'ctl/sites/dashboard.conf'), 'utf8'); } catch { return null; } };
  for (let i = 0; i < 60; i++) { try { await st.call('/status'); break; } catch { await sleep(100); } }
  return st;
}

test('switched on only with a device; added and removed devices reach nginx; the last one can go as well', async (t) => {
  const a = await agent(t);
  assert.equal((await a.call('/devices', undefined, 'wrong')).status, 401); assert.equal((await a.call('/devices/add', { name: 'x' }, 'wrong')).status, 401);
  let r = await a.call('/sites/save', { site: { ...F.base, id: 'shop' } }); assert.equal(r.status, 200, JSON.stringify(r) + a.out);
  r = await a.call('/sites/save', { site: { ...DASH, deviceCert: true } }); assert.deepEqual([r.status, r.field], [400, 'deviceCert'], JSON.stringify(r));
  r = await a.call('/sites/save', { site: DASH }); assert.equal(r.status, 200, JSON.stringify(r)); assert.doesNotMatch(a.conf(), /ssl_client/);
  assert.equal((await a.call('/devices/add', { name: ' ' })).status, 400);
  const one = await a.call('/devices/add', { name: 'Phone' }); assert.equal(one.status, 200, JSON.stringify(one)); assert.ok(one.p12 && one.password);
  r = await a.call('/sites/save', { site: { ...DASH, deviceCert: true } }); assert.equal(r.status, 200, JSON.stringify(r)); assert.ok(a.conf().includes(`"${one.device.serial}" 1;`));
  const two = await a.call('/devices/add', { name: 'Laptop' }); assert.ok(a.conf().includes(`"${two.device.serial}" 1;`));
  assert.equal((await a.call('/devices/remove', { serial: one.device.serial })).status, 200); assert.ok(!a.conf().includes(one.device.serial));
  assert.equal((await a.call('/devices/remove', { serial: one.device.serial })).status, 404);
  assert.equal((await a.call('/devices/remove', { serial: two.device.serial })).status, 200); assert.match(a.conf(), /\$cordon_device_dashboard \{\n    default 0;\n\}/); assert.match(a.conf(), /return 496/);
  assert.deepEqual((await a.call('/devices')).devices, []); assert.doesNotMatch(a.out, new RegExp(`${one.password}|${two.password}`));
  r = await a.call('/sites/save', { site: { ...DASH, deviceCert: true, waf: 'detect' } }); assert.equal(r.status, 200, 'other fields stay editable without a device');
});

test('nginx refuses: a new device is not left on the list, a removed one is gone all the same', async (t) => {
  const a = await agent(t); const one = await a.call('/devices/add', { name: 'Phone' }); await a.call('/sites/save', { site: { ...DASH, deviceCert: true } });
  a.refuse = true; let r = await a.call('/devices/add', { name: 'Laptop' }); assert.notEqual(r.status, 200); assert.deepEqual((await a.call('/devices')).devices.map((d) => d.name), ['Phone']);
  r = await a.call('/devices/remove', { serial: one.device.serial }); assert.notEqual(r.status, 200); assert.deepEqual((await a.call('/devices')).devices, []);
  a.refuse = false; assert.ok(a.conf().includes(one.device.serial), 'nginx still has it');
  for (let i = 0; i < 80 && a.conf().includes(one.device.serial); i++) await sleep(100);
  assert.ok(!a.conf().includes(one.device.serial), 'the next sync takes it out');
});

test('a target name is checked by where it leads: not to the server itself, the metadata service or a container of Cordon', async (t) => {
  const a = await agent(t);
  a.names = { app: '172.20.0.4     STREAM app\n172.20.0.4     DGRAM\n', meta: '169.254.169.254 STREAM meta\n', own: '172.18.0.9 STREAM own\n', both: '172.20.0.4 STREAM\n127.0.0.1 STREAM\n' };
  const save = (host) => a.call('/sites/save', { site: { ...F.base, id: 'shop', upstream: `${host}:3000` } });
  for (const h of ['meta', 'own', 'both']) { const r = await save(h); assert.deepEqual([r.status, r.field], [400, 'upstream'], h + JSON.stringify(r)); }
  for (const h of ['app', 'later']) { const r = await save(h); assert.equal(r.status, 200, h + JSON.stringify(r)); }
});

test('a request line nobody can read is answered, the agent goes on', async (t) => {
  const a = await agent(t);
  const code = await new Promise((resolve, reject) => { http.request({ host: '127.0.0.1', port: a.port, path: 'http://[', headers: { Authorization: `Bearer ${TOKEN}` } }, (r) => { r.resume(); resolve(r.statusCode); }).on('error', reject).end(); });
  assert.equal(code, 400); assert.equal((await a.call('/devices')).status, 200);
});

test('without the certificate of the authority the address stays closed and the other sites are served', async (t) => {
  const a = await agent(t); await a.call('/devices/add', { name: 'Phone' }); await a.call('/sites/save', { site: { ...DASH, deviceCert: true } }); assert.ok(a.conf());
  for (const f of ['agent/devices-ca.crt', 'ctl/dashboard-devices-ca.crt']) fs.rmSync(path.join(a.dir, f));
  const r = await a.call('/sites/save', { site: { ...F.base, id: 'shop' } }); assert.equal(r.status, 200, JSON.stringify(r)); assert.equal(a.conf(), null); assert.ok(fs.existsSync(path.join(a.dir, 'ctl/sites/shop.conf')));
});
