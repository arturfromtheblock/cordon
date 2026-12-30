// Sign-in in front of apps over HTTP: the agent with a stand-in for Docker's socket. The work itself: login-work.test.mjs.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { checkSite } from '../sites.mjs';

const TOKEN = 'test-token-'.padEnd(40, 'x');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const MAIL = { host: 'mail.example.com', port: 587, security: 'starttls', user: 'cordon', pass: 'very-secret-password', from: 'cordon@example.com' };
const F = JSON.parse(fs.readFileSync(new URL('../../app/test/fixtures/site-cases.json', import.meta.url), 'utf8'));
const ADDRESS = { ...F.base, id: 'signin', name: 'Sign-in', kind: 'login', domains: ['login.example.com'], upstream: null, hiddenPaths: [] };
const SHOP = { ...F.base, id: 'shop', name: 'Shop', domains: ['shop.example.com'], login: { mode: 'all', free: [] } };

/** state.login: the container of the service, null = not there */
function mockDocker(sock, state) {
  const execs = new Map();
  const frame = (s) => { const b = Buffer.from(s), h = Buffer.alloc(8); h[0] = 1; h.writeUInt32BE(b.length, 4); return Buffer.concat([h, b]); };
  const srv = http.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', () => {
      const url = req.url, send = (o, st = 200) => { res.statusCode = st; res.setHeader('Content-Type', 'application/json'); res.end(JSON.stringify(o)); };
      state.calls.push(`${req.method} ${url}`);
      let m;
      if ((m = /^\/containers\/([^/]+)\/json/.exec(url))) {
        if (m[1] === 'cordon-login') return state.login ? send(state.login) : send({ message: 'no' }, 404);
        if (m[1] === 'cordon-updater') return send({ message: 'no' }, 404);
        return send({ State: { Status: 'running', Running: true, StartedAt: '2026-01-01T00:00:00Z' }, RestartCount: 0, Config: { Image: 'img', Env: [] } });
      }
      if ((m = /^\/containers\/([^/]+)\/exec$/.exec(url)) && req.method === 'POST') {
        const id = `e${execs.size}`, cmd = JSON.parse(body).Cmd; execs.set(id, { c: m[1], cmd }); return send({ Id: id }, 201);
      }
      if ((m = /^\/exec\/([^/]+)\/start$/.exec(url))) { const e = execs.get(m[1]); e.out = e.cmd.includes('--unix-socket') ? '200' : ''; e.code = e.cmd.includes('webauthn') && e.cmd.includes('list') ? 1 : 0; return res.end(frame(e.code ? 'Error: no WebAuthn credentials in database' : e.out)); }
      if ((m = /^\/exec\/([^/]+)\/json$/.exec(url))) return send({ ExitCode: execs.get(m[1]).code });
      if (/\/(restart|start|stop|kill)/.test(url)) { res.statusCode = 204; return res.end(); }
      return send({ message: 'unknown' }, 404);
    });
  });
  return new Promise((r) => srv.listen(sock, () => r(srv)));
}
async function agent(t, sites = null) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cordon-login-agent-'));
  for (const d of ['ctl', 'ctl/sites', 'agent', 'bl', 'jail', 'login', 'ingest', 'certs']) fs.mkdirSync(path.join(dir, d));
  if (sites) fs.writeFileSync(path.join(dir, 'ctl/sites.json'), JSON.stringify({ version: 1, sites }));
  const st = { calls: [], login: null, out: '', dir }, sock = path.join(dir, 'docker.sock');
  const srv = await mockDocker(sock, st), port = 21000 + Math.floor(Math.random() * 4000);
  const p = spawn(process.execPath, [new URL('../server.mjs', import.meta.url).pathname], { stdio: ['ignore', 'pipe', 'pipe'], env: { ...process.env, DOCKER_SOCKET: sock, CONTROL_TOKEN: TOKEN, PORT: String(port),
    CONTROL_DIR: path.join(dir, 'ctl'), AGENT_DIR: path.join(dir, 'agent'), BLOCKLIST_DIR: path.join(dir, 'bl'), F2B_JAIL_DIR: path.join(dir, 'jail'), LOGIN_DIR: path.join(dir, 'login'),
    INGEST_DIR: path.join(dir, 'ingest'), SITECERTS_DIR: path.join(dir, 'certs'), SITES_TICK_MS: '1000', LOGIN_WATCH_MS: '200' } });
  for (const s of [p.stdout, p.stderr]) s.on('data', (d) => { st.out += d; });
  t.after(() => { p.kill(); srv.close(); fs.rmSync(dir, { recursive: true, force: true }); });
  st.call = async (route, body, token = TOKEN) => {
    const r = await fetch(`http://127.0.0.1:${port}${route}`, { method: body ? 'POST' : 'GET', headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' }, body: body && JSON.stringify({ by: 'admin@example.com', ...body }) });
    const text = await r.text(); st.answers = (st.answers ?? '') + text;
    let j = {}; try { j = JSON.parse(text); } catch {}
    return { status: r.status, ...j };
  };
  for (let i = 0; i < 60; i++) { try { await st.call('/status'); break; } catch { await sleep(100); } }
  return st;
}
const RUNNING = { State: { Status: 'running', Running: true, StartedAt: '2026-01-01T00:00:00Z' }, RestartCount: 0, Config: { Image: 'authelia', Labels: { 'org.opencontainers.image.version': '4.39.28' } } };

test('off as installed: nothing of it in the status, no file, only the token opens it', async (t) => {
  const a = await agent(t); await sleep(1500);
  assert.equal((await a.call('/login', undefined, 'wrong')).status, 401); assert.equal((await a.call('/login/on', { on: true }, 'wrong')).status, 401);
  const v = await a.call('/login'); assert.deepEqual([v.status, v.on, v.wanted, v.running, v.people, v.problems], [200, false, false, false, [], []]);
  const s = await a.call('/status'); assert.deepEqual(s.containers.map((c) => c.name), ['cordon-nginx', 'cordon-fail2ban', 'cordon-acme']);
  assert.equal((await a.call('/containers/cordon-login/restart', {})).status, 403);
  assert.deepEqual(fs.readdirSync(path.join(a.dir, 'login')), []); assert.ok(!fs.existsSync(path.join(a.dir, 'agent/login.json')));
  assert.equal((await a.call('/stack')).current.COMPOSE_PROFILES, '');
});

test('the switch has its own rules: not through /stack, needs mail and an address; errors carry a code', async (t) => {
  const a = await agent(t);
  const st = await a.call('/stack', { values: { COMPOSE_PROFILES: 'login' } }); assert.deepEqual([st.status, st.field], [400, 'COMPOSE_PROFILES']);
  const code = async (route, body) => { const r = await a.call(route, body); assert.ok(r.error || r.status === 200, JSON.stringify(r)); return [r.status, r.code]; };
  assert.deepEqual(await code('/login/on', { on: true }), [422, 'mail_missing']); assert.deepEqual(await code('/login/on', { on: 'yes' }), [400, 'bad_value']);
  assert.deepEqual(await code('/login/settings', { expirationH: 0, inactivityH: 1 }), [422, 'bad_expiration']);
  assert.deepEqual(await code('/login/mail', { smtp: { ...MAIL, port: 0 } }), [422, 'bad_mail']); assert.deepEqual(await code('/login/mail', {}), [422, 'bad_mail']);
  assert.equal((await a.call('/login/mail', { smtp: MAIL })).status, 200);
  assert.deepEqual(await code('/login/on', { on: true }), [422, 'address_missing']);
  assert.deepEqual(await code('/login/person', { user: '../x', name: 'x', email: 'x@example.com', sites: [] }), [422, 'bad_user']);
  assert.deepEqual(await code('/login/person/delete', { id: 'nobody' }), [404, 'unknown_person']);
  const p = await a.call('/login/person', { user: 'anna', name: 'Anna', email: 'anna@example.com', sites: [], disabled: false }); assert.match(p.id, /^p[0-9a-f]{12}$/);
  const v = await a.call('/login'); assert.equal(v.mail, true); assert.deepEqual([v.people[0].user, v.people[0].by, v.people[0].passwordSet, v.people[0].passkeys], ['anna', 'admin@example.com', false, null]);
  const stored = JSON.parse(fs.readFileSync(path.join(a.dir, 'agent/login.json'), 'utf8'));
  for (const s of [MAIL.pass, stored.people[0].hash, ...Object.values(stored.secrets)]) assert.ok(!(a.answers + a.out).includes(s), 'a secret in an answer or in the log');
});

test('while it runs: in the status with its own answer as health, restart allowed; a password is taken over by itself', async (t) => {
  const a = await agent(t); a.login = RUNNING;
  // asked for once a second; a busy machine can need more than one round
  const status = async () => (await a.call('/status')).containers.find((x) => x.name === 'cordon-login');
  let c = await status();
  for (let i = 0; i < 100 && c.health !== 'healthy'; i++) { await sleep(100); c = await status(); }
  assert.deepEqual([c.running, c.health], [true, 'healthy']);
  assert.equal((await a.call('/stack')).current.COMPOSE_PROFILES, 'login'); assert.equal((await a.call('/containers/cordon-login/restart', {})).status, 200);
  assert.equal((await a.call('/login/person', { user: 'anna', name: 'Anna', email: 'anna@example.com', sites: [], disabled: false })).status, 200);
  const f = path.join(a.dir, 'login/users.yml'), j = JSON.parse(fs.readFileSync(f, 'utf8')); j.users.anna.password = `$argon2id$v=19$m=65536,t=3,p=4$${'A'.repeat(22)}$${'b'.repeat(43)}`;
  fs.writeFileSync(f, JSON.stringify(j));
  for (let i = 0; i < 30 && !(await a.call('/login')).people[0].passwordSet; i++) await sleep(100);
  assert.equal((await a.call('/login')).people[0].passwordSet, true);
});

// sites.mjs knows the two fields only together with the rules for login addresses
const knows = (() => { try { return checkSite(ADDRESS, []).kind === 'login'; } catch { return false; } })();
test('sites: protected only while it runs, the address stays while a site needs it, then on and off again', { skip: knows ? false : 'sites.mjs without login addresses' }, async (t) => {
  const a = await agent(t, []);
  const save = async (site, isNew) => { const r = await a.call('/sites/save', { site, isNew }); return r.status === 200 ? 200 : r.code ?? r.error; };
  assert.equal((await a.call('/login/mail', { smtp: MAIL })).status, 200);
  assert.equal(await save(ADDRESS, true), 200);
  assert.equal(await save({ ...SHOP, login: null }, true), 200);
  assert.equal(await save(SHOP, false), 'login_off');
  assert.equal((await a.call('/login/on', { on: true })).status, 200);
  assert.equal((await a.call('/stack')).pending.COMPOSE_PROFILES, 'login'); assert.equal(await save(SHOP, false), 'login_off', 'chosen, but it does not run yet');
  assert.equal(JSON.parse(fs.readFileSync(path.join(a.dir, 'login/configuration.yml'), 'utf8')).session.cookies[0].authelia_url, 'https://login.example.com');
  // sudo ./setup.sh --apply
  fs.rmSync(path.join(a.dir, 'agent/stack.env')); a.login = RUNNING;
  assert.equal(await save(SHOP, false), 200);
  assert.equal(await save({ ...SHOP, domains: ['shop.example.org'] }, false), 'not_covered');
  assert.equal(await save({ ...ADDRESS, enabled: false }, false), 'address_in_use');
  assert.equal((await a.call('/sites/delete', { id: 'signin' })).code, 'address_in_use');
  const off = await a.call('/login/on', { on: false }); assert.deepEqual([off.status, off.code], [422, 'in_use']);
  assert.deepEqual((await a.call('/login')).protected, [{ site: 'shop', name: 'shop.example.com', hosts: ['shop.example.com'] }]);
  // the way back: open the site, then the address and the service can go
  assert.equal(await save({ ...SHOP, login: null }, false), 200);
  assert.equal((await a.call('/login/on', { on: false })).status, 200); assert.equal((await a.call('/stack')).pending.COMPOSE_PROFILES, '');
  assert.equal(await save(SHOP, false), 'login_off', 'about to be switched off');
  assert.equal((await a.call('/sites/delete', { id: 'signin' })).status, 200);
});
