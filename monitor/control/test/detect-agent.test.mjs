// GET and POST /detect in the agent, run against a mock Docker socket: defaults written once, the list and the site files
// written, tested and put back together, stable decoy paths. Run: node --test 'monitor/control/test/*.test.mjs'
import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { spawn } from 'node:child_process';
import { existsSync, mkdtempSync, mkdirSync, readFileSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { BOT_COUNTS } from '../detect.mjs';

const TOKEN = 'test-token-'.padEnd(40, 'x');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
function mockDocker(sock, st) {
  const execs = new Map();
  let n = 0;
  const srv = http.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', () => {
      const send = (o, code = 200) => { res.statusCode = code; res.setHeader('Content-Type', 'application/json'); res.end(JSON.stringify(o)); };
      let m;
      if (req.method === 'POST' && (m = /^\/containers\/([^/]+)\/exec/.exec(req.url))) {
        const id = `e${++n}`; const cmd = JSON.parse(body).Cmd;
        execs.set(id, cmd); st.cmds.push(cmd.join(' '));
        return send({ Id: id }, 201);
      }
      if (req.method === 'POST' && /^\/exec\/[^/]+\/start/.test(req.url)) { res.statusCode = 200; return res.end(); }
      if ((m = /^\/exec\/([^/]+)\/json/.exec(req.url))) { const c = execs.get(m[1]); return send({ ExitCode: c[0] === 'test' ? 1 : st.exit ? st.exit(c) : 0 }); }
      if (/^\/containers\/cordon-(updater|restarter)\//.test(req.url)) return send({ message: 'no such container' }, 404);
      if (/^\/containers\/[^/]+\/json/.test(req.url)) return send({ State: { Status: 'running', Running: true, StartedAt: '2026-01-01T00:00:00Z' }, RestartCount: 0, Config: { Image: 'img', Env: st.env }, Mounts: [] });
      if (/^\/containers\/[^/]+\/stats/.test(req.url)) return send({});
      send({ message: 'unknown' }, 404);
    });
  });
  return new Promise((r) => srv.listen(sock, () => r(srv)));
}
const site = (id) => ({ id, enabled: true, domains: [`${id}.example.com`], upstream: 'app:3000', profile: 'generic', waf: 'on', maxBodyMB: 5, cert: 'shared', authPaths: ['/login'], hiddenPaths: [], special: [], ingest: null });
async function start(t, { sites = null, prepare = () => {}, exit = null, tick = 60000, env = [] } = {}) {
  const dir = mkdtempSync(path.join(tmpdir(), 'cordon-det-'));
  for (const d of ['ctl', 'agent', 'bl', 'jail', 'ingest', 'certs']) mkdirSync(path.join(dir, d));
  const ctl = path.join(dir, 'ctl');
  if (sites) writeFileSync(path.join(ctl, 'sites.json'), JSON.stringify({ version: 1, sites }));
  prepare(ctl);
  const sock = path.join(dir, 'docker.sock');
  const st = { cmds: [], exit, env };
  const srv = await mockDocker(sock, st);
  const port = 23000 + Math.floor(Math.random() * 2000);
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
  await sleep(500); // the start tasks have run
  const read = (f) => readFileSync(path.join(ctl, f), 'utf8');
  return { ctl, st, call, read, stored: () => JSON.parse(read('detect.json')) };
}
const set = (over = {}) => ({ bots: { attack: true, scraper: false, seo: false, ai: true }, decoyPath: true, decoyNames: ['admin'], tripwires: [{ name: 'svc-4f9a2c7e', note: 'wiki' }], watch: true, ...over });

test('detection: defaults in force after the first start, one stable decoy path per site', async (t) => {
  const { call, read, stored } = await start(t, { sites: [site('app'), site('shop')] });
  const r = await call('GET', '/detect');
  assert.equal(r.status, 200);
  assert.deepEqual(Object.keys(r.body).sort(), ['botCounts', 'bots', 'decoyNames', 'decoyPath', 'decoyPaths', 'tripwires', 'updated', 'updatedBy', 'watch']);
  assert.deepEqual(r.body.bots, { attack: true, scraper: false, seo: false, ai: false });
  assert.deepEqual(r.body.botCounts, BOT_COUNTS);
  assert.deepEqual([r.body.updated, r.body.updatedBy], [null, null]);
  assert.deepEqual(Object.keys(r.body.decoyPaths), ['app', 'shop']);
  assert.deepEqual(stored().paths, r.body.decoyPaths);
  assert.match(read('ua-rules.list.conf'), / 3;\n$/);
  assert.ok(read('sites/shop.conf').includes(`Disallow: ${r.body.decoyPaths.shop}`));
  // a site saved later gets its own, the others keep theirs
  assert.equal((await call('POST', '/sites/save', { site: site('new') })).status, 200);
  const after = (await call('GET', '/detect')).body.decoyPaths;
  assert.deepEqual([after.app, after.shop], [r.body.decoyPaths.app, r.body.decoyPaths.shop]);
  assert.ok(read('sites/new.conf').includes(after.new));
});

test('detection: a saved set reaches the list and the site files with one test and one reload', async (t) => {
  const { st, call, read, stored } = await start(t, { sites: [site('app')] });
  const p = (await call('GET', '/detect')).body.decoyPaths.app;
  st.cmds.length = 0;
  const r = await call('POST', '/detect', { ...set(), meta: { by: 'admin@example.com' } });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.equal(r.body.ok, true);
  assert.equal(r.body.updatedBy, 'admin@example.com');
  assert.deepEqual(r.body.decoyPaths, { app: p });
  assert.deepEqual(st.cmds.filter((c) => c.startsWith('nginx')), ['nginx -t -q', 'nginx -s reload']);
  assert.match(read('ua-rules.list.conf'), / 3;\n.* 4;\n/s);
  assert.ok(read('sites/app.conf').includes('id:12100') && read('sites/app.conf').includes('svc\\x2d4f9a2c7e'));
  assert.deepEqual(stored().tripwires, [{ name: 'svc-4f9a2c7e', note: 'wiki', by: null, at: null }]);
  const off = await call('POST', '/detect', set({ bots: { attack: false, scraper: false, seo: false, ai: false }, decoyPath: false, decoyNames: [], tripwires: [], watch: false }));
  assert.equal(off.status, 200);
  assert.ok(!/12\d\d\d|decoy_path/.test(read('sites/app.conf')));
  assert.equal(read('ua-rules.list.conf').split('\n').filter((l) => l && !l.startsWith('#')).length, 0);
  assert.deepEqual(off.body.decoyPaths, { app: p }, 'the path stays the same when the switch comes back');
});

test('detection: refused with the reason, and a set nginx rejects leaves every file as it was', async (t) => {
  const { st, call, read } = await start(t, { sites: [site('app')] });
  const files = () => ['detect.json', 'ua-rules.list.conf', 'sites/app.conf'].map(read);
  const before = files();
  st.cmds.length = 0;
  for (const bad of [{}, set({ decoyNames: ['x'] }), set({ decoyNames: ['svc-4f9a2c7e'] }), set({ watch: 'yes' })]) {
    const r = await call('POST', '/detect', bad);
    assert.equal(r.status, 422, JSON.stringify(bad));
    assert.equal(typeof r.body.error, 'string');
  }
  assert.deepEqual(st.cmds, []);
  st.exit = (c) => (c.includes('-t') ? 1 : 0);
  const r = await call('POST', '/detect', set());
  assert.equal(r.status, 409);
  assert.equal(r.body.error, 'nginx rejected the configuration – nothing changed');
  assert.deepEqual(files(), before);
  assert.equal((await call('GET', '/detect', undefined, 'wrong-token-'.padEnd(40, 'x'))).status, 401);
  assert.equal((await call('POST', '/detect', set(), 'wrong-token-'.padEnd(40, 'x'))).status, 401);
});

test('detection: without sites of the dashboard only the list is written; a planted link is neither read nor followed', async (t) => {
  const a = await start(t);
  assert.ok(!existsSync(path.join(a.ctl, 'sites')));
  assert.deepEqual((await a.call('GET', '/detect')).body.decoyPaths, {});
  assert.equal((await a.call('POST', '/detect', set())).status, 200);
  assert.match(a.read('ua-rules.list.conf'), / 4;\n$/);
  assert.ok(!existsSync(path.join(a.ctl, 'sites')));

  const victim = path.join(mkdtempSync(path.join(tmpdir(), 'cordon-det-v-')), 'victim');
  writeFileSync(victim, 'untouched');
  const b = await start(t, { sites: [site('app')], prepare: (ctl) => symlinkSync(victim, path.join(ctl, 'detect.json')) });
  assert.equal((await b.call('GET', '/detect')).status, 500);
  assert.equal((await b.call('POST', '/sites/save', { site: site('new') })).status, 200, 'sites are still served');
  assert.ok(!b.read('sites/new.conf').includes('decoy_path'));
  assert.equal(readFileSync(victim, 'utf8'), 'untouched');
});

test('detection: refused by nginx at the start – tried again until it is in force', async (t) => {
  for (const sites of [null, [site('app')]]) {
    let bad = true;
    const a = await start(t, { sites, tick: 1000, exit: (c) => (bad && c.includes('-t') ? 1 : 0) });
    assert.ok(!existsSync(path.join(a.ctl, 'ua-rules.list.conf')));
    await sleep(1200);
    bad = false;
    // written one after the other: wait for all of them
    const files = ['ua-rules.list.conf', 'detect.json', ...(sites ? ['sites/app.conf'] : [])];
    for (let i = 0; i < 40 && !files.every((f) => existsSync(path.join(a.ctl, f))); i++) await sleep(100);
    assert.match(a.read('ua-rules.list.conf'), / 3;\n/);
    assert.ok(existsSync(path.join(a.ctl, 'detect.json')));
    if (sites) assert.ok(a.read('sites/app.conf').includes('cordon_decoy_hit_app'));
    // in force: nothing more to test or reload
    await sleep(1200);
    a.st.cmds.length = 0;
    await sleep(2300);
    assert.deepEqual(a.st.cmds.filter((c) => c.startsWith('nginx')), []);
  }
});

test('GET /sites names the site from .env while none is managed, with values nginx takes only', async (t) => {
  const { call, st } = await start(t, { env: ['DOMAIN=App.example.com www.example.com', 'UPSTREAM=App:3000'] });
  const fallback = async () => (await call('GET', '/sites')).body.fallback;
  assert.deepEqual(await fallback(), { domains: ['app.example.com', 'www.example.com'], upstream: 'app:3000' });
  for (const env of [[], ['DOMAIN=app.example.com'], ['UPSTREAM=app:3000'], ['DOMAIN=app.example.com;', 'UPSTREAM=app:3000'], ['DOMAIN=app.example.com', 'UPSTREAM=app:3000/x'], ['DOMAIN=app.example.com', 'UPSTREAM=app']]) {
    st.env = env;
    assert.equal(await fallback(), null, env.join(' '));
  }
  const managed = await start(t, { sites: [site('app')], env: ['DOMAIN=app.example.com', 'UPSTREAM=app:3000'] });
  assert.ok(!('fallback' in (await managed.call('GET', '/sites')).body));
});
