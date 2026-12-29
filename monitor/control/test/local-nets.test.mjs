// Local networks: the agent's rules (shared cases with the dashboard), nginx/scripts/local-nets.sh with the real shell, and
// the agent's write against a mock Docker socket. Run: node --test 'monitor/control/test/*.test.mjs'
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { appliedState, checkLocalNets, parseLocalNets, renderLocalNets } from '../local-nets.mjs';

const read = (p) => fs.readFileSync(new URL(p, import.meta.url), 'utf8');
const C = JSON.parse(read('../../app/test/fixtures/local-nets-cases.json'));
const SCRIPT = new URL('../../../nginx/scripts/local-nets.sh', import.meta.url).pathname;
const MESSAGE = { invalid: 'Invalid address or network', tooBroad: 'Network too broad', reserved: 'Reserved network' };

test('rules: shared cases', () => {
  for (const c of C.networks) {
    const run = () => checkLocalNets([{ net: c.in, name: '', kind: 'lan' }]);
    if (c.error) assert.throws(run, (e) => e.field === 'nets.0' && e.message === MESSAGE[c.error], c.in);
    else assert.deepEqual(run(), [{ net: c.out, name: '', kind: 'lan' }], c.in);
  }
});

test('rules: names, kinds, number of networks, an entry given twice', () => {
  const one = (x) => () => checkLocalNets([{ net: '10.0.0.0/8', name: '', kind: 'lan', ...x }]);
  for (const x of [{ kind: 'wan' }, { kind: undefined }, { name: 'a\nb' }, { name: 'a\u202eb' }, { name: 'x'.repeat(41) }, { name: 5 }, { net: 5 }]) assert.throws(one(x), (e) => e.status === 400, JSON.stringify(x));
  assert.deepEqual(one({ name: '  Büro ', extra: 1 })(), [{ net: '10.0.0.0/8', name: 'Büro', kind: 'lan' }]);
  const many = (n) => Array.from({ length: n }, (_, i) => ({ net: `10.0.${i}.0/24`, name: '', kind: 'lan' }));
  assert.equal(checkLocalNets(many(50)).length, 50);
  assert.throws(() => checkLocalNets(many(51)), /At most 50/);
  assert.throws(() => checkLocalNets({}), /not a list/);
  assert.deepEqual(checkLocalNets([]), []);
});

test('file: written and read back; anything damaged is refused', () => {
  const nets = checkLocalNets(C.file.nets);
  assert.equal(renderLocalNets(nets), C.file.text);
  assert.deepEqual(parseLocalNets(C.file.text), nets);
  assert.deepEqual(parseLocalNets(renderLocalNets([])), []);
  for (const d of C.damaged) assert.throws(() => parseLocalNets(d), JSON.stringify(d));
});

// ── the script ──
const V4 = `default via 172.18.0.1 dev eth0
192.168.1.0/24 dev eth1 scope link  src 192.168.1.11
172.18.0.0/16 dev eth0 scope link  src 172.18.0.2
`;
const V6 = `fd00:18::/64 dev eth0  metric 256
fd00:1::/64 dev eth1  metric 256
fe80::/64 dev eth0  metric 256
ff00::/8 dev eth0  metric 256
default via fd00:18::1 dev eth0
`;
function run({ list, env = {}, lan = '192.168.1.0/24', apps = '172.18.0.0/16 0;\n', prepare } = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'localnets-'));
  const f = (n) => path.join(dir, n);
  fs.mkdirSync(f('bin'));
  fs.writeFileSync(f('v4'), V4); fs.writeFileSync(f('v6'), V6);
  fs.writeFileSync(f('bin/ip'), `#!/bin/sh\ncase "$*" in "-4 route show") cat "${f('v4')}" ;; "-6 route show") cat "${f('v6')}" ;; esac\n`, { mode: 0o755 });
  fs.writeFileSync(f('apps'), `# app networks\n${apps}`);
  if (list !== undefined) fs.writeFileSync(f('list'), list);
  prepare?.(f);
  const go = () => execFileSync('sh', [SCRIPT, f('geo'), f('int'), f('list'), f('apps')], { env: { PATH: `${f('bin')}:${process.env.PATH}`, LAN_SUBNET: lan, ...env }, encoding: 'utf8' });
  const log = go();
  const lines = (n) => fs.readFileSync(f(n), 'utf8').split('\n').filter((l) => l && !l.startsWith('#'));
  return { log, go, f, geo: lines('geo'), int: lines('int'), state: appliedState(fs.readFileSync(f('int'), 'utf8')), lines };
}
const PRIVATE = ['10.0.0.0/8 1;', '172.16.0.0/12 1;', '192.168.0.0/16 1;'];
const file = (...l) => `# cordon local networks 1\n${l.map((x) => `${x}\n`).join('')}end\n`;

test('script: without a saved list everything is as before (private networks and LOCAL_NETS)', () => {
  let r = run();
  assert.deepEqual([r.int, r.geo, r.state], [PRIVATE, [], { list: 'default', count: null, leftOut: [] }]);
  r = run({ env: { LOCAL_NETS: '100.64.0.0/10 2001:db8:1::/48' } });
  assert.deepEqual(r.geo, ['100.64.0.0/10 1;', '2001:db8:1::/48 1;']);
  assert.deepEqual(r.int, [...PRIVATE, ...r.geo]);
  for (const v of ['100.64.0.0/10 0.0.0.0/0', '1.2.3.4;', '100.64.0.0/10  10.0.0.0/8']) {
    r = run({ env: { LOCAL_NETS: v } });
    assert.deepEqual([r.int, r.geo], [PRIVATE, []], v);
    assert.match(r.log, /ERROR: LOCAL_NETS/);
  }
});

test('script: a saved list alone decides; what is private anyway does not go to the country filter', () => {
  const r = run({ env: { LOCAL_NETS: '100.64.0.0/10' }, list: file('lan 192.168.1.0/24 Home; 0.0.0.0/0 1;', 'vpn 10.8.0.0/24 $(id)', 'vpn 203.0.113.0/28', 'lan fd00:9::/64', 'lan 2001:db8::/32') });
  assert.deepEqual(r.int, ['192.168.1.0/24 1;', '10.8.0.0/24 1;', '203.0.113.0/28 1;', 'fd00:9::/64 1;', '2001:db8::/32 1;', '::1/128 1;', 'fd00:18::/64 0;']);
  assert.deepEqual(r.geo, ['203.0.113.0/28 1;', '2001:db8::/32 1;']);
  assert.deepEqual(r.state, { list: 'saved', count: 5, leftOut: [] });
  // unchanged: nothing written, nothing logged; an empty list is a valid one
  const ino = fs.statSync(r.f('int')).ino;
  assert.equal(r.go(), '');
  assert.equal(fs.statSync(r.f('int')).ino, ino);
  assert.deepEqual(run({ list: file() }).int, ['::1/128 1;', 'fd00:18::/64 0;']);
  // removed again: back to the default
  fs.rmSync(r.f('list')); r.go();
  assert.deepEqual(r.lines('int'), [...PRIVATE, '100.64.0.0/10 1;']);
});

test('script: networks shared with applications never become local – equal, narrower or broader', () => {
  const r = run({ list: file('lan 172.18.0.0/16', 'lan 172.18.0.5', 'lan 172.18.4.0/24', 'lan 172.16.0.0/12', 'lan fd00:18::/64', 'lan fd00:18::7', 'lan fd00::/16') });
  // the broader ones stay: app-nets.inc (included after this file) and the IPv6 line below are the narrower match
  assert.deepEqual(r.int, ['172.16.0.0/12 1;', 'fd00::/16 1;', '::1/128 1;', 'fd00:18::/64 0;']);
  assert.deepEqual(r.state.leftOut, ['172.18.0.0/16', '172.18.0.5', '172.18.4.0/24', 'fd00:18::/64', 'fd00:18::7']);
  assert.match(r.log, /left out, shared with applications/);
  // app-nets.sh could not tell the LAN from the others: nothing is excluded, as before
  const none = run({ apps: '# none: LAN_SUBNET is not set\n', list: file('lan 172.18.0.0/16', 'lan fd00:18::/64') });
  assert.deepEqual(none.int, ['172.18.0.0/16 1;', 'fd00:18::/64 1;', '::1/128 1;']);
});

test('script: a damaged list leaves LAN_SUBNET only and says so once', () => {
  const only = ['192.168.1.0/24 1;', '::1/128 1;', 'fd00:18::/64 0;'];
  for (const d of [...C.damaged.filter((x) => !['# cordon local networks 1\nend'].includes(x)), file('lan 10.0.0.0/8', 'lan 10.0.0.0/8 1; 0.0.0.0/0'), file(...Array.from({ length: 51 }, (_, i) => `lan 10.0.${i}.0/24`)), 'x'.repeat(20000), '\0\0\0\0']) {
    const r = run({ list: d, env: { LOCAL_NETS: '100.64.0.0/10' } });
    assert.deepEqual([r.int, r.geo], [only, []], JSON.stringify(d.slice(0, 80)));
    assert.match(r.log, /ERROR: the saved list is damaged/);
    assert.equal(r.state.list, 'damaged');
    assert.equal(r.go(), '');
  }
  for (const prepare of [(f) => fs.mkdirSync(f('list')), (f) => { fs.writeFileSync(f('other'), file('lan 10.0.0.0/8')); fs.symlinkSync(f('other'), f('list')); }, (f) => fs.symlinkSync('/nowhere', f('list')), (f) => execFileSync('mkfifo', [f('list')])])
    assert.deepEqual(run({ prepare }).int, only);
  // no usable LAN_SUBNET either: only loopback
  for (const lan of ['', 'evil 1; 0.0.0.0/0', '0.0.0.0/0', '192.168.1.5/24']) {
    const r = run({ list: 'broken', lan });
    assert.deepEqual(r.int.filter((l) => l.endsWith(' 1;')), ['::1/128 1;'], lan);
    assert.match(r.log, /no network is local/);
  }
});

test('script: every network the agent accepts passes, every one it refuses does not', () => {
  for (const c of C.networks) {
    if (/\s/.test(c.in.trim())) continue; // what follows a space is a name there
    const r = run({ list: file(`lan ${c.out ?? c.in}`) });
    assert.equal(r.state.list, c.error ? 'damaged' : 'saved', c.in);
  }
  // the longest list there can be
  const nets = checkLocalNets(Array.from({ length: 50 }, (_, i) => ({ net: `2001:db8:1111:2222:3333:4444:5555:${(0x1000 + i).toString(16)}`, name: '😀'.repeat(40), kind: 'vpn' })));
  assert.equal(run({ list: renderLocalNets(nets) }).state.count, 50);
});

test('template, entrypoint, watcher and image fit together', () => {
  const tpl = read('../../../nginx/templates/conf.d/default.conf.template');
  const block = (name) => { const i = tpl.indexOf(`geo ${name} {`); return tpl.slice(i, tpl.indexOf('\n}', i)); };
  const [geo, int] = [block('$geo_ok'), block('$cordon_internal')];
  for (const n of ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10', 'fc00::/7']) { assert.ok(geo.includes(n), n); assert.ok(!int.includes(`${n} `), n); }
  assert.ok(int.includes('127.0.0.0/8 1;'));
  for (const [b, inc] of [[geo, 'cordon-local-nets.inc'], [int, 'cordon-internal-nets.inc']]) assert.ok(b.indexOf(inc) > 0 && b.indexOf(inc) < b.indexOf('cordon-app-nets.inc'), inc);
  const ep = read('../../../nginx/entrypoint/90-cordon.sh'), w = read('../../../nginx/scripts/watch.sh');
  for (const s of [ep, w]) assert.ok(s.indexOf('sh /opt/cordon/app-nets.sh') > 0 && s.indexOf('sh /opt/cordon/app-nets.sh') < s.indexOf('sh /opt/cordon/local-nets.sh'));
  for (const inc of ['cordon-local-nets.inc', 'cordon-internal-nets.inc']) assert.ok(w.includes(`/etc/nginx/conf.d/${inc}`));
  assert.match(read('../Dockerfile'), /^COPY .*\blocal-nets\.mjs\b/m);
});

// ── the agent ──
const TOKEN = 'test-token-'.padEnd(40, 'x');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
/** Docker mock whose "nginx container" runs the real script on the agent's folder */
async function start(t, st) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cordon-ln-'));
  const f = (n) => path.join(dir, n);
  for (const d of ['ctl', 'agent', 'bl', 'jail']) fs.mkdirSync(f(d));
  fs.writeFileSync(f('apps'), '172.18.0.0/16 0;\n');
  const script = () => execFileSync('sh', [SCRIPT, f('geo'), f('int'), f('ctl/local-nets.txt'), f('apps')], { env: { PATH: process.env.PATH, LAN_SUBNET: '192.168.1.0/24' }, encoding: 'utf8' });
  if (!st.old) script();
  const execs = new Map(); let n = 0;
  const srv = http.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', () => {
      const send = (o, code = 200) => { res.statusCode = code; res.setHeader('Content-Type', 'application/json'); res.end(JSON.stringify(o)); };
      let m;
      if (req.method === 'POST' && /^\/containers\/[^/]+\/exec/.test(req.url)) {
        const cmd = JSON.parse(body).Cmd.join(' '), id = `e${++n}`;
        const e = { code: st.fail?.(cmd) ? 1 : 0, out: '' };
        if (/local-nets\.sh$/.test(cmd) && !e.code) e.out = script();
        if (/^cat .*cordon-internal-nets\.inc$/.test(cmd)) { if (fs.existsSync(f('int'))) e.out = fs.readFileSync(f('int'), 'utf8'); else e.code = 1; }
        execs.set(id, e); st.cmds.push(cmd);
        return send({ Id: id }, 201);
      }
      if (req.method === 'POST' && (m = /^\/exec\/([^/]+)\/start/.exec(req.url))) {
        const o = Buffer.from(execs.get(m[1]).out), h = Buffer.alloc(8); h[0] = 1; h.writeUInt32BE(o.length, 4);
        return res.end(o.length ? Buffer.concat([h, o]) : undefined);
      }
      if ((m = /^\/exec\/([^/]+)\/json/.exec(req.url))) return send({ ExitCode: execs.get(m[1]).code });
      if (/^\/containers\/cordon-(updater|restarter)\//.test(req.url)) return send({ message: 'no such container' }, 404);
      if (/^\/containers\/[^/]+\/json/.test(req.url)) return send({ State: { Status: 'running', Running: st.running !== false }, RestartCount: 0, Config: { Image: 'img', Env: [] }, Mounts: [] });
      send({}, /stats/.test(req.url) ? 200 : 404);
    });
  });
  await new Promise((r) => srv.listen(f('docker.sock'), r));
  const port = 21000 + Math.floor(Math.random() * 2000);
  const agent = spawn(process.execPath, [new URL('../server.mjs', import.meta.url).pathname], {
    env: { ...process.env, DOCKER_SOCKET: f('docker.sock'), CONTROL_TOKEN: TOKEN, PORT: String(port), CONTROL_DIR: f('ctl'), AGENT_DIR: f('agent'), BLOCKLIST_DIR: f('bl'), F2B_JAIL_DIR: f('jail'), HEALTH_TICK_MS: '3600000' }, stdio: 'ignore' });
  t.after(() => { agent.kill(); srv.close(); });
  const call = async (method, body) => {
    const r = await fetch(`http://127.0.0.1:${port}/local-nets`, { method, headers: { Authorization: `Bearer ${TOKEN}`, 'Content-Type': 'application/json' }, body: body ? JSON.stringify(body) : undefined });
    return { status: r.status, body: await r.json() };
  };
  for (let i = 0; i < 50; i++) { try { await fetch(`http://127.0.0.1:${port}/health`); break; } catch { await sleep(100); } }
  await sleep(300);
  st.cmds.length = 0;
  return { f, call, saved: f('ctl/local-nets.txt') };
}

test('agent: save, read, reset; the list is in force when the answer comes', async (t) => {
  const st = { cmds: [] };
  const { f, call, saved } = await start(t, st);
  assert.deepEqual((await call('GET')).body, { ok: true, saved: false, damaged: false, nets: [], leftOut: [] });
  const r = await call('POST', { nets: [{ net: '192.168.1.9/24', name: 'Home', kind: 'lan' }, { net: '172.18.0.0/24', name: '', kind: 'lan' }], by: 'admin@example.com' });
  assert.equal(r.status, 200);
  assert.deepEqual([r.body.changed, r.body.saved, r.body.leftOut, r.body.nets[0]], [true, true, ['172.18.0.0/24'], { net: '192.168.1.0/24', name: 'Home', kind: 'lan' }]);
  assert.match(fs.readFileSync(f('int'), 'utf8'), /^192\.168\.1\.0\/24 1;$/m);
  assert.equal(fs.statSync(saved).mode & 0o777, 0o644, 'nginx and the dashboard run as other users');
  assert.ok(st.cmds.indexOf('nginx -t -q') > st.cmds.indexOf('sh /opt/cordon/local-nets.sh') && st.cmds.includes('nginx -s reload'));
  for (const bad of [{}, { nets: 'x' }, { nets: [{ net: '0.0.0.0/0', kind: 'lan' }] }]) { const e = await call('POST', bad); assert.equal(e.status, 400); assert.ok(e.body.field); }
  assert.equal((await call('POST', { reset: true })).body.saved, false);
  assert.ok(!fs.existsSync(saved));
  assert.match(fs.readFileSync(f('int'), 'utf8'), /^# default list$/m);
});

test('agent: nginx refuses → the old list is back in force; an older nginx is said so; a stopped one reads the list at its start', async (t) => {
  const st = { cmds: [], fail: null };
  const { f, call, saved } = await start(t, st);
  assert.equal((await call('POST', { nets: [{ net: '192.168.1.0/24', kind: 'lan' }] })).status, 200);
  const before = fs.readFileSync(saved, 'utf8');
  for (const cmd of ['nginx -t -q', 'nginx -s reload']) {
    st.fail = (c) => c === cmd;
    const e = await call('POST', { nets: [{ net: '10.0.0.0/8', kind: 'lan' }] });
    assert.equal(e.status, 502, cmd);
    assert.equal(fs.readFileSync(saved, 'utf8'), before);
    assert.match(fs.readFileSync(f('int'), 'utf8'), /^192\.168\.1\.0\/24 1;$/m);
  }
  st.fail = null;
  // damaged by hand: reported, and saving again repairs it
  fs.writeFileSync(saved, 'broken');
  assert.deepEqual((await call('GET')).body, { ok: true, saved: true, damaged: true, nets: [], leftOut: [] });
  assert.equal((await call('POST', { nets: [{ net: '10.0.0.0/8', kind: 'vpn' }] })).body.damaged, false);
  fs.rmSync(f('int'));
  assert.equal((await call('POST', { nets: [] })).status, 409);
  st.running = false;
  assert.equal((await call('POST', { nets: [] })).status, 200);
});
