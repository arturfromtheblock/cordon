// Fail2Ban jails for requests a browser sent for another site (*-xs) and the gate of the permanent ban: the files of
// the proxy stack agree with each other, and the agent writes the ban rules and the allowlist for the *-xs jails too.
// Run: node --test 'monitor/control/test/*.test.mjs'
import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { spawn } from 'node:child_process';
import { existsSync, mkdtempSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

const F2B = new URL('../../../fail2ban/', import.meta.url).pathname;
const JAILS = ['cordon-probe', 'cordon-notfound', 'cordon-limit', 'cordon-auth', 'cordon-modsec', 'cordon-trap'];

/** sections of a Fail2Ban ini file: { name: { key: value } } (comments and continuation lines dropped) */
function ini(file) {
  const out = {};
  let cur = null;
  for (const raw of readFileSync(file, 'utf8').split('\n')) {
    if (/^\s*(#|$)/.test(raw) || /^\s/.test(raw)) continue;
    const s = /^\[([^\]]+)\]/.exec(raw);
    if (s) { cur = out[s[1]] = {}; continue; }
    const kv = /^([^=]+?)\s*=\s*(.*)$/.exec(raw);
    if (kv && cur) cur[kv[1]] = kv[2];
  }
  return out;
}

test('jail.d/cordon.local: every jail has a twin *-xs with its own filter, the same log and the same thresholds', () => {
  const j = ini(path.join(F2B, 'jail.d/cordon.local'));
  for (const k of JAILS) {
    const a = j[k], b = j[`${k}-xs`];
    assert.ok(a && b, k);
    assert.equal(b.filter, `${k}-xs`);
    assert.equal(b.enabled, 'true');
    for (const o of ['logpath', 'maxretry', 'findtime']) assert.equal(b[o], a[o], `${k}-xs ${o}`);
    // its length grows only with its own earlier bans
    assert.equal(b['bantime.overalljails'], 'false', k);
    assert.equal(a['bantime.overalljails'], undefined, `${k} keeps the default (all jails)`);
    for (const f of [k, `${k}-xs`]) assert.ok(existsSync(path.join(F2B, `filter.d/${f}.conf`)), f);
    // the *-xs filter is the jail's filter with the other half of the cross-site mark
    const xs = readFileSync(path.join(F2B, `filter.d/${k}-xs.conf`), 'utf8');
    assert.match(xs, new RegExp(`^before = ${k}\\.conf$`, 'm'));
    assert.match(xs, /^prefregex = \^<F-CONTENT>\.\+\?<\/F-CONTENT>\\sxs=1\$$/m);
    // the base filter itself stays untouched; the mark is cut off by the override file Fail2Ban reads over it
    assert.doesNotMatch(readFileSync(path.join(F2B, `filter.d/${k}.conf`), 'utf8'), /prefregex|xs=/);
    const local = readFileSync(path.join(F2B, `filter.d/${k}.local`), 'utf8');
    assert.match(local, /^\[Definition\]$/m);
    assert.match(local, /^prefregex = \^\(\?!\.\*\\sxs=1\$\)<F-CONTENT>\.\+\?<\/F-CONTENT>\(\?:\\sxs=0\)\?\$$/m);
  }
  // design B: a ban path alone does not ban on the first request; WAF blocks and probe paths count a little longer
  assert.equal(j['cordon-trap'].maxretry, '2');
  assert.equal(j['cordon-modsec'].maxretry, '5');
  assert.equal(j['cordon-probe'].maxretry, '10');
});

test('cordon-recidive: own filter for the jails that count (not *-xs, not cordon-decoy-br), gate with the jail of the ban and the window', () => {
  const r = ini(path.join(F2B, 'jail.d/cordon.local'))['cordon-recidive'];
  assert.equal(r.filter, 'cordon-recidive');
  assert.equal(r.ignorecommand, 'python3 /data/action.d/cordon-recidive-gate.py <ip> <F-JAIL> %(findtime)s');
  const f = readFileSync(path.join(F2B, 'filter.d/cordon-recidive.conf'), 'utf8');
  assert.match(f, /^before = recidive\.conf$/m);
  const names = /^_jailname = <F-JAIL>cordon-\(\?:([a-z|]+)\)<\/F-JAIL>$/m.exec(f);
  assert.ok(names, 'jail name list');
  assert.deepEqual(names[1].split('|').map((n) => `cordon-${n}`), [...JAILS, 'cordon-decoy']);
  const gate = readFileSync(path.join(F2B, 'action.d/cordon-recidive-gate.py'), 'utf8');
  assert.deepEqual(JSON.parse(`[${/^JAILS = \(([^)]*)\)$/m.exec(gate)[1].replace(/'/g, '"')}]`), [...JAILS, 'cordon-decoy']);
});

test('detection jails: first hit bans without browser headers, the second with them; no twin *-xs, br never counts further', () => {
  const j = ini(path.join(F2B, 'jail.d/cordon.local'));
  const D = j['cordon-decoy'], B = j['cordon-decoy-br'];
  assert.deepEqual([D.maxretry, D.findtime, B.maxretry, B.findtime], ['1', '10m', '2', '10m']);
  for (const [k, x] of [['cordon-decoy', D], ['cordon-decoy-br', B]]) {
    assert.equal(x.enabled, 'true');
    assert.match(x.logpath, /cordon\.decoy\.log$/);
    assert.ok(existsSync(path.join(F2B, `filter.d/${k}.conf`)), k);
    assert.equal(j[`${k}-xs`], undefined);
  }
  assert.deepEqual([D['bantime.overalljails'], B['bantime.overalljails']], [undefined, 'false']);
});

/** Docker mock: every exec exits 0 */
function mockDocker(sock) {
  const srv = http.createServer((req, res) => {
    req.resume();
    req.on('end', () => {
      const send = (o, code = 200) => { res.statusCode = code; res.setHeader('Content-Type', 'application/json'); res.end(JSON.stringify(o)); };
      if (req.method === 'POST' && /^\/containers\/[^/]+\/exec/.test(req.url)) return send({ Id: 'e1' }, 201);
      if (req.method === 'POST' && /^\/exec\/[^/]+\/start/.test(req.url)) { res.statusCode = 200; return res.end(); }
      if (/^\/exec\/[^/]+\/json/.test(req.url)) return send({ ExitCode: 0 });
      if (/^\/containers\/cordon-(updater|restarter)\//.test(req.url)) return send({ message: 'no such container' }, 404);
      if (/^\/containers\/[^/]+\/json/.test(req.url)) return send({ State: { Status: 'running', Running: true, StartedAt: '2026-01-01T00:00:00Z' }, RestartCount: 0, Config: { Image: 'img', Env: [] }, Mounts: [] });
      if (/^\/containers\/[^/]+\/stats/.test(req.url)) return send({});
      send({ message: 'unknown' }, 404);
    });
  });
  return new Promise((r) => srv.listen(sock, () => r(srv)));
}
const TOKEN = 'test-token-'.padEnd(40, 'x');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function start(t, before = () => {}) {
  const dir = mkdtempSync(path.join(tmpdir(), 'cordon-f2b-'));
  for (const d of ['ctl', 'agent', 'bl', 'jail']) mkdirSync(path.join(dir, d));
  before(dir);
  const sock = path.join(dir, 'docker.sock');
  const srv = await mockDocker(sock);
  const port = 21000 + Math.floor(Math.random() * 2000);
  const agent = spawn(process.execPath, [new URL('../server.mjs', import.meta.url).pathname], {
    env: { ...process.env, DOCKER_SOCKET: sock, CONTROL_TOKEN: TOKEN, PORT: String(port), CONTROL_DIR: path.join(dir, 'ctl'), AGENT_DIR: path.join(dir, 'agent'),
      BLOCKLIST_DIR: path.join(dir, 'bl'), F2B_JAIL_DIR: path.join(dir, 'jail'), HEALTH_TICK_MS: '3600000' },
    stdio: 'ignore',
  });
  t.after(() => { agent.kill(); srv.close(); });
  const call = async (method, p, body) => {
    const r = await fetch(`http://127.0.0.1:${port}${p}`, { method, headers: { Authorization: `Bearer ${TOKEN}`, 'Content-Type': 'application/json' }, body: body ? JSON.stringify(body) : undefined });
    return { status: r.status, body: await r.json().catch(() => null) };
  };
  for (let i = 0; i < 50; i++) { try { await fetch(`http://127.0.0.1:${port}/health`); break; } catch { await sleep(100); } }
  await sleep(300);
  return { jail: path.join(dir, 'jail'), call };
}

const policy = (over = {}) => ({
  stages: [10, 60, 1440], recidive: { enabled: true, count: 4, days: 7 },
  jails: Object.fromEntries(JAILS.map((k) => [k, { enabled: true, maxretry: 5, findtime: 10, ...(over[k] ?? {}) }])),
});

test('ban rules: every *-xs jail gets the rule of its jail; "enabled" only when off (inert in a stack without the jail)', async (t) => {
  const { jail, call } = await start(t);
  const r = await call('POST', '/f2b/policy', { policy: policy({ 'cordon-modsec': { maxretry: 7, findtime: 20 }, 'cordon-limit': { enabled: false } }) });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  const j = ini(path.join(jail, 'zz-policy.local'));
  for (const k of JAILS) {
    const xs = j[`${k}-xs`];
    assert.ok(xs, `${k}-xs`);
    assert.equal(xs.maxretry, j[k].maxretry, `${k}-xs maxretry`);
    assert.equal(xs.findtime, j[k].findtime, `${k}-xs findtime`);
  }
  assert.deepEqual(j['cordon-modsec-xs'], { maxretry: '7', findtime: '20m' });
  assert.deepEqual(j['cordon-limit-xs'], { enabled: 'false', maxretry: '5', findtime: '10m' });
  assert.equal(j['cordon-limit'].enabled, 'false');
  // the permanent ban keeps its two values (count and window); the gate reads the window from it
  assert.deepEqual(j['cordon-recidive'], { enabled: 'true', maxretry: '4', findtime: '7d' });
});

/** length of the n-th ban in seconds as Fail2Ban calculates it: the first one plain, then bantime * factor * multiplier */
function lengths(d) {
  const base = Number(/^(\d+)m$/.exec(d.bantime)[1]) * 60;
  const [a, b] = d['bantime.factor'].split('/').map(Number);
  const m = d['bantime.multipliers'].split(' ').map(Number);
  assert.ok(m.every(Number.isInteger), 'Fail2Ban reads the multipliers as whole numbers');
  return [base, ...[1, 2].map((n) => base * (a / b) * m[n])];
}

test('ban rules: the first ban lasts the first stage, the next ones theirs – to the second', async (t) => {
  const { jail, call } = await start(t);
  for (const stages of [[10, 60, 1440], [1, 1, 1], [7, 11, 13], [49, 98, 10080], [1440, 10080, 525600]]) {
    assert.equal((await call('POST', '/f2b/policy', { policy: { ...policy(), stages } })).status, 200);
    assert.deepEqual(lengths(ini(path.join(jail, 'zz-policy.local')).DEFAULT), stages.map((s) => s * 60), stages.join(' '));
  }
});

test('ban rules: a file rendered by an older version is brought in line at the start, the saved rules stay as they are', async (t) => {
  const saved = JSON.stringify({ policy: { ...policy(), stages: [15, 60, 1440] }, savedAt: '2026-12-01T10:00:00.000Z', by: 'admin@example.com' });
  let ctl;
  const { jail } = await start(t, (dir) => {
    ctl = path.join(dir, 'ctl/f2b-policy.json');
    writeFileSync(ctl, saved);
    writeFileSync(path.join(dir, 'jail/zz-policy.local'), '[DEFAULT]\nbantime = 1m\nbantime.multipliers = 15 60 1440\n');
  });
  const file = path.join(jail, 'zz-policy.local');
  for (let i = 0; i < 30 && ini(file).DEFAULT.bantime === '1m'; i++) await sleep(100);
  assert.deepEqual(lengths(ini(file).DEFAULT), [900, 3600, 86400]);
  assert.match(readFileSync(file, 'utf8'), /^# 2026-12-01T10:00:00\.000Z by admin@example\.com$/m);
  assert.equal(readFileSync(ctl, 'utf8'), saved);
});

test('ban rules: a policy saved before the ban paths existed gives cordon-trap (and its twin) 2 requests', async (t) => {
  const { jail, call } = await start(t);
  const p = policy();
  delete p.jails['cordon-trap'];
  assert.equal((await call('POST', '/f2b/policy', { policy: p })).status, 200);
  const j = ini(path.join(jail, 'zz-policy.local'));
  assert.equal(j['cordon-trap'].maxretry, '2');
  assert.equal(j['cordon-trap-xs'].maxretry, '2');
});

test('ban rules: the detection jails – defaults for a policy without them, own values otherwise; no "enabled = true" and no twin', async (t) => {
  const { jail, call } = await start(t);
  assert.equal((await call('POST', '/f2b/policy', { policy: policy() })).status, 200);
  let j = ini(path.join(jail, 'zz-policy.local'));
  // without "enabled" the section switches nothing on in a stack whose jail.d does not know the jail (update, rollback)
  assert.deepEqual([j['cordon-decoy'], j['cordon-decoy-br']], [{ maxretry: '1', findtime: '10m' }, { maxretry: '2', findtime: '10m' }]);
  assert.ok(!j['cordon-decoy-xs'] && !j['cordon-decoy-br-xs']);
  const p = policy();
  p.jails['cordon-decoy'] = { enabled: false, maxretry: 3, findtime: 60 };
  assert.equal((await call('POST', '/f2b/policy', { policy: p })).status, 200);
  j = ini(path.join(jail, 'zz-policy.local'));
  assert.deepEqual(j['cordon-decoy'], { enabled: 'false', maxretry: '3', findtime: '60m' });
});

test('allowlist: an address that skips Fail2Ban is ignored by the *-xs jails as well', async (t) => {
  const { jail, call } = await start(t);
  const e = { cidr: '5.6.7.8/32', note: 'office', createdBy: 'admin@example.com', created: '2026-12-01T10:00:00.000Z', expires: null,
    f2b: true, rate: false, bans: false, geo: false, waf: 'on' };
  const r = await call('POST', '/allowlist', { entries: [e] });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  const j = ini(path.join(jail, 'zz-allowlist.local'));
  for (const k of [...JAILS, ...JAILS.map((x) => `${x}-xs`), 'cordon-decoy', 'cordon-decoy-br', 'cordon-recidive']) assert.equal(j[k]?.ignoreip, '%(known/ignoreip)s 5.6.7.8/32', k);
});
