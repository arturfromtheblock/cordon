// DNS providers for certificates: rules, what reaches acme.sh, and that an access never leaves the agent.
// Run: node --test 'monitor/control/test/*.test.mjs'
import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { execFileSync, spawn, spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, statSync, writeFileSync, chmodSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { DNS_PROVIDERS, SYNC_SCRIPT, checkAccess, domainArgs, dnsRefused, formatDns, maskSecrets, nextDns, parseDns, parseUse, planOf, publicDns, savedNames, secretsOf, syncEnv, withoutAccess } from '../dns-providers.mjs';

const fill = (p, n) => p.padEnd(n, '0');
const A = {
  cloudflare: { CF_Token: fill('cf-Token_', 40) },
  hetzner: { HETZNER_TOKEN: fill('hzToken', 64) },
  ionos: { IONOS_PREFIX: fill('ab12', 32), IONOS_SECRET: fill('Sec-ret_', 86) },
  inwx: { INWX_User: 'mueller', INWX_Password: 'a$b&c;|<d>%s*(x)#!{e}~^?', INWX_Shared_Secret: 'JBSWY3DPEHPK3PXP' },
  netcup: { NC_Apikey: fill('ncRest', 64) },
  ovh: { OVH_END_POINT: 'ovh-eu', OVH_AK: fill('ovhAK', 16), OVH_AS: fill('ovhAS', 32), OVH_CK: fill('ovhCK', 32) },
  route53: { AWS_ACCESS_KEY_ID: 'AKIAIOSFODNN7EXAMPLE', AWS_SECRET_ACCESS_KEY: 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY' },
};
const LEGACY = { email: 'ops@example.com', alias: 'acme.example.net' };
const field = (f) => (e) => e.status === 400 && e.field === f;

test('every provider: a complete access passes, a missing or foreign field is refused by name', () => {
  assert.deepEqual(Object.keys(DNS_PROVIDERS), ['desec', ...Object.keys(A)]);
  for (const [id, a] of Object.entries(A)) {
    assert.deepEqual(checkAccess(id, a), a, id);
    for (const [k, f] of Object.entries(DNS_PROVIDERS[id].fields)) if (!f.optional) assert.throws(() => checkAccess(id, { ...a, [k]: '' }), field(k), k);
    assert.throws(() => checkAccess(id, { ...a, PATH: '/x' }), field('access'));
    assert.throws(() => checkAccess(id, null), field('access'));
  }
  for (const id of ['desec', 'constructor', '', null, 'dns_cf']) assert.throws(() => checkAccess(id, {}), field('provider'));
});

test('no value can leave the single quotes of account.conf, end a line or be anything but text', () => {
  for (const [id, a] of Object.entries(A)) for (const k of Object.keys(a)) {
    for (const x of ["'", '"', '\\', '`', ' ', '\n', '\r', '\0', '\t', 'ä', '\u2028']) {
      assert.throws(() => checkAccess(id, { ...a, [k]: a[k] + x }), (e) => field(k)(e) && !e.message.includes(a[k]), `${k} ${JSON.stringify(x)}`);
    }
    for (const x of [7, {}, [a[k]], true, 'x'.repeat(500)]) assert.throws(() => checkAccess(id, { ...a, [k]: x }), field(k), k);
  }
});

test('netcup: the new key (64 characters) works alone, the older one needs password and customer number', () => {
  const old = { NC_Apikey: fill('ccp', 50) };
  assert.throws(() => checkAccess('netcup', old), field('NC_Apipw'));
  assert.throws(() => checkAccess('netcup', { ...old, NC_Apipw: 'secret-pw' }), field('NC_CID'));
  assert.ok(checkAccess('netcup', { ...old, NC_Apipw: 'secret-pw', NC_CID: '123456' }));
});

test('dns.json: missing or damaged = deSEC as before; read back as written; bad entries count as not set', () => {
  for (const raw of [null, '', '{', '[]', '{"provider":"x"}']) assert.deepEqual(parseDns(raw), { provider: 'desec', alias: null, access: {} });
  const d = { provider: 'hetzner', alias: 'acme.example.com', access: { hetzner: A.hetzner, ovh: A.ovh } };
  assert.deepEqual(parseDns(formatDns(d)), d);
  assert.deepEqual(parseDns(JSON.stringify({ ...d, alias: 'Bad Host', access: { hetzner: { HETZNER_TOKEN: "x';id;'" }, ovh: A.ovh } })), { provider: 'hetzner', alias: null, access: { ovh: A.ovh } });
});

test('a change: a new provider needs its access, an access not sent stays, deSEC keeps the others', () => {
  const none = parseDns(null);
  assert.throws(() => nextDns(none, { provider: 'hetzner' }), field('access'));
  assert.throws(() => nextDns(none, { provider: 'nope' }), field('provider'));
  assert.throws(() => nextDns(none, { provider: 'hetzner', alias: 'x y', access: A.hetzner }), field('alias'));
  const h = nextDns(none, { provider: 'hetzner', alias: 'acme.example.com', access: A.hetzner });
  assert.equal(nextDns(h, { provider: 'hetzner', alias: '' }).alias, null);
  assert.equal(nextDns(h, { provider: 'hetzner' }).alias, 'acme.example.com');
  const c = nextDns(h, { provider: 'cloudflare', access: A.cloudflare });
  assert.equal(c.alias, null, 'the forwarding zone of another provider is not taken over');
  assert.deepEqual(Object.keys(nextDns(c, { provider: 'desec' }).access), ['hetzner', 'cloudflare']);
  assert.deepEqual(Object.keys(withoutAccess(c, 'hetzner').access), ['cloudflare']);
});

test('how a request is made: deSEC with alias as before, others in the own zone or with their own alias', () => {
  const none = parseDns(null);
  assert.deepEqual(planOf(none, LEGACY), { hook: 'dns_desec', wait: 300, env: {}, alias: 'acme.example.net' });
  assert.match(planOf(none, { ...LEGACY, alias: null }).missing, /ACME alias/);
  const h = nextDns(none, { provider: 'hetzner', access: A.hetzner });
  assert.deepEqual(planOf(h, LEGACY), { hook: 'dns_hetznercloud', wait: 120, env: A.hetzner, alias: null }, 'the deSEC zone is not used with another provider');
  assert.match(planOf(h, { ...LEGACY, email: null }).missing, /e-mail/);
  assert.match(planOf(withoutAccess(h, 'hetzner'), LEGACY).missing, /access/);
  assert.deepEqual(domainArgs(['a.example.com', 'b.example.com'], null), ['-d', 'a.example.com', '-d', 'b.example.com']);
  assert.deepEqual(domainArgs(['a.example.com', 'b.example.com'], 'x.example.net'), ['-d', 'a.example.com', '--challenge-alias', 'x.example.net', '-d', 'b.example.com', '--challenge-alias', 'x.example.net']);
});

test('the dashboard learns names only; secrets are taken out of command output in every spelling', () => {
  const d = { provider: 'ovh', alias: null, access: A };
  const pub = JSON.stringify(publicDns(d, { ovh: 2 }));
  for (const a of Object.values(A)) for (const v of Object.values(a)) assert.ok(!pub.includes(v), v);
  assert.deepEqual(publicDns(d, { ovh: 2 }).access.ovh, { set: ['OVH_END_POINT', 'OVH_AK', 'OVH_AS', 'OVH_CK'], certs: 2 });
  assert.equal(publicDns(d, null).access.ovh.certs, null);
  const pw = A.inwx.INWX_Password, xml = pw.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  const out = maskSecrets(`The consumer key is invalid: ${A.ovh.OVH_CK}\n${pw} ${xml} ${encodeURIComponent(A.route53.AWS_SECRET_ACCESS_KEY)}\nCookie: domrobot=abc123; path\nAuthorization: Bearer zzz`, secretsOf(d));
  for (const s of [A.ovh.OVH_CK, pw, xml, 'EXAMPLEKEY', 'abc123', 'zzz']) assert.ok(!out.includes(s), s);
  assert.match(out, /consumer key is invalid: \[hidden\]/);
  assert.equal(maskSecrets('nothing here', [undefined, '', 'abc']), 'nothing here');
});

test('certificates per provider: from acme.sh\'s own files, only issued ones', () => {
  const f = (d, hook, due = true) => `/acme.sh/${d}/x.conf:Le_Webroot='${hook}'\n${due ? `/acme.sh/${d}/x.conf:Le_NextRenewTime='1798859881'\n` : ''}`;
  assert.deepEqual(parseUse(f('m_ecc', 'dns_desec') + f('sites/a/a_ecc', 'dns_cf') + f('sites/b/b_ecc', 'dns_cf,dns_cf') + f('sites/c/c_ecc', 'dns_cf', false) + f('x_ecc', 'no')), { desec: 1, cloudflare: 2 });
  assert.deepEqual(parseUse(''), {});
  assert.equal(parseUse(f('m_ecc', 'dns_cf') + 'grep: /acme.sh/x_ecc/x.conf: Permission denied\n'), null);
  assert.ok(dnsRefused('[x] Error adding TXT record to domain: _acme-challenge.a.example.com')); assert.ok(!dnsRefused('Verify error'));
});

test('account.conf: the script replaces exactly the names of the provider, for root alone, never through a link', () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'cordon-acme-')), conf = path.join(dir, 'account.conf');
  const run = (d, ids) => execFileSync('sh', ['-c', SYNC_SCRIPT.replace('cd /acme.sh', `cd '${dir}'`)], { env: { PATH: process.env.PATH, ...syncEnv(d, ids) }, stdio: 'pipe' });
  const value = (k) => execFileSync('sh', ['-c', `. '${conf}'; printf %s "$SAVED_${k}"`]).toString();
  writeFileSync(conf, "ACCOUNT_EMAIL='x'\nSAVED_DEDYN_TOKEN='keep'\nSAVED_INWX_Cookie='old'\nINWX_User='old'\nSAVED_CF_Token='other'"); chmodSync(conf, 0o677);
  const d = { provider: 'inwx', alias: 'acme.example.com', access: A };
  run(d, ['inwx']);
  assert.equal(statSync(conf).mode & 0o777, 0o600);
  for (const [k, v] of Object.entries(A.inwx)) assert.equal(value(k), v, k);
  assert.equal(value('DEDYN_TOKEN'), 'keep'); assert.equal(value('CF_Token'), 'other'); assert.equal(value('INWX_Cookie'), '', 'the session of the earlier account goes');
  assert.equal(readFileSync(path.join(dir, 'cordon-dns'), 'utf8'), 'provider=inwx\nalias=acme.example.com\n');
  run({ ...withoutAccess(d, 'inwx'), alias: null }, ['inwx']);
  assert.ok(!savedNames('inwx').some((k) => readFileSync(conf, 'utf8').includes(k)));
  assert.equal(readFileSync(path.join(dir, 'cordon-dns'), 'utf8'), 'provider=inwx\n');
  run({ provider: 'desec', alias: null, access: {} }, []);
  assert.ok(!existsSync(path.join(dir, 'cordon-dns'))); assert.match(readFileSync(conf, 'utf8'), /ACCOUNT_EMAIL='x'\nSAVED_DEDYN_TOKEN='keep'/);
  assert.deepEqual(readdirSync(dir), ['account.conf'], 'no temporary file left');
  const link = mkdtempSync(path.join(tmpdir(), 'cordon-acme-')); execFileSync('ln', ['-s', conf, path.join(link, 'account.conf')]);
  assert.throws(() => execFileSync('sh', ['-c', SYNC_SCRIPT.replace('cd /acme.sh', `cd '${link}'`)], { env: { PATH: process.env.PATH, ...syncEnv(d, ['inwx']) }, stdio: 'pipe' }));
});

test('netcup: from an answer with several domains only the one with exactly the name asked for is left', () => {
  const file = new URL('../dns_netcup.sh', import.meta.url).pathname, dir = mkdtempSync(path.join(tmpdir(), 'cordon-nc-'));
  mkdirSync(path.join(dir, 'dnsapi')); writeFileSync(path.join(dir, 'dnsapi', 'dns_netcup.sh'), '_nc_endrest=https://api\n');
  const one = (id, fqdn, managed) => `{"id": ${id}, "fqdn": "${fqdn}", "isDnsManaged": ${managed}}`;
  const ask = (q, answer) => execFileSync('sh', ['-c', `_contains() { printf '%s' "$1" | grep -q "$2"; }; _get() { printf '%s' "$ANSWER"; }; . '${file}'; _nc_rest GET "domain?fqdn=${q}"; printf '%s' "$response"`],
    { env: { PATH: process.env.PATH, _SCRIPT_HOME: dir, ANSWER: answer }, encoding: 'utf8' });
  const list = (l) => `{"success": true,\n "data": {"totalEntries": ${l.length}, "entries": [${l.join(',\n ')}]}}`;
  const all = list([one(1, 'my-example.com', false), one(2, 'example.com', true), one(3, 'xexample.com', false)]);
  assert.deepEqual(JSON.parse(ask('example.com', all)).data, [{ id: 2, fqdn: 'example.com', isDnsManaged: true }]);
  assert.deepEqual(JSON.parse(ask('example.com', list([one(1, 'my-example.com', true)]))), { success: true, data: [] }, 'not in the account: nothing, never another domain');
  const err = '{"success": false, "error": {"code": "resourceDoesNotExist"}}'; assert.equal(ask('example.com', err), err);
});

// ── the agent against a stand-in for Docker ──
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
function mockDocker(sock, st) {
  const srv = http.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', () => {
      const send = (code, o) => { res.statusCode = code; res.setHeader('Content-Type', 'application/json'); res.end(JSON.stringify(o ?? {})); };
      if (/\/containers\/cordon-acme\/json/.test(req.url)) return send(200, { State: { Running: true }, Config: { Env: st.acmeEnv } });
      if (req.method === 'POST' && req.url === '/containers/cordon-acme/exec') { st.execs.push(JSON.parse(body)); return send(201, { Id: String(st.execs.length - 1) }); }
      let m = /^\/exec\/(\d+)\/(start|json)$/.exec(req.url);
      if (m) {
        const e = st.execs[m[1]], r = e.answer ??= st.answer(e.Cmd.slice(4), e.Env ?? []); // each command runs once
        if (m[2] === 'json') return send(200, { ExitCode: r.code });
        const p = Buffer.from(r.out ?? ''), h = Buffer.alloc(8); h.writeUInt32BE(p.length, 4);
        return res.end(Buffer.concat([h, p]));
      }
      return send(404, { message: 'no such container' });
    });
  });
  return new Promise((r) => srv.listen(sock, () => r(srv)));
}

test('agent: choice, request, wrong access, change of provider and removal – no value in answers, logs, jobs or commands', async (t) => {
  const dir = mkdtempSync(path.join(tmpdir(), 'cordon-dns-'));
  for (const d of ['ctl', 'agent', 'bl', 'certs', 'ingest', 'jail']) mkdirSync(path.join(dir, d));
  writeFileSync(path.join(dir, 'ctl', 'sites.json'), JSON.stringify({ version: 1, sites: [{ ...JSON.parse(readFileSync(new URL('../../app/test/fixtures/site-cases.json', import.meta.url), 'utf8')).base, id: 'app', cert: 'own' }] }));
  const sock = path.join(dir, 'docker.sock'), DESEC = fill('desecTok', 28);
  const st = { execs: [], acmeEnv: [`DEDYN_TOKEN=${DESEC}`, 'LETSENCRYPT_EMAIL=ops@example.com', 'ACME_ALIAS=acme.example.net'], use: '', fail: '', syncCode: 0,
    answer(cmd, env) {
      // with st.fs the site's state is a real folder: moved, removed and read by the agent's own commands
      const real = (x) => x.replaceAll('/acme.sh/', `${st.fs}/`), home = st.fs && cmd.some((x) => x.startsWith('/acme.sh/sites/'));
      if (st.fs && cmd[0] === 'find') { const f = spawnSync('find', cmd.slice(1).map((x) => (x === '/acme.sh' ? st.fs : x)), { encoding: 'utf8' }); return { code: f.status, out: f.stdout.replaceAll(`${st.fs}/`, '/acme.sh/') }; }
      if (home && (cmd[0] === 'rm' || cmd[0] === 'sh')) return { code: spawnSync(cmd[0], cmd.slice(1).map(real)).status, out: '' };
      if (home && cmd[0] === '--issue') {
        const at = path.join(st.fs, 'sites/app/app_ecc'); mkdirSync(at, { recursive: true });
        writeFileSync(path.join(at, 'app.conf'), `Le_Webroot='${cmd[cmd.indexOf('--dns') + 1]}'\n${st.fail ? '' : "Le_NextRenewTime='1'\n"}`);
      }
      if (cmd[0] === 'find' && cmd.includes('grep')) return { code: 0, out: st.use };
      if (cmd[0] === 'sh') return { code: st.syncCode, out: '' };
      // acme.sh at its most talkative: prints what it was given
      if (cmd[0] === '--issue') return { code: st.fail ? 1 : 0, out: `env ${env.join(' ')} ${DESEC}\n${st.fail}\n` };
      return { code: 0, out: '' };
    } };
  const srv = await mockDocker(sock, st);
  const port = 24100 + Math.floor(Math.random() * 800), TOKEN = 'test-token-'.padEnd(40, 'x');
  let out = '', answers = '';
  const agent = spawn(process.execPath, [new URL('../server.mjs', import.meta.url).pathname], { stdio: ['ignore', 'pipe', 'pipe'],
    env: { ...process.env, DOCKER_SOCKET: sock, CONTROL_TOKEN: TOKEN, PORT: String(port), CONTROL_DIR: path.join(dir, 'ctl'), AGENT_DIR: path.join(dir, 'agent'), BLOCKLIST_DIR: path.join(dir, 'bl'),
      SITECERTS_DIR: path.join(dir, 'certs'), INGEST_DIR: path.join(dir, 'ingest'), F2B_JAIL_DIR: path.join(dir, 'jail') } });
  agent.stdout.on('data', (c) => { out += c; }); agent.stderr.on('data', (c) => { out += c; });
  t.after(() => { agent.kill(); srv.close(); });
  const call = async (method, p, body) => {
    const r = await fetch(`http://127.0.0.1:${port}${p}`, { method, headers: { Authorization: `Bearer ${TOKEN}`, 'Content-Type': 'application/json' }, body: body ? JSON.stringify({ by: 'a@example.com', ...body }) : undefined });
    const text = await r.text(); answers += text; return { status: r.status, data: JSON.parse(text) };
  };
  for (let i = 0; i < 50; i++) { try { await call('GET', '/health'); break; } catch { await sleep(100); } }
  const request = async () => {
    const r = await call('POST', '/sites/cert', { id: 'app', staging: true }); if (r.status !== 200) return r;
    for (;;) { const j = (await call('GET', '/sites/cert-jobs')).data; if (!j.running) return { status: 200, job: j.jobs[0], exec: st.execs.filter((e) => e.Cmd[4] === '--issue').at(-1) }; await sleep(50); }
  };
  const file = path.join(dir, 'agent', 'dns.json');

  // nothing chosen: as before
  assert.deepEqual((await call('GET', '/acme')).data.dns, { provider: 'desec', alias: null, access: {} });
  let r = await request();
  assert.equal(r.job.state, 'ok', r.job.error); assert.equal(r.exec.Env, undefined);
  assert.deepEqual(r.exec.Cmd.slice(9), ['letsencrypt_test', '--dns', 'dns_desec', '--dnssleep', '300', '-d', 'app.example.com', '--challenge-alias', 'acme.example.net', '--force'].slice(1));
  assert.ok(!existsSync(file));

  // own zone at Hetzner
  assert.equal((await call('POST', '/acme/dns', { provider: 'hetzner' })).status, 400);
  assert.equal((await call('POST', '/acme/dns', { provider: 'hetzner', access: A.hetzner })).status, 200);
  assert.equal(statSync(file).mode & 0o777, 0o600);
  r = await request();
  assert.equal(r.job.state, 'ok'); assert.deepEqual(r.exec.Env, [`HETZNER_TOKEN=${A.hetzner.HETZNER_TOKEN}`]);
  assert.ok(r.exec.Cmd.includes('dns_hetznercloud') && !r.exec.Cmd.includes('--challenge-alias')); assert.match(r.job.log, /HETZNER_TOKEN=\[hidden\] \[hidden\]/);
  assert.ok(st.execs.some((e) => e.Cmd.includes('chmod') && e.Cmd.includes('600')), 'account.conf set to 0600 after the run');

  // wrong access: a clear reason
  st.fail = 'Error adding TXT record to domain: _acme-challenge.app.example.com';
  r = await request(); assert.equal(r.job.state, 'failed'); assert.match(r.job.error, /DNS provider did not take the record/); st.fail = '';

  // change of provider: the earlier access stays while a certificate renews with it, then it goes
  const line = (hook) => `/acme.sh/sites/app/app_ecc/app.conf:Le_Webroot='${hook}'\n/acme.sh/sites/app/app_ecc/app.conf:Le_NextRenewTime='1'\n`;
  st.use = line('dns_hetznercloud');
  r = await call('POST', '/acme/dns', { provider: 'ovh', alias: 'acme.example.org', access: A.ovh });
  assert.equal(r.data.dns.access.hetzner.certs, 1); assert.equal(r.data.dns.access.ovh.certs, 0);
  st.use = line('dns_ovh');
  r = await request(); assert.ok(r.exec.Cmd.includes('acme.example.org'));
  for (let i = 0; i < 40 && 'hetzner' in parseDns(readFileSync(file, 'utf8')).access; i++) await sleep(50);
  assert.deepEqual(Object.keys((await call('GET', '/acme')).data.dns.access), ['ovh']);
  const drop = st.execs.filter((e) => e.Cmd[4] === 'sh' && e.Env).at(-1).Env;
  assert.ok(drop.some((x) => x.startsWith('CORDON_DROP=HETZNER_TOKEN')) && drop.includes('CORDON_SET='));

  // the acme container does not take it: nothing changed
  st.syncCode = 1; const before = readFileSync(file, 'utf8');
  assert.equal((await call('POST', '/acme/dns', { provider: 'route53', access: A.route53 })).status, 502); assert.equal(readFileSync(file, 'utf8'), before); st.syncCode = 0;

  // netcup: acme.sh gets the corrected script before every request, other providers never do
  const placed = () => st.execs.map((e, i) => (e.Env?.some((x) => x.startsWith('CORDON_HOOK=')) ? i : -1)).filter((i) => i >= 0);
  assert.deepEqual(placed(), []);
  await call('POST', '/acme/dns', { provider: 'netcup', access: A.netcup }); assert.equal(placed().length, 1);
  r = await request(); assert.equal(r.job.state, 'ok'); assert.ok(placed().length === 2 && placed()[1] < st.execs.indexOf(r.exec), 'before the request');
  assert.match(st.execs[placed()[1]].Env[0], /domain\?fqdn=/); assert.match(st.execs[placed()[1]].Cmd.join(' '), /mv -f "\$t" \/acmebin\/dnsapi\/dns_netcup$/);
  await call('POST', '/acme/dns', { provider: 'ovh', alias: 'acme.example.org', access: A.ovh }); await call('POST', '/acme/dns/remove', { provider: 'netcup' });

  // removal
  assert.equal((await call('POST', '/acme/dns/remove', { provider: 'desec' })).status, 400);
  r = await call('POST', '/acme/dns/remove', { provider: 'ovh' }); assert.deepEqual(r.data.dns, { provider: 'ovh', alias: 'acme.example.org', access: {} });
  assert.equal((await request()).status, 409);

  // a first request with a new provider fails: the certificate in use keeps its state and its access, then the new one takes over
  const state = () => JSON.parse(readFileSync(path.join(dir, 'agent', 'cert-state.json'), 'utf8')).sites.app;
  const conf = () => readFileSync(path.join(st.fs, 'sites/app/app_ecc/app.conf'), 'utf8'), stored = () => Object.keys(parseDns(readFileSync(file, 'utf8')).access);
  st.fs = path.join(dir, 'acme'); mkdirSync(path.join(st.fs, 'sites'), { recursive: true });
  await call('POST', '/acme/dns', { provider: 'ovh', access: A.ovh });
  assert.equal((await request()).job.state, 'ok');
  await call('POST', '/acme/dns', { provider: 'cloudflare', access: A.cloudflare });
  st.fail = 'Error adding TXT record to domain: _acme-challenge.app.example.com';
  for (let i = 0; i < 2; i++) {
    r = await request(); assert.equal(r.job.state, 'failed'); assert.match(r.job.log, /earlier certificate stays in use/); await sleep(300);
    assert.deepEqual(state(), { domains: ['app.example.com'], ok: true }); assert.match(conf(), /dns_ovh/); assert.deepEqual(readdirSync(path.join(st.fs, 'sites')), ['app']);
    assert.deepEqual(stored().sort(), ['cloudflare', 'ovh']);
  }
  st.fail = ''; assert.equal((await request()).job.state, 'ok');
  for (let i = 0; i < 40 && stored().length > 1; i++) await sleep(50);
  assert.deepEqual(stored(), ['cloudflare']); assert.match(conf(), /dns_cf/); assert.deepEqual(readdirSync(path.join(st.fs, 'sites')), ['app']);
  await call('POST', '/acme/dns/remove', { provider: 'cloudflare' });

  const cmds = JSON.stringify(st.execs.map((e) => e.Cmd)), kept = readdirSync(path.join(dir, 'ctl'), { recursive: true, withFileTypes: true }).filter((f) => f.isFile()).map((f) => readFileSync(path.join(f.parentPath, f.name), 'utf8')).join('') + readFileSync(path.join(dir, 'agent', 'cert-jobs.json'), 'utf8');
  for (const v of [DESEC, ...secretsOf({ access: { hetzner: A.hetzner, ovh: A.ovh, route53: A.route53, cloudflare: A.cloudflare } })])
    for (const [where, text] of Object.entries({ log: out, answers, cmds, kept, store: readFileSync(file, 'utf8') })) assert.ok(!text.includes(v), `${where}: ${v}`);
});
