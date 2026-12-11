// User-agent rules and the bot check key in the agent: stored, rendered, tested with nginx and put back when nginx
// rejects them. Runs the agent against a mock Docker socket. Run: node --test 'monitor/control/test/*.test.mjs'
import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { spawn } from 'node:child_process';
import { mkdtempSync, mkdirSync, readFileSync, existsSync, statSync, symlinkSync, writeFileSync, lstatSync, readdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

const TOKEN = 'test-token-'.padEnd(40, 'x');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/** Docker mock: every container runs; exec calls are recorded and exit with st.exit(cmd) (default 0) */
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
        execs.set(id, cmd); st.cmds.push(`${m[1]}: ${cmd.join(' ')}`);
        return send({ Id: id }, 201);
      }
      if (req.method === 'POST' && /^\/exec\/[^/]+\/start/.test(req.url)) { res.statusCode = 200; return res.end(); }
      if ((m = /^\/exec\/([^/]+)\/json/.exec(req.url))) return send({ ExitCode: st.exit ? st.exit(execs.get(m[1])) : 0 });
      if (/^\/containers\/cordon-(updater|restarter)\//.test(req.url)) return send({ message: 'no such container' }, 404);
      if (/^\/containers\/[^/]+\/json/.test(req.url)) return send({ State: { Status: 'running', Running: st.running !== false, StartedAt: '2026-01-01T00:00:00Z' }, RestartCount: 0, Config: { Image: 'img', Env: [] }, Mounts: [] });
      if (/^\/containers\/[^/]+\/stats/.test(req.url)) return send({});
      send({ message: 'unknown' }, 404);
    });
  });
  return new Promise((r) => srv.listen(sock, () => r(srv)));
}

async function start(t, prepare = () => {}) {
  const dir = mkdtempSync(path.join(tmpdir(), 'cordon-ua-'));
  for (const d of ['ctl', 'agent', 'bl', 'jail']) mkdirSync(path.join(dir, d));
  prepare(path.join(dir, 'ctl'));
  const sock = path.join(dir, 'docker.sock');
  const st = { cmds: [] };
  const srv = await mockDocker(sock, st);
  const port = 19000 + Math.floor(Math.random() * 2000);
  const agent = spawn(process.execPath, [new URL('../server.mjs', import.meta.url).pathname], {
    env: { ...process.env, DOCKER_SOCKET: sock, CONTROL_TOKEN: TOKEN, PORT: String(port), CONTROL_DIR: path.join(dir, 'ctl'), AGENT_DIR: path.join(dir, 'agent'),
      BLOCKLIST_DIR: path.join(dir, 'bl'), F2B_JAIL_DIR: path.join(dir, 'jail'), HEALTH_TICK_MS: '3600000' },
    stdio: 'ignore',
  });
  t.after(() => { agent.kill(); srv.close(); });
  const call = async (method, p, body, token = TOKEN) => {
    const r = await fetch(`http://127.0.0.1:${port}${p}`, { method, headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' }, body: body ? JSON.stringify(body) : undefined });
    return { status: r.status, body: await r.json().catch(() => null) };
  };
  for (let i = 0; i < 50; i++) { try { await fetch(`http://127.0.0.1:${port}/health`); break; } catch { await sleep(100); } }
  await sleep(300); // the start tasks (key, sync) have run
  return { ctl: path.join(dir, 'ctl'), st, call };
}
const rule = (text, action = 'block', extra = {}) => ({ text, action, note: '', by: 'admin@example.com', at: '2026-11-16T10:00:00.000Z', ...extra });

test('user-agent rules: empty at first; a valid set is rendered, tested, reloaded and stored', async (t) => {
  const { ctl, st, call } = await start(t);
  assert.deepEqual((await call('GET', '/ua-rules')).body, { blockEmpty: false, rules: [] });
  assert.ok(!existsSync(path.join(ctl, 'ua-rules.conf')), 'no file before the first save (sites include it with a glob)');
  st.cmds.length = 0;
  const set = { blockEmpty: true, rules: [rule('GPTBot'), rule('HeadlessChrome', 'check', { note: 'automation' }), rule('sqlmap/1.')] };
  const r = await call('POST', '/ua-rules', { ...set, meta: { by: 'admin@example.com' } });
  assert.equal(r.status, 200);
  assert.deepEqual(r.body, { ok: true, ...set });
  // blocking rules first, the check after them; nothing but letters, digits and \xHH inside the quotes
  assert.deepEqual(readFileSync(path.join(ctl, 'ua-rules.conf'), 'utf8').split('\n').filter((l) => l && !l.startsWith('#')),
    ['"1:" 1;', '"~*^1:.*GPTBot" 1;', '"~*^1:.*sqlmap\\x2f1\\x2e" 1;', '"~*^1:.*HeadlessChrome" 2;']);
  assert.deepEqual(st.cmds, ['cordon-nginx: nginx -t -q', 'cordon-nginx: nginx -s reload']);
  const stored = JSON.parse(readFileSync(path.join(ctl, 'ua-rules.json'), 'utf8'));
  assert.equal(stored.version, 1);
  assert.equal(stored.by, 'admin@example.com');
  assert.deepEqual((await call('GET', '/ua-rules')).body, set);
  // the same set again: nothing to test or reload
  st.cmds.length = 0;
  assert.equal((await call('POST', '/ua-rules', set)).status, 200);
  assert.deepEqual(st.cmds, []);
});

test('user-agent rules: a set that breaks a rule is refused with the reason and changes nothing', async (t) => {
  const { ctl, st, call } = await start(t);
  assert.equal((await call('POST', '/ua-rules', { blockEmpty: false, rules: [rule('GPTBot')] })).status, 200);
  const before = readFileSync(path.join(ctl, 'ua-rules.conf'), 'utf8');
  st.cmds.length = 0;
  for (const bad of [{ rules: [rule('Mozilla')] }, { rules: [rule('x')] }, { rules: [rule('ok', 'drop')] }, { rules: [rule('a\nb')] }, { rules: [rule('abc'), rule('ABC')] },
    { rules: 'x' }, { blockEmpty: 'yes', rules: [] }, { rules: Array.from({ length: 201 }, (_, i) => rule(`bot-${i}`)) }, {}]) {
    const r = await call('POST', '/ua-rules', bad);
    assert.equal(r.status, 422, JSON.stringify(bad).slice(0, 80));
    assert.equal(typeof r.body.error, 'string');
  }
  assert.equal(readFileSync(path.join(ctl, 'ua-rules.conf'), 'utf8'), before);
  assert.deepEqual(st.cmds, [], 'nginx is not asked for a set that is not written');
});

test('user-agent rules: nginx rejects the file – the previous one is back, nothing stored, no reload', async (t) => {
  const { ctl, st, call } = await start(t);
  assert.equal((await call('POST', '/ua-rules', { rules: [rule('GPTBot')] })).status, 200);
  const conf = readFileSync(path.join(ctl, 'ua-rules.conf'), 'utf8'), json = readFileSync(path.join(ctl, 'ua-rules.json'), 'utf8');
  st.exit = (cmd) => (cmd.includes('-t') ? 1 : 0); st.cmds.length = 0;
  const r = await call('POST', '/ua-rules', { rules: [rule('GPTBot'), rule('CCBot')] });
  assert.equal(r.status, 409);
  assert.equal(r.body.error, 'nginx rejected the rules – nothing changed');
  assert.equal(readFileSync(path.join(ctl, 'ua-rules.conf'), 'utf8'), conf);
  assert.equal(readFileSync(path.join(ctl, 'ua-rules.json'), 'utf8'), json);
  assert.deepEqual(st.cmds, ['cordon-nginx: nginx -t -q']);
  // the reload fails: put back as well
  st.exit = (cmd) => (cmd.includes('reload') ? 1 : 0);
  assert.equal((await call('POST', '/ua-rules', { rules: [rule('CCBot')] })).status, 500);
  assert.equal(readFileSync(path.join(ctl, 'ua-rules.conf'), 'utf8'), conf);
  assert.deepEqual(readdirSync(ctl).filter((f) => f.endsWith('.tmp')), [], 'no temporary files left');
});

test('user-agent rules: first set rejected by nginx – no file stays behind; a planted link is replaced, not followed', async (t) => {
  const victim = path.join(mkdtempSync(path.join(tmpdir(), 'cordon-ua-v-')), 'victim');
  writeFileSync(victim, 'untouched');
  const { ctl, st, call } = await start(t, (dir) => symlinkSync(victim, path.join(dir, 'ua-rules.json')));
  // a link where the stored set should be: not read
  assert.equal((await call('GET', '/ua-rules')).status, 500);
  st.exit = (cmd) => (cmd.includes('-t') ? 1 : 0);
  assert.equal((await call('POST', '/ua-rules', { rules: [rule('GPTBot')] })).status, 409);
  assert.ok(!existsSync(path.join(ctl, 'ua-rules.conf')));
  st.exit = null;
  assert.equal((await call('POST', '/ua-rules', { rules: [rule('GPTBot')] })).status, 200);
  assert.equal(readFileSync(victim, 'utf8'), 'untouched');
  assert.ok(lstatSync(path.join(ctl, 'ua-rules.json')).isFile());
});

test('user-agent rules and bot check need the token', async (t) => {
  const { call } = await start(t);
  for (const [m, p] of [['GET', '/ua-rules'], ['POST', '/ua-rules'], ['GET', '/botcheck'], ['POST', '/botcheck/reset']])
    assert.equal((await call(m, p, m === 'POST' ? { rules: [] } : undefined, 'wrong-token-'.padEnd(40, 'x'))).status, 401, `${m} ${p}`);
});

test('bot check: the key is created at start (root and group nginx only), kept on restart of the request, replaced on reset', async (t) => {
  const { ctl, st, call } = await start(t);
  const file = path.join(ctl, 'botcheck.key');
  const k1 = readFileSync(file, 'utf8');
  assert.match(k1, /^[0-9a-f]{64}\n$/);
  assert.equal(statSync(file).mode & 0o777, 0o640);
  if (process.getuid() === 0) assert.equal(statSync(file).gid, 101);
  const r = await call('GET', '/botcheck');
  assert.deepEqual(r.body, { available: true, key: true });
  assert.ok(st.cmds.includes('cordon-nginx: test -e /etc/nginx/conf.d/cordon-botcheck-server.inc') && st.cmds.includes('cordon-nginx: test -r /etc/nginx/control/botcheck.key'));
  st.exit = () => 1;
  assert.deepEqual((await call('GET', '/botcheck')).body, { available: false, key: false });
  st.exit = () => 126;
  assert.deepEqual((await call('GET', '/botcheck')).body, { available: null, key: null });
  st.running = false;
  assert.deepEqual((await call('GET', '/botcheck')).body, { available: null, key: null });
  assert.deepEqual((await call('POST', '/botcheck/reset')).body, { ok: true });
  const k2 = readFileSync(file, 'utf8');
  assert.match(k2, /^[0-9a-f]{64}\n$/);
  assert.notEqual(k2, k1);
  assert.equal(statSync(file).mode & 0o777, 0o640);
  // the answers never carry the key
  assert.ok(!JSON.stringify(r.body).includes(k1.trim()));
});

test('bot check: an unusable key file is replaced at start, a usable one is kept', async (t) => {
  const good = 'ab'.repeat(32);
  const a = await start(t, (dir) => writeFileSync(path.join(dir, 'botcheck.key'), `${good}\n`));
  assert.equal(readFileSync(path.join(a.ctl, 'botcheck.key'), 'utf8'), `${good}\n`);
  const b = await start(t, (dir) => writeFileSync(path.join(dir, 'botcheck.key'), 'short\n'));
  assert.match(readFileSync(path.join(b.ctl, 'botcheck.key'), 'utf8'), /^[0-9a-f]{64}\n$/);
});

test('compose: the agent may hand the signing key to the group nginx (CHOWN) – all other capabilities stay dropped', async () => {
  const { readFileSync } = await import('node:fs');
  const yml = readFileSync(new URL('../../docker-compose.yml', import.meta.url), 'utf8');
  const agent = yml.slice(yml.indexOf('container_name: cordon-control'));
  assert.match(agent, /^ {4}cap_drop: \[ALL\]\n {4}cap_add: \[DAC_OVERRIDE, CHOWN\]$/m);
});
