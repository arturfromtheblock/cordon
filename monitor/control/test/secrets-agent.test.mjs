// Secrets for the encrypted settings file: only after a release on the server, for one reading.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { execFileSync, spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const TOKEN = 'test-token-'.padEnd(40, 'x');
const F = JSON.parse(fs.readFileSync(new URL('../../app/test/fixtures/site-cases.json', import.meta.url), 'utf8'));
const ACCESS = { IONOS_PREFIX: 'prefix-0123456789', IONOS_SECRET: 'ionos-secret-0123456789abcdef' };

test('released by root for 15 minutes and one reading; nothing is logged', async (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cordon-secrets-')), p = (x) => path.join(dir, x);
  for (const d of ['ctl/sites', 'data/agent', 'bl', 'jail', 'login', 'ingest/hooks', 'certs']) fs.mkdirSync(p(d), { recursive: true });
  const srv = http.createServer((q, s) => {
    if (/cordon-(login|updater)\/json/.test(q.url)) s.statusCode = 404;
    s.end(JSON.stringify(/\/json/.test(q.url) ? { State: { Status: 'running', Running: true, StartedAt: '2026-01-01T00:00:00Z' }, ExitCode: 0, Config: { Image: 'img', Env: q.url.includes('acme') ? ['DEDYN_TOKEN=desec-value-0123456789'] : [] } } : { Id: 'e0' }));
  });
  await new Promise((r) => srv.listen(p('docker.sock'), r));
  fs.writeFileSync(p('data/agent/dns.json'), JSON.stringify({ provider: 'ionos', alias: null, access: { ionos: ACCESS } }));
  const port = 29000 + Math.floor(Math.random() * 900);
  const c = spawn(process.execPath, [new URL('../server.mjs', import.meta.url).pathname], { stdio: ['ignore', 'pipe', 'pipe'], env: { ...process.env, DOCKER_SOCKET: p('docker.sock'), CONTROL_TOKEN: TOKEN, PORT: String(port),
    CONTROL_DIR: p('ctl'), AGENT_DIR: p('data/agent'), BLOCKLIST_DIR: p('bl'), F2B_JAIL_DIR: p('jail'), LOGIN_DIR: p('login'), INGEST_DIR: p('ingest'), SITECERTS_DIR: p('certs'), LAN_SUBNET: '192.168.1.0/24', CORDON_IP: '192.168.1.10', HEALTH_TICK_MS: '3600000' } });
  let out = ''; for (const s of [c.stdout, c.stderr]) s.on('data', (d) => { out += d; });
  t.after(() => { c.kill(); srv.close(); fs.rmSync(dir, { recursive: true, force: true }); });
  const call = async (route, body, token = TOKEN) => { const r = await fetch(`http://127.0.0.1:${port}${route}`, { method: body ? 'POST' : 'GET', headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' }, body: body && JSON.stringify(body) }); return { status: r.status, ...await r.json().catch(() => ({})) }; };
  for (let i = 0; i < 60; i++) { try { await call('/status'); break; } catch { await new Promise((r) => setTimeout(r, 100)); } }

  const file = p('data/agent/secrets-open'), now = () => Math.floor(Date.now() / 1000);
  assert.equal((await call('/secrets/read', {}, 'wrong')).status, 401);
  assert.deepEqual([(await call('/secrets')).until, (await call('/secrets/read', {})).status], [null, 403]);
  // expired, too far ahead, not a time, a link
  for (const v of [String(now() - 1), String(now() + 86400), 'yes', '']) { fs.writeFileSync(file, v); assert.equal((await call('/secrets/read', {})).status, 403, v); }
  fs.rmSync(file); fs.writeFileSync(p('real'), String(now() + 600)); fs.symlinkSync(p('real'), file);
  assert.equal((await call('/secrets/read', {})).status, 403, 'a link'); fs.rmSync(file);

  // the real script writes the release
  fs.copyFileSync(new URL('../../../cordon.sh', import.meta.url), p('cordon.sh')); fs.writeFileSync(p('.env'), '');
  execFileSync('sh', [p('cordon.sh'), 'secrets']);
  assert.equal(fs.statSync(file).mode & 0o777, 0o600);
  assert.ok((await call('/secrets')).until);
  const r = await call('/secrets/read', { by: 'admin@example.com' });
  assert.deepEqual([r.status, r.dns, r.desecToken, r.ingest], [200, { provider: 'ionos', access: ACCESS }, 'desec-value-0123456789', {}]);
  assert.deepEqual([(await call('/secrets/read', {})).status, (await call('/secrets')).until, fs.existsSync(file)], [403, null, false], 'once');
  assert.doesNotMatch(out, /ionos-secret|desec-value/); assert.match(out, /secrets read for an encrypted export/);
});
