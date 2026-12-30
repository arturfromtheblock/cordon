// Rented server without a LAN (lib/hosted.ts, lib/stack-mode.ts): the dashboard's address as a browser sees it, which settings
// exist there, what counts as local, and the front door (launch.mjs) with its own names. Run: npm test
import { after, before, test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawn, type ChildProcess } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { isHosted, portSuffix, viaTunnel } from '../lib/hosted.ts';
import { baseUrl } from '../lib/links.ts';
import { localNetsView } from '../lib/local-nets.ts';
import { STACK_KEYS, validateSite, type StackKey } from '../lib/sites.ts';
import { stackKeyFits } from '../lib/stack-mode.ts';
import { stackKeyFits as agentFits } from '../../control/sites.mjs';

const HOSTED = { NET_MODE: 'hosted', MONITOR_BIND: '127.0.0.1', MONITOR_PORT: '8090', MONITOR_HTTPS_PORT: '8444' };

test('published ports: only on a rented server, odd values fall back', () => {
  assert.deepEqual([portSuffix(false, HOSTED), portSuffix(true, HOSTED), viaTunnel(HOSTED), viaTunnel({ ...HOSTED, MONITOR_BIND: '10.8.0.1' })], [':8090', ':8444', true, false]);
  assert.deepEqual([portSuffix(false, { ...HOSTED, NET_MODE: undefined }), portSuffix(true, {}), isHosted({}), viaTunnel({ MONITOR_BIND: '127.0.0.1' })], ['', '', false, false]);
  assert.equal(portSuffix(false, { NET_MODE: 'hosted', MONITOR_PORT: 'x' }), ':8080'); assert.equal(portSuffix(true, { NET_MODE: 'hosted', MONITOR_HTTPS_PORT: '99999' }), ':8443');
});

test('links: the configured name gets the published port, the Host header brings its own', () => {
  const was = { ...process.env };
  try {
    Object.assign(process.env, HOSTED, { MONITOR_HOSTNAME: 'edge.example.com', CORDON_TLS: '1' });
    assert.equal(baseUrl('x'), 'https://edge.example.com:8444');
    process.env.CORDON_TLS = '0'; assert.equal(baseUrl('x'), 'http://edge.example.com:8090');
    process.env.MONITOR_HOSTNAME = ''; assert.equal(baseUrl('localhost:8090'), 'http://localhost:8090');
    delete process.env.NET_MODE; process.env.MONITOR_HOSTNAME = 'edge.example.com'; process.env.CORDON_TLS = '1'; assert.equal(baseUrl('x'), 'https://edge.example.com');
  } finally { for (const k of [...Object.keys(HOSTED), 'MONITOR_HOSTNAME', 'CORDON_TLS']) { if (was[k] === undefined) delete process.env[k]; else process.env[k] = was[k]; } }
});

test('settings per kind of installation: the same as in the agent; the address of the dashboard is no target of a site', () => {
  for (const k of Object.keys(STACK_KEYS) as StackKey[]) for (const h of [true, false]) assert.equal(stackKeyFits(k, h), agentFits(k, h), k);
  const site = { id: 'a', name: 'A', enabled: true, domains: ['app.example.com'], upstream: '10.8.0.1:8080' };
  assert.throws(() => { const r = validateSite(site, [], { monitorBind: '10.8.0.1' }) as { ok?: boolean; field?: string }; if (r.ok === false && r.field === 'upstream') throw new Error('refused'); }, /refused/);
});

test('local networks: nothing private counts until something is saved; the subnet of the proxy is no LAN', () => {
  const now = { localNets: '100.64.0.0/10', vpnPrefixes: ['10.8.0.'], me: '10.8.0.2', lan: '172.30.250.0/29', hosted: true };
  const v = localNetsView({ saved: false, damaged: false, nets: [], leftOut: [] }, now);
  assert.deepEqual(v.rows.map((r) => [r.net, r.kind, !!r.labelOnly]), [['100.64.0.0/10', 'lan', false], ['10.8.0.0/24', 'vpn', true]]);
  assert.deepEqual([v.lan, v.hosted], [null, true]);
  assert.equal(localNetsView({ saved: false, damaged: false, nets: [], leftOut: [] }, { ...now, hosted: false }).rows.length, 5);
});

// ── launch.mjs with a stand-in for the Next.js server ──
let dir: string, child: ChildProcess;
const HTTP = 18480, HTTPS = 18443;
const get = (host: string, local = '127.0.0.1') => new Promise<{ status: number; location?: string }>((ok, no) => {
  http.get({ host: '127.0.0.1', port: HTTP, path: '/x', headers: { host }, localAddress: local }, (r) => { r.resume(); ok({ status: r.statusCode!, location: r.headers.location }); }).on('error', no);
});
const start = async (env: Record<string, string>) => {
  child?.kill('SIGKILL');
  child = spawn(process.execPath, ['launch.mjs'], { cwd: dir, env: { PATH: process.env.PATH, PUBLIC_HTTP_PORT: String(HTTP), PUBLIC_HTTPS_PORT: String(HTTPS), MONITOR_IP: '172.30.250.10', ...env }, stdio: 'ignore' });
  for (let i = 0; i < 100; i++) { try { await get('localhost'); return; } catch { await new Promise((r) => setTimeout(r, 50)); } }
  throw new Error('launch.mjs did not start');
};
before(() => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cordon-launch-'));
  fs.copyFileSync(new URL('../launch.mjs', import.meta.url), path.join(dir, 'launch.mjs'));
  fs.copyFileSync(new URL('../front-gate.mjs', import.meta.url), path.join(dir, 'front-gate.mjs'));
  fs.writeFileSync(path.join(dir, 'server.js'), "require('node:http').createServer((q, r) => r.end('ok')).listen(3000, '127.0.0.1');");
  execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-days', '2', '-subj', '/CN=edge.example.com', '-addext', 'subjectAltName=DNS:edge.example.com', '-keyout', path.join(dir, 'k.pem'), '-out', path.join(dir, 'c.pem')], { stdio: 'ignore' });
});
after(() => { child?.kill('SIGKILL'); fs.rmSync(dir, { recursive: true, force: true }); });

test('front door: answers under the VPN address too, never under the public one; without NET_MODE the address means nothing', async () => {
  await start({ ...HOSTED, MONITOR_BIND: '10.8.0.1' });
  assert.deepEqual([(await get('10.8.0.1:8090')).status, (await get('localhost:8090')).status, (await get('203.0.113.10:8090')).status, (await get('evil.example')).status], [200, 200, 421, 421]);
  await start({ MONITOR_BIND: '10.8.0.1' });
  assert.deepEqual([(await get('10.8.0.1')).status, (await get('172.30.250.10')).status], [421, 200]);
});
test('front door with a certificate: port 80 leads to the published HTTPS port, in a LAN to the usual name', async () => {
  const tls = { MONITOR_HOSTNAME: 'edge.example.com', MONITOR_TLS_CERT: path.join(dir, 'c.pem'), MONITOR_TLS_KEY: path.join(dir, 'k.pem') };
  await start({ ...HOSTED, ...tls });
  assert.deepEqual(await get('evil.example', '127.0.0.2'), { status: 301, location: 'https://edge.example.com:8444/x' });
  await start({ ...tls });
  assert.equal((await get('evil.example', '127.0.0.2')).location, `https://edge.example.com:${HTTPS}/x`);
});
