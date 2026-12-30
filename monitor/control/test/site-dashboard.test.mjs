// The dashboard under a domain of its own: the site of kind "dashboard", what nginx gets from it, and the device certificates.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { checkSite, checkSites, renderSite, storedSites } from '../sites.mjs';
import { DASH_SOCKET, DASH_STORED_UPSTREAM, DEVICE_CA_FILE } from '../site-dashboard.mjs';
import { certName, createDevices, deviceName, MAX_DEVICES, newPassword, newSerial, parseDevices } from '../devices.mjs';
import { probeArgs } from '../health.mjs';

const F = JSON.parse(fs.readFileSync(new URL('../../app/test/fixtures/site-cases.json', import.meta.url), 'utf8'));
const dash = (patch = {}) => ({ kind: 'dashboard', id: 'dashboard', enabled: true, domains: ['cordon.example.com'], waf: 'on', cert: 'shared', ...patch });
const refused = (fn, field) => assert.throws(fn, (e) => { assert.equal(e.status, 400, e.stack); if (field) assert.equal(e.field, field, e.message); return true; });

test('address of the dashboard: one domain, one of them, nothing of an application', () => {
  const s = checkSite(dash());
  assert.equal(s.kind, 'dashboard'); assert.equal(s.deviceCert, false); assert.equal(s.upstream, ''); assert.equal(checkSite(dash({ deviceCert: true })).deviceCert, true);
  refused(() => checkSite(dash({ domains: ['a.example.com', 'b.example.com'] })), 'domains');
  refused(() => checkSite(dash({ deviceCert: 'yes' })), 'deviceCert');
  refused(() => checkSites([dash(), dash({ id: 'second', domains: ['c2.example.com'] })]));
  refused(() => checkSite(dash({ upstream: 'app:3000' })));
  assert.ok(!('deviceCert' in checkSite({ ...structuredClone(F.base), deviceCert: true })), 'only this address knows device certificates');
  const [stored] = storedSites([s]); assert.equal(stored.upstream, DASH_STORED_UPSTREAM); assert.deepEqual(checkSite(stored), s, 'the stored form is read back unchanged');
});

test('rendered: the socket, only passkey paths limited, no device part unless asked', () => {
  const c = renderSite(checkSite(dash()));
  assert.ok(c.includes(`set $app_up http://unix:${DASH_SOCKET}:;`)); assert.doesNotMatch(c, /ssl_client|nodevice/); assert.match(c, /client_max_body_size 1m;/);
  assert.match(c, /X-Frame-Options "DENY"/); assert.match(c, /if \(\$cordon_block\)/); assert.match(c, /if \(\$cordon_geo_ok = 0\)/);
  assert.doesNotMatch(c, /if \(\$cordon_lock/, 'stays reachable in lockdown – that is where it is switched off again');
  const args = probeArgs(checkSite(dash())); assert.ok(args.includes('--unix-socket') && args.includes(DASH_SOCKET) && args.at(-1) === 'http://cordon.example.com/api/health');
});

test('rendered with device certificates: the listed serials only, refused before everything the application would see', () => {
  const serial = newSerial(), c = renderSite(checkSite(dash({ deviceCert: true })), { devices: [serial] });
  assert.match(c, new RegExp(`map \\$ssl_client_serial \\$cordon_device_dashboard \\{\\n    default 0;\\n    "${serial}" 1;\\n\\}`));
  assert.ok(c.includes(`ssl_client_certificate /etc/nginx/control/${DEVICE_CA_FILE};`)); assert.match(c, /ssl_verify_client optional;/);
  assert.ok(c.indexOf('if ($ssl_client_verify != SUCCESS) { return 496; }') > c.indexOf('if ($cordon_geo_ok = 0)'));
  assert.match(renderSite(checkSite(dash({ deviceCert: true })), { devices: [] }), /map \$ssl_client_serial \$cordon_device_dashboard \{\n    default 0;\n\}/, 'an empty list lets nobody in');
  assert.throws(() => renderSite(checkSite(dash({ deviceCert: true })), { devices: ['x" 1; }'] }));
});

function folder(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cordon-devices-')); t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  for (const d of ['agent', 'control']) fs.mkdirSync(path.join(dir, d));
  const readRegular = async (p) => { try { return fs.readFileSync(p, 'utf8'); } catch (e) { if (e.code === 'ENOENT') return null; throw e; } };
  const writeAtomic = async (p, text, mode) => { fs.writeFileSync(`${p}.t`, text, { mode }); fs.renameSync(`${p}.t`, p); };
  return { dir, d: createDevices({ dir: path.join(dir, 'agent'), controlDir: path.join(dir, 'control'), readRegular, writeAtomic }) };
}

test('names, serials, passwords, list', () => {
  assert.equal(deviceName('  Büro-Mac '), 'Büro-Mac'); for (const no of ['', ' ', 'x'.repeat(61), 'a\nb', null, 5]) assert.throws(() => deviceName(no));
  assert.equal(certName('Büro/CN=x\\"$(id)'), 'Cordon BuroCNxid'); assert.equal(certName('日本'), 'Cordon device');
  for (let i = 0; i < 200; i++) assert.match(newSerial(), /^[4-7][0-9A-F]{31}$/);
  assert.match(newPassword(), /^[a-z2-9]{5}(-[a-z2-9]{5}){3}$/); assert.notEqual(newPassword(), newPassword());
  assert.deepEqual(parseDevices('kaputt'), []); assert.deepEqual(parseDevices('{"devices":[{"serial":"x"},null,{"serial":"40AA","name":"a","created":"b","notAfter":"c"}]}'), []);
});

test('a device: certificate for client use from our own authority, key only in the answer, nothing left behind', async (t) => {
  const { dir, d } = folder(t), at = (...p) => path.join(dir, ...p);
  assert.equal(await d.publish(), false);
  const r = await d.add({ name: 'Phone', by: 'admin@example.com' });
  assert.deepEqual(fs.readdirSync(at('agent')).sort(), ['devices-ca.crt', 'devices-ca.key', 'devices.json']); assert.equal(fs.statSync(at('agent/devices-ca.key')).mode & 0o777, 0o600);
  assert.equal(fs.readFileSync(at('control', DEVICE_CA_FILE), 'utf8'), fs.readFileSync(at('agent/devices-ca.crt'), 'utf8')); assert.doesNotMatch(fs.readFileSync(at('control', DEVICE_CA_FILE), 'utf8'), /PRIVATE/);
  const kept = fs.readFileSync(at('agent/devices.json'), 'utf8'); assert.doesNotMatch(kept, new RegExp(r.password)); assert.doesNotMatch(kept, /p12|password/);
  fs.writeFileSync(at('d.p12'), Buffer.from(r.p12, 'base64'));
  const open = (pw, ...a) => execFileSync('openssl', ['pkcs12', '-in', at('d.p12'), '-passin', `pass:${pw}`, '-legacy', ...a], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] });
  assert.throws(() => open('wrong', '-nokeys'));
  const x = new crypto.X509Certificate(open(r.password, '-nokeys')), ca = new crypto.X509Certificate(fs.readFileSync(at('control', DEVICE_CA_FILE)));
  assert.equal(x.serialNumber, r.device.serial); assert.equal(x.ca, false); assert.ok(x.checkIssued(ca) && x.verify(ca.publicKey)); assert.deepEqual(x.keyUsage, ['1.3.6.1.5.5.7.3.2'], 'client use only');
  assert.ok(ca.ca); assert.match(open(r.password, '-nodes', '-nocerts'), /PRIVATE KEY/);

  await assert.rejects(d.add({ name: 'phone' }), /exists already/); const second = await d.add({ name: 'Laptop' }); assert.equal((await d.serials()).length, 2);
  assert.equal(new crypto.X509Certificate(fs.readFileSync(at('agent/devices-ca.crt'))).fingerprint256, ca.fingerprint256, 'the same authority');
  assert.equal((await d.remove(r.device.serial)).name, 'Phone'); assert.equal(await d.remove(r.device.serial), null); assert.deepEqual(await d.serials(), [second.device.serial]);
  await assert.rejects(d.remove('../x'));
});

test('a lost authority key is never replaced behind the back of devices that count', async (t) => {
  const { dir, d } = folder(t); const r = await d.add({ name: 'A' }); fs.rmSync(path.join(dir, 'agent/devices-ca.key'));
  await assert.rejects(d.add({ name: 'B' }), /remove all devices/); await d.remove(r.device.serial); await d.add({ name: 'B' });
  fs.writeFileSync(path.join(dir, 'agent/devices.json'), JSON.stringify({ devices: Array.from({ length: MAX_DEVICES }, (_, i) => ({ serial: newSerial(), name: `d${i}`, created: 'x', notAfter: 'y' })) }));
  await assert.rejects(d.add({ name: 'C' }), /At most/);
});
