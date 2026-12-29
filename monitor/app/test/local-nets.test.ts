// Local networks: rules (shared cases with the agent), the table before the first save, labels, warnings, reading the file.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { checkLocalNets, defaultRows, isPublicNet, labeller, LocalNetsError, localNetsView, missing, netProblem, netsDiff, parseLocalNets, prefixNet, toNet, type LocalNet } from '../lib/local-nets.ts';
import { LOCAL_NETS_CHECK_MS, savedLabel } from '../lib/local-nets-file.ts';
import { normCidr } from '../lib/sites.ts';

const C = JSON.parse(fs.readFileSync(new URL('./fixtures/local-nets-cases.json', import.meta.url), 'utf8'));
const row = (net: string, kind: 'lan' | 'vpn' = 'lan', name = ''): LocalNet => ({ net, name, kind });

test('rules: shared cases, the same text as the other address checks', () => {
  for (const c of C.networks) {
    assert.equal(netProblem(c.in), c.error ?? null, c.in);
    if (c.out) { assert.equal(toNet(c.in)!.text, c.out); assert.equal(normCidr(c.in.trim()), c.out); }
    else assert.throws(() => checkLocalNets([row(c.in)]), (e) => e instanceof LocalNetsError && e.problem === c.error && e.field === 'nets.0', c.in);
  }
  assert.throws(() => checkLocalNets(null), LocalNetsError);
  assert.throws(() => checkLocalNets([null]), LocalNetsError);
  assert.throws(() => checkLocalNets([{ net: '10.0.0.0/8', kind: 'wan' }]), LocalNetsError);
  assert.throws(() => checkLocalNets([row('10.0.0.0/8', 'lan', 'a\u2028b')]), (e) => (e as LocalNetsError).problem === 'name');
  assert.throws(() => checkLocalNets(Array.from({ length: 51 }, (_, i) => row(`10.0.${i}.0/24`))), (e) => (e as LocalNetsError).problem === 'count');
});

test('file: what the agent writes is read, anything damaged is refused', () => {
  assert.deepEqual(parseLocalNets(C.file.text), checkLocalNets(C.file.nets));
  for (const d of C.damaged) assert.throws(() => parseLocalNets(d), LocalNetsError, JSON.stringify(d));
});

test('VPN prefixes → networks at whole octets or groups, private ones only', () => {
  const cases: [string, string | null][] = [['10.8.0.', '10.8.0.0/24'], ['10.', '10.0.0.0/8'], ['192.168.7.', '192.168.7.0/24'], ['10.8.0.5', '10.8.0.5'], ['fd00:8:', 'fd00:8::/32'], ['fd00:8::', 'fd00:8::/64'], ['FD00:1:2:3::', 'fd00:1:2:3::/64'],
    ['10.8', null], ['10.8.0.1.', null], ['100.', null], ['8.8.', null], ['fd', null], [':', null], ['2001:db8::', null], ['172.', null], ['169.254.', null]];
  for (const [p, n] of cases) assert.equal(prefixNet(p), n, p);
});

test('the table before the first save: private networks, LOCAL_NETS, VPN prefixes', () => {
  assert.deepEqual(defaultRows('', []), { rows: [row('10.0.0.0/8'), row('172.16.0.0/12'), row('192.168.0.0/16')], rest: [] });
  const r = defaultRows('100.64.0.0/10 203.0.113.7', ['10.8.0.', '100.64.', 'fd00:8::', '10.9', '192.168.']);
  assert.deepEqual(r.rest, ['10.9']);
  assert.deepEqual(r.rows, [row('10.0.0.0/8'), row('172.16.0.0/12'), row('192.168.0.0/16', 'vpn'), row('100.64.0.0/10'), row('203.0.113.7'), row('10.8.0.0/24', 'vpn'), row('100.64.0.0/16', 'vpn'),
    { ...row('fd00:8::/64', 'vpn'), labelOnly: true }]);
  const now = { localNets: '', vpnPrefixes: ['10.8.0.'], me: '192.0.2.9', lan: '192.0.2.0/24' };
  assert.equal(localNetsView({ saved: false, damaged: false, nets: [], leftOut: [] }, now).rows.length, 4);
  assert.deepEqual(localNetsView({ saved: true, damaged: false, nets: [], leftOut: [] }, now).rows, []);
  assert.equal(localNetsView({ saved: true, damaged: true, nets: [], leftOut: [] }, now).rows.length, 4);
});

test('label: the narrowest network counts, in every spelling of the address; loopback is always local', () => {
  const l = labeller([row('10.0.0.0/8'), row('10.8.0.0/24', 'vpn'), row('10.8.0.9'), row('fd00:8::/64', 'vpn'), row('203.0.113.0/24')]);
  const cases: [string, string | null][] = [['10.1.1.1', 'LAN'], ['10.8.0.5', 'VPN'], ['10.8.0.9', 'LAN'], ['::ffff:10.8.0.5', 'VPN'], ['::ffff:a08:5', 'VPN'], ['FD00:8::1', 'VPN'], ['fd00:8:0:1::1', null], ['203.0.113.9', 'LAN'],
    ['192.168.1.1', null], ['8.8.8.8', null], ['127.0.0.1', 'LAN'], ['::1', 'LAN'], ['', null], ['x', null], ['fd00:8::1%eth0', 'VPN']];
  for (const [ip, want] of cases) assert.equal(l(ip), want, ip);
});

test('warnings: own address, the LAN of the proxy, public networks', () => {
  assert.deepEqual(missing([row('10.0.0.0/8')], '10.1.1.1', '10.0.8.0/23'), { me: false, lan: false });
  assert.deepEqual(missing([row('10.0.8.0/24')], '192.168.1.5', '10.0.8.0/23'), { me: true, lan: true });
  assert.deepEqual(missing([], '::ffff:10.1.1.1', null), { me: true, lan: false });
  assert.deepEqual(missing([], null, 'garbage'), { me: false, lan: false });
  assert.deepEqual(missing([row('half')], '127.0.0.1', null), { me: false, lan: false });
  for (const [n, pub] of [['10.0.0.0/8', false], ['100.64.0.0/10', false], ['fd00::/16', false], ['100.0.0.0/8', true], ['203.0.113.0/24', true], ['2001:db8::/32', true]] as const) assert.equal(isPublicNet(toNet(n)!), pub, n);
});

test('action log: added, removed, changed; never too long', () => {
  assert.equal(netsDiff([row('10.0.0.0/8'), row('10.8.0.0/24')], [row('10.8.0.0/24', 'vpn'), row('fd00::/16')]), '+ fd00::/16 (LAN), − 10.0.0.0/8 (LAN), ~ 10.8.0.0/24 (VPN)');
  assert.equal(netsDiff([row('10.0.0.0/8')], [row('10.0.0.0/8')]), '');
  assert.ok(netsDiff([], Array.from({ length: 50 }, (_, i) => row(`10.0.${i}.0/24`))).length <= 480);
});

test('saved file: read at most every few seconds, a change counts soon, no or a damaged file = null', (t) => {
  const f = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'ln-')), 'local-nets.txt');
  const errors: string[] = [];
  t.mock.method(console, 'error', (...a: unknown[]) => { errors.push(a.join(' ')); });
  let now = 1e6;
  const later = () => { now += LOCAL_NETS_CHECK_MS; return savedLabel(f, now); };
  assert.equal(savedLabel(f, now), null);
  fs.writeFileSync(f, C.file.text);
  assert.equal(savedLabel(f, now + 100), null, 'not looked at again yet');
  const l = later()!;
  assert.equal(l('10.8.0.3'), 'VPN'); assert.equal(l('10.9.0.3'), null); assert.equal(l('192.168.1.3'), 'LAN');
  assert.equal(later(), l, 'unchanged: the same function with its memory');
  fs.writeFileSync(f, 'broken');
  assert.equal(later(), null); assert.equal(later(), null);
  assert.equal(errors.length, 1, 'said once');
  fs.rmSync(f); fs.symlinkSync('/etc/hostname', f);
  assert.equal(later(), null);
  fs.rmSync(f);
  assert.equal(later(), null);
  fs.writeFileSync(f, C.file.text);
  assert.equal(later()!('10.8.0.3'), 'VPN');
});
