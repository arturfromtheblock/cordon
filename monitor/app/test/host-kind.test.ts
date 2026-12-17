// Own public addresses (Settings › System › Monitor) and what a logged Host is: site, own line, foreign host, no name.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { checkMonitorUpdate, MonitorSettingsError, parseOwnAddresses, readMonitorSettingsFrom, MONITOR_KEYS } from '../lib/monitor-settings.ts';
import { hostKind, normHost, ownHostValues } from '../lib/host-kind.ts';
import { hostFilter, OWN_HOSTS, OTHER_HOSTS } from '../lib/site-stats.ts';

test('own addresses: single IPv4/IPv6 addresses, commas or spaces, canonical, no duplicates', () => {
  assert.deepEqual(parseOwnAddresses('203.0.113.10, 198.51.100.20'), ['203.0.113.10', '198.51.100.20']);
  assert.deepEqual(parseOwnAddresses(' 203.0.113.10  198.51.100.20,203.0.113.10 '), ['203.0.113.10', '198.51.100.20']);
  assert.deepEqual(parseOwnAddresses(['2001:DB8:0:0::1', '[2001:db8::2]']), ['2001:db8::1', '2001:db8::2']);
  assert.deepEqual(parseOwnAddresses(''), []);
  assert.deepEqual(parseOwnAddresses([]), []);
  for (const bad of ['203.0.113.0/24', '203.0.113', '203.0.113.256', '203.0.113.010', 'example.com', '2001:db8::/64', 'fe80::1%eth0', '1.2.3.4:443', 'x', 42, [1]]) {
    assert.equal(parseOwnAddresses(bad as never), null, String(bad));
  }
  const eleven = Array.from({ length: 11 }, (_, i) => `198.51.100.${i + 1}`);
  assert.equal(parseOwnAddresses(eleven), null);
  assert.equal(parseOwnAddresses(eleven.slice(0, 10))?.length, 10);
});

test('own addresses: update, empty = removed, broken stored value ignored, default none', () => {
  assert.deepEqual(checkMonitorUpdate({ ownAddresses: '203.0.113.10, 2001:DB8::1' }), { ownAddresses: '203.0.113.10,2001:db8::1' });
  assert.deepEqual(checkMonitorUpdate({ ownAddresses: '' }), { ownAddresses: null });
  assert.deepEqual(checkMonitorUpdate({ ownAddresses: null }), { ownAddresses: null });
  assert.throws(() => checkMonitorUpdate({ ownAddresses: '10.0.0.0/8' }), (e) => e instanceof MonitorSettingsError && e.field === 'ownAddresses');
  const read = (v: string | null) => readMonitorSettingsFrom((k) => (k === MONITOR_KEYS.ownAddresses ? v : null), {});
  assert.deepEqual(read(null).ownAddresses, []);
  assert.deepEqual(read('203.0.113.10,198.51.100.20').ownAddresses, ['203.0.113.10', '198.51.100.20']);
  assert.equal(read('203.0.113.10').stored.ownAddresses, true);
  assert.deepEqual(read('not an address').ownAddresses, [], 'a stored value that no longer passes is ignored');
  assert.equal(read('not an address').stored.ownAddresses, false);
});

test('host kind: site, own line, foreign host, no name', () => {
  const known = ['app.example.com', 'ingest.app.internal'];
  const own = ['203.0.113.10', '198.51.100.20', '2001:db8::1'];
  assert.equal(hostKind('app.example.com', known, own), 'site');
  assert.equal(hostKind('APP.example.com', new Set(known), own), 'site');
  assert.equal(hostKind('ingest.app.internal', known, own), 'site');
  assert.equal(hostKind('198.51.100.20', known, own), 'own', 'the failover line called by its address');
  assert.equal(hostKind('203.0.113.10', known, own), 'own');
  assert.equal(hostKind('[2001:DB8:0::1]', known, own), 'own', 'IPv6 as nginx logs it, with brackets');
  assert.equal(hostKind('httpbin.org', known, own), 'foreign');
  assert.equal(hostKind('192.0.2.77', known, own), 'foreign', 'an address that is not ours');
  assert.equal(hostKind('198.51.100.20', known, []), 'foreign', 'without own addresses every unknown host is foreign');
  for (const none of [null, undefined, '', '-', '_', ' ']) assert.equal(hostKind(none, known, own), 'none', String(none));
  assert.equal(normHost('[2001:db8:0:0::1]'), '2001:db8::1');
  assert.equal(normHost('Shop.Example.com'), 'shop.example.com');
  assert.deepEqual(ownHostValues(own), ['203.0.113.10', '198.51.100.20', '2001:db8::1', '[2001:db8::1]']);
});

test('request log filter "own lines": every logged form of the own addresses as parameters, none set = no row', () => {
  const vals = ownHostValues(['198.51.100.20', '2001:db8::1']);
  assert.deepEqual(hostFilter(OWN_HOSTS, [], vals), { sql: 'host IN (?, ?, ?)', params: ['198.51.100.20', '2001:db8::1', '[2001:db8::1]'] });
  assert.deepEqual(hostFilter(OWN_HOSTS, [], []), { sql: '0', params: [] });
  assert.equal(hostFilter(OWN_HOSTS), null, 'without the list the value is no filter (and never a host name)');
  assert.notDeepEqual(hostFilter(OTHER_HOSTS, ['a.example.com'], vals), hostFilter(OWN_HOSTS, ['a.example.com'], vals));
});
