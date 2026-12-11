// Destination check for outgoing notifications (lib/notify/dest.ts): URL syntax, blocked addresses, name resolution.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { addressBlocked, blockedNetworks, DestError, internalNetworks, ownAddresses, resolveAllowed, urlProblem } from '../lib/notify/dest.ts';

const INTERNAL = ['172.30.0.0/24'];
const looks = (rows: string[]) => async () => rows.map((address) => ({ address, family: address.includes(':') ? 6 : 4 }));

test('urlProblem: https only, no credentials, port 1-65535, length', () => {
  assert.equal(urlProblem('https://hooks.example.com/x?y=1'), null);
  assert.equal(urlProblem('https://hooks.example.com:8443/x'), null);
  assert.equal(urlProblem('https://192.168.1.20/x'), null);
  for (const raw of ['http://hooks.example.com/', 'https://u:p@hooks.example.com/', 'https://u@hooks.example.com/', 'ftp://h.example.com',
    'https://h.example.com:0/', 'https://h.example.com:65536/', 'nope', '', `https://h.example.com/${'a'.repeat(500)}`]) {
    assert.ok(urlProblem(raw), raw);
  }
  assert.equal(urlProblem('https://h.example.com:0/'), 'err.notify.urlPort');
  assert.equal(urlProblem('http://h.example.com/'), 'err.notify.url');
});

test('urlProblem: literal addresses that are never allowed, in every spelling', () => {
  for (const host of ['127.0.0.1', '127.1', '2130706433', '0x7f000001', '0x7f.1', '0177.0.0.1', '0.0.0.0', '0', '169.254.169.254',
    '[::1]', '[::]', '[fe80::1]', '[::ffff:127.0.0.1]', '[::ffff:7f00:1]', '[0:0:0:0:0:ffff:7f00:1]', '[::ffff:0.0.0.0]', 'localhost', 'LOCALHOST', 'localhost.', 'api.localhost']) {
    assert.equal(urlProblem(`https://${host}/x`), 'err.notify.urlAddress', host);
  }
});

test('addressBlocked: loopback, link-local, unspecified and the internal network', () => {
  for (const ip of ['127.0.0.1', '127.255.255.254', '0.0.0.0', '0.1.2.3', '169.254.1.1', '169.254.169.254', '::1', '::', 'fe80::1', 'FE80::1%eth0', 'febf::1',
    '172.30.0.5', '::ffff:127.0.0.1', '::ffff:7f00:1', '::FFFF:0.0.0.0', '::ffff:169.254.169.254', '::ffff:172.30.0.5', '::ffff:0:7f00:1', '::ffff:0:127.0.0.1', '::ffff:0:a9fe:a9fe', '::ffff:0:172.30.0.5', '64:ff9b:1::1', '64:ff9b:1:0:0:0:7f00:1', '64:ff9b::7f00:1', '::127.0.0.1',
    'ff02::1', '224.0.0.1', 'garbage', '', '127.0.0.1/8', '1.2.3']) {
    assert.equal(addressBlocked(ip, INTERNAL), true, ip);
  }
});

test('addressBlocked: LAN and public addresses stay allowed', () => {
  for (const ip of ['192.168.1.20', '10.0.0.7', '172.16.5.5', '172.30.1.1', '203.0.113.9', '8.8.8.8', '2001:db8::1', 'fd12:3456::1', '::ffff:192.168.1.20', '::ffff:203.0.113.9', '::ffff:0:203.0.113.9', '64:ff9b::203.0.113.9']) {
    assert.equal(addressBlocked(ip, INTERNAL), false, ip);
  }
  assert.equal(addressBlocked('172.30.0.5', []), false);
  assert.equal(addressBlocked('fd00:1::5', ['fd00:1::/64']), true);
  assert.equal(addressBlocked('192.168.1.20', ['not a network']), false, 'an unreadable network entry is ignored');
});

test('resolveAllowed: returns the checked addresses', async () => {
  assert.deepEqual(await resolveAllowed('hooks.example.com', looks(['192.168.1.20', '203.0.113.9']), INTERNAL), ['192.168.1.20', '203.0.113.9']);
  assert.deepEqual(await resolveAllowed('192.168.1.20', async () => { throw new Error('no lookup for a literal'); }, INTERNAL), ['192.168.1.20']);
  assert.deepEqual(await resolveAllowed('[2001:db8::1]', async () => { throw new Error('no lookup for a literal'); }, INTERNAL), ['2001:db8::1']);
});

test('resolveAllowed: one blocked address among allowed ones refuses the host', async () => {
  await assert.rejects(resolveAllowed('rebind.example.com', looks(['192.168.1.20', '127.0.0.1']), INTERNAL),
    (e) => e instanceof DestError && e.reason === 'blocked');
  await assert.rejects(resolveAllowed('rebind.example.com', looks(['203.0.113.9', '::ffff:7f00:1']), INTERNAL), DestError);
  await assert.rejects(resolveAllowed('127.0.0.1', looks([]), INTERNAL), (e) => e instanceof DestError && e.reason === 'blocked');
});

test('resolveAllowed: no answer or a failing lookup is "unresolved", never a leak of the error text', async () => {
  await assert.rejects(resolveAllowed('x.example.com', looks([]), INTERNAL), (e) => e instanceof DestError && e.reason === 'unresolved');
  await assert.rejects(resolveAllowed('x.example.com', async () => { throw new Error('getaddrinfo ENOTFOUND secret-token.example.com'); }, INTERNAL),
    (e) => e instanceof DestError && e.reason === 'unresolved' && !/secret/.test(e.message));
});

test('internalNetworks: every network except the interface holding MONITOR_IP', () => {
  const v = (address: string, cidr: string, internal = false) => ({ address, netmask: '', family: cidr.includes(':') ? 'IPv6' : 'IPv4', mac: '', internal, cidr, scopeid: 0 });
  const ifaces = {
    lo: [v('127.0.0.1', '127.0.0.1/8', true)],
    eth0: [v('172.30.0.3', '172.30.0.3/24'), v('fd00:1::3', 'fd00:1::3/64')],
    eth1: [v('192.168.1.50', '192.168.1.50/24'), v('fd12::50', 'fd12::50/64')],
  } as unknown as ReturnType<typeof import('node:os').networkInterfaces>;
  const nets = internalNetworks('192.168.1.50', ifaces);
  assert.ok(nets.includes('172.30.0.0/24') && nets.includes('fd00:1::/64'));
  assert.ok(!nets.some((n) => n.startsWith('192.168.1.') || n.startsWith('fd12:')));
  assert.equal(addressBlocked('192.168.1.20', nets), false);
  assert.equal(addressBlocked('172.30.0.9', nets), true);
  assert.ok(internalNetworks(undefined, ifaces).includes('192.168.1.0/24'), 'without MONITOR_IP nothing is exempt (fail closed)');
});

test('the monitor\'s own interface addresses are blocked as destinations; other LAN hosts stay allowed', () => {
  const v = (address: string, cidr: string, internal = false) => ({ address, netmask: '', family: cidr.includes(':') ? 'IPv6' : 'IPv4', mac: '', internal, cidr, scopeid: 0 });
  const ifaces = {
    lo: [v('127.0.0.1', '127.0.0.1/8', true)],
    eth0: [v('172.30.0.3', '172.30.0.3/24')],
    eth1: [v('192.168.1.50', '192.168.1.50/24'), v('fd12::50', 'fd12::50/64')],
  } as unknown as ReturnType<typeof import('node:os').networkInterfaces>;
  assert.deepEqual(ownAddresses(ifaces).sort(), ['127.0.0.1', '172.30.0.3', '192.168.1.50', 'fd12::50']);
  const nets = blockedNetworks('192.168.1.50', ifaces);
  assert.equal(addressBlocked('192.168.1.50', nets), true, 'the dashboard itself');
  assert.equal(addressBlocked('::ffff:192.168.1.50', nets), true);
  assert.equal(addressBlocked('fd12::50', nets), true);
  assert.equal(addressBlocked('192.168.1.20', nets), false, 'another LAN host');
  assert.equal(addressBlocked('fd12::51', nets), false);
  assert.equal(addressBlocked('172.30.0.9', nets), true, 'the internal network as before');
});
