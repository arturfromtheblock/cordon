import { test } from 'node:test';
import assert from 'node:assert/strict';
import { isPrivate } from '../lib/ip-private.ts';

test('own and reserved addresses in every spelling', () => {
  for (const ip of ['10.1.2.3', '127.0.0.1', '172.16.0.1', '172.31.255.255', '192.168.1.1', '100.64.0.1', '100.127.255.255',
    '169.254.169.254', '0.0.0.0', '0.1.2.3', '::1', '0:0:0:0:0:0:0:1', '::', '0:0:0:0:0:0:0:0', 'fc00::1', 'FD12:3456::1',
    'fe80::1', 'FE80::1%eth0', 'febf::1', '::ffff:10.0.0.1', '::FFFF:192.168.0.1', '::ffff:a00:1', '::ffff:7f00:1', ' 10.0.0.1 '])
    assert.equal(isPrivate(ip), true, ip);
});

test('public addresses and garbage are not private', () => {
  for (const ip of ['198.51.100.9', '203.0.113.7', '172.32.0.1', '100.128.0.1', '8.8.8.8', '2001:db8::1', '2a00:1450::1',
    'fec0::1', '::ffff:198.51.100.9', '', 'abc', '10.0.0.1/8'])
    assert.equal(isPrivate(ip), false, ip);
});
