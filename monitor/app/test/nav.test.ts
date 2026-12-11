import { test } from 'node:test';
import assert from 'node:assert/strict';
import { HUBS, SECTIONS, compact, hubOf, ipHref, isActive, quickActions } from '../lib/nav.ts';

test('every section belongs to exactly one hub', () => {
  for (const s of SECTIONS) assert.equal(HUBS.filter((h) => h.pages.includes(s.href)).length, 1, s.href);
  assert.equal(HUBS.flatMap((h) => h.pages).length, SECTIONS.length);
});

test('hubOf finds the hub of a page and of sub-pages', () => {
  assert.equal(hubOf('/')?.key, 'overview');
  assert.equal(hubOf('/errors')?.key, 'traffic');
  assert.equal(hubOf('/threat-lists')?.key, 'defense');
  assert.equal(hubOf('/allowlist')?.key, 'defense');
  assert.equal(hubOf('/settings')?.key, 'control');
  assert.equal(hubOf('/ip/192.0.2.7')?.key, 'defense');
  assert.equal(hubOf('/login'), null);
});

test('the allowlist is a Defense section in the Defense hub', () => {
  const s = SECTIONS.find((x) => x.href === '/allowlist');
  assert.deepEqual(s, { href: '/allowlist', labelKey: 'nav.allowlist', icon: 'list', group: 'defend' });
  assert.ok(HUBS.find((h) => h.key === 'defense')!.pages.includes('/allowlist'));
});

test('sites is a Defense section in the Control hub, between Control and Settings', () => {
  const s = SECTIONS.find((x) => x.href === '/sites');
  assert.deepEqual(s, { href: '/sites', labelKey: 'nav.sites', icon: 'sites', group: 'defend' });
  assert.deepEqual(HUBS.find((h) => h.key === 'control')!.pages, ['/control', '/sites', '/settings']);
  assert.equal(hubOf('/sites')?.key, 'control');
});

test('isActive does not match a longer name with the same start', () => {
  assert.equal(isActive('/bans', '/bans'), true);
  assert.equal(isActive('/bans/x', '/bans'), true);
  assert.equal(isActive('/bansomething', '/bans'), false);
  assert.equal(isActive('/requests', '/'), false);
});

test('ipHref accepts addresses only', () => {
  assert.equal(ipHref(' 192.0.2.7 '), '/ip/192.0.2.7');
  assert.equal(ipHref('2001:DB8::1'), '/ip/2001%3Adb8%3A%3A1');
  for (const bad of ['', '256.1.1.1', '1.2.3', 'example.com', '../settings', '1::2::3', '192.0.2.7/24', 'javascript:alert(1)']) assert.equal(ipHref(bad), null, bad);
});

test('compact figures', () => {
  assert.equal(compact(0), '0');
  assert.equal(compact(9999), '9,999');
  assert.equal(compact(15000), '15k');
  assert.equal(compact(15300), '15.3k');
  assert.equal(compact(300000), '300k');
  assert.equal(compact(2_500_000), '2.5M');
});

test('quick actions follow the permissions', () => {
  assert.deepEqual(quickActions([]), [], 'viewer: no quick action, so no button');
  const op = quickActions(['abuse', 'bans', 'threat_lists']);
  assert.deepEqual(op, ['ban', 'threat_lists']);
  for (const k of ['maintenance', 'lockdown', 'restart'] as const) assert.equal(op.includes(k), false, k);
  assert.deepEqual(quickActions(['admin', 'abuse', 'ban_rules', 'bans', 'countries', 'modes', 'services', 'threat_lists']),
    ['ban', 'threat_lists', 'maintenance', 'restart', 'lockdown']);
  assert.deepEqual(quickActions(['modes']), ['maintenance', 'lockdown']);
  assert.deepEqual(quickActions(['services', 'unknown']), ['restart']);
});
