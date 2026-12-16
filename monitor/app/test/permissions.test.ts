import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  PERMISSIONS, CONTROL_NEED, parsePermissions, can, rolePermissionsProblem, roleNameProblem,
} from '../lib/permissions.ts';

test('parsePermissions keeps known keys only', () => {
  assert.deepEqual([...parsePermissions('["bans","nope"]')], ['bans']);
  assert.equal(parsePermissions('x').size, 0);
  assert.equal(parsePermissions(null).size, 0);
  assert.equal(parsePermissions('{"bans":1}').size, 0);
});

test('can checks membership', () => {
  assert.equal(can(new Set(['bans'] as const), 'bans'), true);
  assert.equal(can(new Set(['bans'] as const), 'modes'), false);
});

test('rolePermissionsProblem', () => {
  assert.ok(rolePermissionsProblem(['admin'], false));
  assert.equal(rolePermissionsProblem(['admin'], true), null);
  assert.ok(rolePermissionsProblem(['bans', 5], false));
  assert.ok(rolePermissionsProblem('bans', false));
  assert.ok(rolePermissionsProblem(['nope'], true));
  assert.equal(rolePermissionsProblem(['bans', 'abuse'], false), null);
  assert.equal(rolePermissionsProblem([], false), null);
});

test('roleNameProblem', () => {
  assert.ok(roleNameProblem(''));
  assert.ok(roleNameProblem('   '));
  assert.ok(roleNameProblem('a'.repeat(41)));
  assert.ok(roleNameProblem('x\u0007'));
  assert.ok(roleNameProblem(7));
  assert.equal(roleNameProblem('Firewall'), null);
  assert.equal(roleNameProblem('a'.repeat(40)), null);
});

test('catalogue order and password flags', () => {
  assert.deepEqual(PERMISSIONS.map(p => p.key),
    ['bans', 'threat_lists', 'abuse', 'action_log', 'modes', 'services', 'ban_rules', 'countries', 'allowlist', 'sites', 'admin']);
  assert.deepEqual(PERMISSIONS.filter(p => !p.password).map(p => p.key), ['bans', 'threat_lists', 'abuse', 'action_log']);
});

test('CONTROL_NEED matches every action of /api/control', () => {
  const src = readFileSync(new URL('../app/api/control/route.ts', import.meta.url), 'utf8');
  const actions = [...src.matchAll(/case '([^']+)'/g)].map(m => m[1]);
  assert.ok(actions.length > 0);
  for (const a of actions) assert.ok(a in CONTROL_NEED, `missing ${a}`);
  for (const k of Object.keys(CONTROL_NEED)) assert.ok(actions.includes(k), `stale ${k}`);
});
