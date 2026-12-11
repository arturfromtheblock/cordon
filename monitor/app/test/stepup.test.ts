// Password prompt per area (lib/stepup.ts)
import test from 'node:test';
import assert from 'node:assert/strict';
import { controlArea, parseStepUpSkip, stepUpSkipFrom, STEPUP_AREAS, STEPUP_TEXT } from '../lib/stepup.ts';
import { CONTROL_NEED, PERMISSIONS } from '../lib/permissions.ts';

test('stored list: only known areas, anything unreadable means every area asks', () => {
  assert.deepEqual(parseStepUpSkip('["sites","modes"]'), ['modes', 'sites']);
  assert.deepEqual(parseStepUpSkip('["admin","bans","people","sites"]'), ['sites']);
  for (const bad of [null, undefined, '', 'sites', '{"sites":true}', '[', '"all"', 'true']) assert.deepEqual(parseStepUpSkip(bad), [], String(bad));
});

test('input: a yes or no for every area, nothing else', () => {
  const all = Object.fromEntries(STEPUP_AREAS.map((a) => [a, true]));
  assert.deepEqual(stepUpSkipFrom(all), []);
  assert.deepEqual(stepUpSkipFrom({ ...all, countries: false, system: false }), ['countries', 'system']);
  for (const bad of [null, [], 'x', {}, { ...all, admin: false }, { ...all, sites: 'no' }, { ...all, sites: 0 }, { sites: false }]) assert.equal(stepUpSkipFrom(bad), null, JSON.stringify(bad));
});

test('control actions: each one belongs to an area or never asks; people, roles and passkeys are no area', () => {
  assert.equal(controlArea('mode'), 'modes');
  assert.equal(controlArea('restart'), 'services');
  assert.equal(controlArea('f2b-policy'), 'ban_rules');
  assert.equal(controlArea('geo-policy'), 'countries');
  assert.equal(controlArea('geo-country'), 'countries');
  assert.equal(controlArea('allowlist'), 'allowlist');
  assert.equal(controlArea('update-install'), 'system');
  assert.equal(controlArea('ban'), null);
  assert.equal(controlArea('unban'), null);
  assert.equal(controlArea('toString'), null);
  assert.equal(controlArea('nope'), null);
  for (const a of Object.keys(CONTROL_NEED)) assert.ok(controlArea(a) !== null || CONTROL_NEED[a] === 'bans', a);
  assert.ok(!(STEPUP_AREAS as readonly string[]).includes('admin'));
  // every area that is also a permission is one that asks for the password by default
  for (const a of STEPUP_AREAS) { const p = PERMISSIONS.find((x) => x.key === a); if (p) assert.equal(p.password, true, a); }
  assert.deepEqual(Object.keys(STEPUP_TEXT).sort(), [...STEPUP_AREAS].sort());
});
