// Live monitor settings: rules (lib/monitor-settings.ts) and storage with the admin check (lib/settings-store.ts).
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { DatabaseSync } from 'node:sqlite';
import { checkMonitorUpdate, envDefaults, MonitorSettingsError, parseKeepDays, parseVpnPrefixes, readMonitorSettingsFrom } from '../lib/monitor-settings.ts';

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'monitor-settings-'));
process.env.DATA_DIR = dir;
let d: DatabaseSync;
let store: typeof import('../lib/settings-store.ts');
let ids: typeof import('../lib/schema.ts');
before(async () => {
  d = (await import('../lib/db.ts')).db();
  store = await import('../lib/settings-store.ts');
  ids = await import('../lib/schema.ts');
});
after(() => { try { d.close(); } catch { /* closed */ } fs.rmSync(dir, { recursive: true, force: true }); });

function person(roleId: number | null, disabled = false) {
  const now = Date.now();
  const r = d.prepare('INSERT INTO users(email, pw_hash, must_change, created_at, updated_at, role_id, disabled_at) VALUES (?,?,0,?,?,?,?)')
    .run(`p${Math.random()}@example.com`, 'x', now, now, roleId, disabled ? now : null);
  return Number(r.lastInsertRowid);
}

test('VPN prefixes in the VPN_PREFIXES format', () => {
  assert.deepEqual(parseVpnPrefixes('10.8.0., fd00:8::'), ['10.8.0.', 'fd00:8::']);
  assert.deepEqual(parseVpnPrefixes(''), []);
  assert.deepEqual(parseVpnPrefixes(' , 10.8.0. ,10.8.0.'), ['10.8.0.']);
  for (const bad of ['evil', '10.8.0.;rm', '10.8.0.\nX', 'a'.repeat(40), 12]) assert.equal(parseVpnPrefixes(bad), null, String(bad));
  assert.equal(parseVpnPrefixes(Array.from({ length: 21 }, (_, i) => `10.${i}.`).join(',')), null);
});

test('retention days 1–3650, whole numbers only', () => {
  assert.equal(parseKeepDays(30), 30);
  assert.equal(parseKeepDays(' 90 '), 90);
  for (const bad of [0, 3651, 1.5, '1e3', '-1', '', null, '0x10']) assert.equal(parseKeepDays(bad), null, String(bad));
});

test('env values are the defaults; invalid env falls back to 30/90/none', () => {
  assert.deepEqual(envDefaults({ VPN_PREFIXES: '10.8.0.', KEEP_REQUESTS_DAYS: '14', KEEP_EVENTS_DAYS: '60' }), { vpnPrefixes: ['10.8.0.'], keepRequestsDays: 14, keepEventsDays: 60, homeCountry: null, ownAddresses: [] });
  assert.deepEqual(envDefaults({ VPN_PREFIXES: 'bad!', KEEP_REQUESTS_DAYS: 'x', KEEP_EVENTS_DAYS: '0' }), { vpnPrefixes: [], keepRequestsDays: 30, keepEventsDays: 90, homeCountry: null, ownAddresses: [] });
  const r = readMonitorSettingsFrom((k) => (k === 'monitor:keepEventsDays' ? '7' : k === 'monitor:keepRequestsDays' ? 'broken' : null), { KEEP_REQUESTS_DAYS: '20' });
  assert.equal(r.keepEventsDays, 7);
  assert.equal(r.keepRequestsDays, 20, 'a broken stored value falls back to the default');
  assert.deepEqual(r.stored, { vpnPrefixes: false, keepRequestsDays: false, keepEventsDays: true, homeCountry: false, ownAddresses: false });
  // location on the map: a known two-letter code from the store or HOME_COUNTRY, anything else = automatic
  assert.equal(readMonitorSettingsFrom((k) => (k === 'monitor:homeCountry' ? 'de' : null), {}).homeCountry, 'DE');
  assert.equal(readMonitorSettingsFrom((k) => (k === 'monitor:homeCountry' ? 'XX' : null), {}).homeCountry, null);
});

test('checkMonitorUpdate: null = back to default, unknown keys ignored, invalid → error with field', () => {
  assert.deepEqual(checkMonitorUpdate({ vpnPrefixes: ['10.8.0.'], keepRequestsDays: '15', other: 1 }), { vpnPrefixes: '10.8.0.', keepRequestsDays: '15' });
  assert.deepEqual(checkMonitorUpdate({ keepEventsDays: null }), { keepEventsDays: null });
  assert.deepEqual(checkMonitorUpdate({ homeCountry: 'de' }), { homeCountry: 'DE' });
  assert.deepEqual(checkMonitorUpdate({ homeCountry: null }), { homeCountry: null });
  for (const bad of ['XX', 'DEU', 'D', 7, '']) assert.throws(() => checkMonitorUpdate({ homeCountry: bad }), (e) => e instanceof MonitorSettingsError && e.field === 'homeCountry');
  assert.deepEqual(checkMonitorUpdate('x'), {});
  assert.throws(() => checkMonitorUpdate({ keepEventsDays: 5000 }), (e) => e instanceof MonitorSettingsError && e.field === 'keepEventsDays');
});

test('saving: stored, read back through the cache at once, null removes; an inactive admin is refused', () => {
  const admin = person(ids.ROLE_ADMIN);
  const before = store.monitorSettings();
  assert.equal(store.saveMonitorSettings(d, admin, { keepRequestsDays: '12', vpnPrefixes: '10.9.' }), true);
  assert.equal(store.monitorSettings().keepRequestsDays, 12, 'cache cleared on save');
  assert.deepEqual(store.monitorSettings().vpnPrefixes, ['10.9.']);
  assert.equal(store.saveMonitorSettings(d, admin, { keepRequestsDays: '12' }), false, 'same value: nothing changed');
  store.saveMonitorSettings(d, admin, { keepRequestsDays: null });
  assert.equal(store.monitorSettings().keepRequestsDays, before.keepRequestsDays);
  for (const actor of [person(ids.ROLE_OPERATOR), person(ids.ROLE_ADMIN, true), person(null)]) {
    assert.throws(() => store.saveMonitorSettings(d, actor, { keepEventsDays: '1' }), /not_admin/);
  }
  assert.notEqual(store.monitorSettings().keepEventsDays, 1, 'nothing written by a refused change');
});
