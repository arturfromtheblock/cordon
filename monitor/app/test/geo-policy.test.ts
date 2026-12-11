import { test } from 'node:test';
import assert from 'node:assert/strict';
import { geoApplied, parseGeoHeader, parseGeoPolicy, renderGeoPolicy, validateGeoPolicy, GeoPolicyError } from '../lib/geo-policy.ts';

test('validate: known two-letter codes only, sorted and without duplicates', () => {
  assert.deepEqual(validateGeoPolicy({ mode: 'allow', countries: ['de', 'AT', 'DE', 'ch'] }), { mode: 'allow', countries: ['AT', 'CH', 'DE'] });
  assert.deepEqual(validateGeoPolicy({ mode: 'block', countries: [] }), { mode: 'block', countries: [] });
  for (const bad of [
    null, [], 'allow', { mode: 'open', countries: ['DE'] }, { mode: 'allow' }, { mode: 'allow', countries: 'DE' },
    { mode: 'allow', countries: ['DEU'] }, { mode: 'allow', countries: ['ZZ'] }, { mode: 'allow', countries: ['D1'] },
    { mode: 'allow', countries: ['DE\n'] }, { mode: 'allow', countries: [{}] }, { mode: 'allow', countries: [] },
    { mode: 'block', countries: Array.from({ length: 251 }, () => 'DE') },
  ]) assert.throws(() => validateGeoPolicy(bad), GeoPolicyError, JSON.stringify(bad));
});

test('policy file: written and read back, anything else is ignored', () => {
  const p = { mode: 'block' as const, countries: ['CN', 'RU'] };
  assert.deepEqual(parseGeoPolicy(renderGeoPolicy(p)), p);
  assert.deepEqual(parseGeoPolicy('mode=block\ncountries=\n'), { mode: 'block', countries: [] });
  assert.equal(parseGeoPolicy('mode=allow\ncountries=\n'), null, 'an empty allow list is never valid');
  assert.equal(parseGeoPolicy('mode=allow\ncountries=de\n'), null);
  assert.equal(parseGeoPolicy('mode=deny\ncountries=DE\n'), null);
  assert.equal(parseGeoPolicy(null), null);
});

test('applied list from the first line of geo/allow.conf', () => {
  assert.deepEqual(parseGeoHeader('# allowed countries: DE AT – updated 2026-10-26 10:00'), { mode: 'allow', countries: ['DE', 'AT'], updated: '2026-10-26 10:00' });
  assert.deepEqual(parseGeoHeader('# blocked countries: CN RU – updated 2026-10-26 10:00'), { mode: 'block', countries: ['CN', 'RU'], updated: '2026-10-26 10:00' });
  assert.deepEqual(parseGeoHeader('# blocked countries:  – updated 2026-10-26 10:00'), { mode: 'block', countries: [], updated: '2026-10-26 10:00' });
  assert.deepEqual(parseGeoHeader('# cordon: fail-open seed – replaced by the first country list'), { mode: 'open', countries: [], updated: null });
  assert.equal(parseGeoHeader('# empty'), null);
  assert.ok(geoApplied({ mode: 'allow', countries: ['AT', 'DE'] }, { mode: 'allow', countries: ['AT', 'DE'], updated: null }));
  assert.ok(!geoApplied({ mode: 'allow', countries: ['AT', 'DE'] }, { mode: 'block', countries: ['AT', 'DE'], updated: null }));
});

test('one country from the map: joins or leaves the list depending on the mode, the last allowed one stays', async () => {
  const { withCountry, geoBlocks, effectiveGeoPolicy } = await import('../lib/geo-policy.ts');
  const block = { mode: 'block' as const, countries: ['CN', 'RU'] }, allow = { mode: 'allow' as const, countries: ['AT', 'DE'] };
  assert.deepEqual(withCountry(block, 'br', true), { mode: 'block', countries: ['BR', 'CN', 'RU'] });
  assert.deepEqual(withCountry(block, 'CN', true), block, 'already blocked: unchanged');
  assert.deepEqual(withCountry(block, 'CN', false), { mode: 'block', countries: ['RU'] });
  assert.deepEqual(withCountry({ mode: 'block', countries: ['CN'] }, 'CN', false), { mode: 'block', countries: [] });
  assert.deepEqual(withCountry(allow, 'AT', true), { mode: 'allow', countries: ['DE'] });
  assert.deepEqual(withCountry(allow, 'CH', false), { mode: 'allow', countries: ['AT', 'CH', 'DE'] });
  assert.deepEqual(withCountry(allow, 'CN', true), allow, 'not allowed anyway: unchanged');
  assert.throws(() => withCountry({ mode: 'allow', countries: ['DE'] }, 'DE', true), (e: unknown) => e instanceof GeoPolicyError && e.key === 'err.geo.lastAllowed');
  for (const bad of ['ZZ', 'DEU', '', null, 7, ['DE'], 'D\n']) assert.throws(() => withCountry(block, bad, true), GeoPolicyError, JSON.stringify(bad));
  assert.equal(block.countries.length, 2, 'the policy passed in is not changed');
  assert.equal(geoBlocks(block, 'CN'), true); assert.equal(geoBlocks(block, 'DE'), false);
  assert.equal(geoBlocks(allow, 'CN'), true); assert.equal(geoBlocks(allow, 'DE'), false);
  // the filter that counts: chosen in the monitor, else what the edge reports, else unknown
  assert.deepEqual(effectiveGeoPolicy(block, { mode: 'allow', countries: ['DE'], updated: null }), block);
  assert.deepEqual(effectiveGeoPolicy(null, { mode: 'allow', countries: ['DE', 'AT'], updated: null }), { mode: 'allow', countries: ['AT', 'DE'] });
  assert.deepEqual(effectiveGeoPolicy(null, { mode: 'block', countries: [], updated: null }), { mode: 'block', countries: [] });
  assert.equal(effectiveGeoPolicy(null, { mode: 'open', countries: [], updated: null }), null);
  assert.equal(effectiveGeoPolicy(null, { mode: 'allow', countries: [], updated: null }), null);
  assert.equal(effectiveGeoPolicy(null, null), null);
});
