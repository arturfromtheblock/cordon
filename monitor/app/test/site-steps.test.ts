// Wizard steps (lib/site-steps.ts): every field the server can name belongs to one step before the review.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { SITE_FIELDS, STEPS, advancedOpen, fieldStep, upToStep } from '../lib/site-steps.ts';
import { newDraft } from '../lib/site-draft.ts';

test('every field the site form knows belongs to a step before the review', () => {
  for (const f of SITE_FIELDS) assert.notEqual(fieldStep(f), 'review', f);
  for (const f of ['id', 'enabled', 'domains', 'upstream', 'profile', 'waf', 'maxBodyMB', 'cert', 'authPaths', 'authFail', 'hiddenPaths', 'healthPath', 'special',
    'wafSets', 'wafTextArgs', 'wafRawBodyPaths', 'wafExceptions', 'headers', 'uaRules', 'botCheck', 'lanOnly', 'htmlNoCache', 'ingest'].filter((x) => x !== 'enabled')) {
    assert.ok(SITE_FIELDS.includes(f), f);
  }
});

test('fieldStep: the steps of the design', () => {
  assert.deepEqual(STEPS, ['basics', 'app', 'login', 'paths', 'cert', 'ingest', 'review']);
  for (const f of ['id', 'domains', 'upstream', 'lanOnly']) assert.equal(fieldStep(f), 'basics');
  for (const f of ['profile', 'waf', 'wafSets', 'wafTextArgs', 'wafRawBodyPaths']) assert.equal(fieldStep(f), 'app');
  for (const f of ['authPaths', 'authFail', 'botCheck', 'uaRules']) assert.equal(fieldStep(f), 'login');
  for (const f of ['maxBodyMB', 'healthPath', 'hiddenPaths', 'special']) assert.equal(fieldStep(f), 'paths');
  for (const f of ['cert', 'headers', 'htmlNoCache']) assert.equal(fieldStep(f), 'cert');
  for (const f of ['cert', 'headers']) assert.equal(fieldStep(f), 'cert');
  for (const f of ['ingest', 'ingest.hostname', 'ingest.allow']) assert.equal(fieldStep(f), 'ingest');
  assert.equal(fieldStep('enabled'), 'review');
  assert.equal(fieldStep('something'), 'review');
});

test('advancedOpen: closed for a new site, open after a change or with the error there', () => {
  const d = newDraft('main');
  assert.equal(advancedOpen('app', d, null), false);
  assert.equal(advancedOpen('app', { ...d, wafTextArgs: ['q'] }, null), true);
  assert.equal(advancedOpen('login', d, 'botCheck'), true);
  assert.equal(advancedOpen('login', d, 'authPaths'), false);
  assert.equal(advancedOpen('paths', { ...d, special: [{ path: '/up', kind: 'upload', maxBodyMB: '100', timeoutS: '300' }] }, null), true);
  assert.equal(advancedOpen('basics', d, 'domains'), false);
});

test('upToStep: later steps go back to the new-site values, this and earlier ones stay as entered', () => {
  const d = { ...newDraft('shop'), domains: ['shop.example.com'], upstream: 'shop:3000', wafTextArgs: ['bad arg!'], maxBodyMB: '5000', cert: 'own' as const, enabled: false };
  const app = upToStep(d, 'app');
  assert.deepEqual(app.wafTextArgs, ['bad arg!']);
  assert.equal(app.maxBodyMB, '25');
  assert.equal(app.cert, 'shared');
  assert.equal(app.upstream, 'shop:3000');
  assert.equal(app.id, 'shop');
  assert.equal(app.enabled, true);
  const all = upToStep(d, 'review');
  assert.deepEqual(all, d);
  // every value of the working copy has a step (a new field must be placed)
  assert.deepEqual(Object.keys(upToStep(d, 'basics')).sort(), Object.keys(d).sort());
});
