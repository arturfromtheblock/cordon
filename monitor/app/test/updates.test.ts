import { test } from 'node:test';
import assert from 'node:assert/strict';
import { currentStep, imageVersionView, newImages, newerVersion, parseVersion, sortTags, TAG_RE } from '../lib/updates.ts';

test('parseVersion reads release tags and describe output', () => {
  assert.deepEqual(parseVersion('v0.8.0'), [0, 8, 0]);
  assert.deepEqual(parseVersion('v0.8.0-3-gabc123'), [0, 8, 0]);
  assert.deepEqual(parseVersion('0.10.2-demo'), [0, 10, 2]);
  for (const v of ['dev', '', null, 'v1.2', 'v1.2.3.4', 'abc1234']) assert.equal(parseVersion(v), null, String(v));
});

test('newerVersion picks the newest higher tag, numerically', () => {
  assert.equal(newerVersion('v0.8.0', ['v0.8.0', 'v0.9.0', 'v0.10.0', 'v0.7.9']), 'v0.10.0');
  assert.equal(newerVersion('v0.9.0', ['v0.9.0', 'v0.8.0']), null);
  assert.equal(newerVersion('v0.8.0-2-gabc', ['v0.8.0']), null);
  assert.equal(newerVersion('dev', ['v1.0.0']), null);
  assert.equal(newerVersion('v0.8.0', ['v9.9.9; rm', 'latest']), null);
});

test('sortTags drops odd names and sorts numerically', () => {
  assert.deepEqual(sortTags(['v0.9.0', 'v0.10.0', 'x', 'v0.8.1']), ['v0.10.0', 'v0.9.0', 'v0.8.1']);
  assert.ok(TAG_RE.test('v1.2.3') && !TAG_RE.test('v1.2.3 '));
});

test('newImages lists only images marked new, in a fixed order', () => {
  const st = (images: Record<string, string> | null) => ({ running: false, job: null, last: null, log: '', versions: { current: null, tags: [], checkedAt: null, images } }) as never;
  assert.deepEqual(newImages(st({ node: 'new', fail2ban: 'new', nginx: 'current', acme: 'error' })), ['fail2ban', 'node']);
  assert.deepEqual(newImages(st(null)), []);
  assert.deepEqual(newImages(null), []);
});

test('currentStep: the last "== …" heading of the deploy log, short and plain', () => {
  assert.equal(currentStep('\n== Fetching from GitHub\nx\n== Building monitor images v0.9.1 (takes a few minutes the first time)\nStep 3/10\n'), 'Building monitor images v0.9.1 (takes a few minutes the first time)');
  assert.equal(currentStep('no headings\n'), null);
  assert.equal(currentStep(''), null);
  assert.equal(currentStep(`== ${'x'.repeat(200)}`)?.length, 120);
  assert.equal(currentStep('==not a heading\n== \n'), null);
});

test('imageVersionView: version in use, "in use → newer" only when the registry has another one', () => {
  assert.deepEqual(imageVersionView('new', { running: '1.30.7', latest: '1.30.9' }), { text: '1.30.7 → 1.30.9', rebuild: false });
  assert.deepEqual(imageVersionView('new', { running: null, latest: '1.30.9' }), { text: '→ 1.30.9', rebuild: false });
  assert.deepEqual(imageVersionView('new', { running: '1.1.1', latest: '1.1.1' }), { text: '1.1.1', rebuild: true });
  assert.deepEqual(imageVersionView('current', { running: '22.24.0', latest: '22.24.0' }), { text: '22.24.0', rebuild: false });
  assert.deepEqual(imageVersionView('current', { running: null, latest: '2026-12-14' }), { text: '2026-12-14', rebuild: false });
  assert.equal(imageVersionView('error', { running: null, latest: null }), null);
  assert.equal(imageVersionView('current', null), null);
  assert.equal(imageVersionView('current', undefined), null);
  // anything that is not a plain version (an older agent, a broken file) is not shown
  assert.equal(imageVersionView('current', { running: '<b>1</b>', latest: 'x'.repeat(41) }), null);
});
