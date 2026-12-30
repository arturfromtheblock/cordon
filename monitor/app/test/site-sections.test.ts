// Sections of the site edit view (lib/site-sections.ts), the short texts of its overview (lib/site-summary.ts) and the
// addresses (lib/site-href.ts).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { SECTIONS, changedSections, fieldSection } from '../lib/site-sections.ts';
import { SITE_FIELDS } from '../lib/site-steps.ts';
import { newDraft, toSite, type Draft } from '../lib/site-draft.ts';
import { protectionNotes, siteSummary } from '../lib/site-summary.ts';
import { siteHref } from '../lib/site-href.ts';
import { makeT } from '../lib/i18n/index.ts';

const base = (): Draft => ({ ...newDraft('shop'), domains: ['shop.example.com'], upstream: 'shop:3000' });

test('every value that is saved and every field the server can name has a section', () => {
  for (const k of [...Object.keys(toSite(base())), ...SITE_FIELDS, 'enabled', 'ingest.hostname', 'ingest.allow']) {
    const s = fieldSection(k);
    assert.ok(s && SECTIONS.includes(s) && s !== 'overview', k);
  }
  assert.equal(fieldSection('something'), null);
});

test('fieldSection: bots and sign-in are apart, the switch is in the basics', () => {
  assert.equal(fieldSection('botCheck'), 'bots');
  assert.equal(fieldSection('uaRules'), 'bots');
  assert.equal(fieldSection('authFail'), 'login');
  assert.equal(fieldSection('enabled'), 'basics');
  assert.equal(fieldSection('wafExceptions'), 'firewall');
  assert.equal(fieldSection('ingest.rate'), 'ingest');
});

test('changedSections: names the sections with unsaved values, in the order of the navigation', () => {
  const d = base();
  assert.deepEqual(changedSections(d, base()), []);
  assert.deepEqual(changedSections({ ...d, maxBodyMB: '50', enabled: false, botMode: 'all' }, d), ['basics', 'bots', 'paths']);
  // an empty row that was just added is no change
  assert.deepEqual(changedSections({ ...d, hiddenPaths: [''] }, d), []);
  // changed and changed back
  assert.deepEqual(changedSections({ ...d, wafSets: [], headers: { ...d.headers } }, d), []);
});

test('siteSummary: optional lists appear only when they hold something, in both languages', () => {
  for (const locale of ['en', 'de'] as const) {
    const T = makeT(locale);
    const plain = siteSummary(base(), T);
    assert.ok(!plain.app.some(([l]) => l === T.t('sites.wafTextArgs')));
    assert.ok(!plain.paths.some(([l]) => l === T.t('sites.special')));
    const full = siteSummary({ ...base(), wafTextArgs: ['q', ''], special: [{ path: '/api/hooks/*', kind: 'webhook', maxBodyMB: '1', timeoutS: '30', open: true }] }, T);
    assert.deepEqual(full.app.find(([l]) => l === T.t('sites.wafTextArgs')), [T.t('sites.wafTextArgs'), 'q', true]);
    assert.match(full.paths.find(([l]) => l === T.t('sites.special'))![1], /\/api\/hooks\/\*/);
  }
});

test('protectionNotes: a firewall that is off or only logs, a bot check nginx cannot run', () => {
  const { t } = makeT('en');
  assert.deepEqual(protectionNotes(base(), t, 'ok'), []);
  assert.deepEqual(protectionNotes({ ...base(), waf: 'off', botMode: 'all' }, t, 'noKey').map((n) => n.warn), [true, true]);
  assert.deepEqual(protectionNotes({ ...base(), waf: 'detect' }, t, 'ok').map((n) => n.warn), [false]);
});

test('siteHref: the overview needs no tab', () => {
  assert.equal(siteHref('shop'), '/sites?site=shop');
  assert.equal(siteHref('shop', 'firewall'), '/sites?site=shop&tab=firewall');
});
