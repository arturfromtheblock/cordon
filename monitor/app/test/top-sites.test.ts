// Header: one site → its domain, several → the count with the domains as tooltip.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { topSites } from '../lib/top-sites.ts';

const s = (domain: string, enabled = true) => ({ enabled, domains: [domain, `www.${domain}`] });

test('topSites: none → null (no sites.json, empty list, only disabled sites)', () => {
  assert.equal(topSites(null), null);
  assert.equal(topSites([]), null);
  assert.equal(topSites([s('app.example.com', false)]), null);
});

test('topSites: one enabled site → its first domain', () => {
  assert.deepEqual(topSites([s('off.example.com', false), s('app.example.com')]), { kind: 'one', count: 1, domains: ['app.example.com'], more: 0 });
});

test('topSites: several → count and the first domain of each, disabled ones left out', () => {
  assert.deepEqual(topSites([s('app.example.com'), s('off.example.com', false), s('notes.example.org')]),
    { kind: 'many', count: 2, domains: ['app.example.com', 'notes.example.org'], more: 0 });
});

test('topSites: long lists are cut, the rest is counted', () => {
  const out = topSites(Array.from({ length: 12 }, (_, i) => s(`s${i}.example.com`)), 8);
  assert.equal(out?.count, 12);
  assert.equal(out?.domains.length, 8);
  assert.equal(out?.more, 4);
});
