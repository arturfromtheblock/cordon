// The site form's working copy (lib/site-draft.ts): a saved site survives the round trip through the form unchanged,
// and the new-site values are what the form always offered.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { checkSites, validateSite } from '../lib/sites.ts';
import { NEW_DRAFT, isDirty, newDraft, siteIdFrom, toDraft, toSite } from '../lib/site-draft.ts';

const F = JSON.parse(readFileSync(new URL('./fixtures/site-cases.json', import.meta.url), 'utf8'));
const clone = <T>(v: T): T => JSON.parse(JSON.stringify(v));

test('a valid site goes through the form unchanged (toDraft → toSite → validateSite)', () => {
  let n = 0;
  for (const c of F.sites) {
    if (!c.ok || c.whole !== undefined) continue;
    const site = { ...clone(F.base), ...clone(c.patch ?? {}) };
    for (const k of c.unset ?? []) delete site[k];
    const others = checkSites((c.others ?? []).map((o: any) => ({ ...clone(F.base), ...clone(o) }))).sites;
    const a = validateSite(site, others, c.ctx ?? {});
    if (!a.ok) continue;
    const b = validateSite(toSite(toDraft(a.site)), others, c.ctx ?? {});
    assert.ok(b.ok, `${c.name ?? JSON.stringify(c.patch)}: ${!b.ok ? b.message : ''}`);
    // date and author are set by the agent, never by the form
    assert.deepEqual({ ...b.site, updated: null, updatedBy: null }, { ...a.site, updated: null, updatedBy: null });
    n++;
  }
  assert.ok(n > 5, `only ${n} cases`);
});

test('new site: the values the form always offered', () => {
  const s = toSite(newDraft('main'));
  assert.equal(s.id, 'main');
  assert.deepEqual(s.domains, []);
  assert.equal(s.waf, 'on');
  assert.equal(s.maxBodyMB, 25);
  assert.equal(s.cert, 'shared');
  assert.deepEqual(s.authPaths, ['/login']);
  assert.deepEqual(s.authFail, [401, 403]);
  assert.equal(s.healthPath, '/');
  assert.equal(s.uaRules, true);
  assert.equal(s.lanOnly, false);
  assert.equal(s.htmlNoCache, false);
  assert.deepEqual(s.botCheck, { mode: 'off', ttlH: 24, skipPaths: [] });
  assert.equal(s.ingest, null);
});

test('newDraft shares no list with the constant', () => {
  const d = newDraft();
  d.domains.push('x.example.com');
  d.authPaths.push('/x');
  d.headers.noindex = false;
  assert.deepEqual(NEW_DRAFT.domains, ['']);
  assert.deepEqual(NEW_DRAFT.authPaths, ['/login']);
  assert.equal(NEW_DRAFT.headers.noindex, true);
});

test('isDirty: unchanged → false; a typed domain or a switched toggle → true; blank list entries do not count', () => {
  const start = newDraft('main');
  assert.equal(isDirty(newDraft('main'), start), false);
  assert.equal(isDirty({ ...newDraft('main'), domains: ['', ' '] }, start), false);
  assert.equal(isDirty({ ...newDraft('main'), domains: ['app.example.com'] }, start), true);
  assert.equal(isDirty({ ...newDraft('main'), lanOnly: true }, start), true);
  assert.equal(isDirty({ ...newDraft('main'), htmlNoCache: true }, start), true);
});

test('id from the first domain: valid, free, "main" only when the domain gives none', () => {
  const id = (domain: string, ids: string[] = []) => siteIdFrom([domain], ids);
  assert.equal(id('app.example.com'), 'app');
  assert.equal(id(' WWW.Shop.example.com'), 'shop');
  assert.equal(id('example.com'), 'example');
  assert.equal(id('my_app.example.com'), 'myapp');
  assert.equal(id('3d.example.com'), 'site-3d');
  assert.equal(id('app.example.com', ['app', 'app-2']), 'app-3');
  const long = id(`${'a'.repeat(40)}.example.com`, ['a'.repeat(31)]);
  assert.equal(long, `${'a'.repeat(29)}-2`);
  for (const none of ['', '--.example.com', '.']) assert.equal(id(none), 'main', none);
  assert.equal(id('', ['main']), 'main-2');
  assert.equal(siteIdFrom([], []), 'main');
  for (const h of ['a-.example.com', 'ü.example.com', '1', 'x'.repeat(70)]) assert.match(id(h), /^[a-z][a-z0-9-]{0,30}$/);
});

test('a webhook path keeps "accept from any address"; other kinds and "off" send nothing', () => {
  const row = { path: '/api/hooks/*', kind: 'webhook' as const, maxBodyMB: '1', timeoutS: '30', open: true };
  const sent = (x: object) => toSite({ ...newDraft('app'), special: [{ ...row, ...x }] }).special[0];
  assert.deepEqual(sent({}), { path: '/api/hooks/*', kind: 'webhook', maxBodyMB: 1, timeoutS: 30, open: true });
  assert.ok(!('open' in sent({ open: false })) && !('open' in sent({ kind: 'upload' })));
});
