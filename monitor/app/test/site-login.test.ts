// Sign-in in front of a site and login addresses: the rules (lib/sites.ts, lib/site-login.ts), the way through the forms
// (lib/site-draft.ts) and the rules across the list when a site is saved or deleted (lib/sites-run.ts, fake agent).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { checkSite, checkSites, validateSite, type Site } from '../lib/sites.ts';
import { coversOf, uncoveredDomain, uncoveredSites } from '../lib/site-login.ts';
import { newLoginDraft, toDraft, toLoginSite, toSite } from '../lib/site-draft.ts';
import { fieldStep } from '../lib/site-steps.ts';
import { primaryDomain } from '../lib/sites-view.ts';
import { runSitesAction, type SitesDeps } from '../lib/sites-run.ts';
import type { AgentFn } from '../lib/sites-client.ts';
import { makeT } from '../lib/i18n/index.ts';
import * as agentRules from '../../control/sites.mjs';

const F = JSON.parse(readFileSync(new URL('./fixtures/site-cases.json', import.meta.url), 'utf8'));
const en = makeT('en').t;
const app = (id: string, host: string, x: Record<string, unknown> = {}) => ({ ...structuredClone(F.base), id, domains: [host], ...x });
const address = (id: string, host: string, x: Record<string, unknown> = {}) => ({ ...toLoginSite({ ...newLoginDraft([]), id, domains: [host] }), ...x });
const list = (...raw: unknown[]): Site[] => { const r = checkSites({ version: 1, sites: raw }); return r.sites; };
const ALL = { mode: 'all', free: [] };
const field = (raw: unknown, others: Site[] = []) => { const r = validateSite(raw, others); return r.ok ? null : r.field; };

test('covers: the parent domain, never one under which strangers register names', () => {
  assert.equal(coversOf('login.example.com'), 'example.com');
  assert.equal(coversOf('login.apps.example.com'), 'apps.example.com');
  for (const h of ['example.com', 'localhost', '', 'example.co.uk', 'login.duckdns.org']) assert.equal(coversOf(h), null, h);
  const on = [{ covers: 'example.com', enabled: true }];
  assert.equal(uncoveredDomain(['example.com', 'a.b.example.com'], on), null);
  assert.equal(uncoveredDomain(['shop.example.com', 'badexample.com'], on), 'badexample.com');
  assert.equal(uncoveredDomain(['shop.example.com'], [{ covers: 'example.com', enabled: false }]), 'shop.example.com');
});

test('sign-in of a site: clean copy, missing = none, and what is refused', () => {
  assert.equal(checkSite(app('a', 'a.example.com')).login, null);
  assert.ok(!('kind' in checkSite(app('a', 'a.example.com'))));
  assert.deepEqual(checkSite(app('a', 'a.example.com', { login: { mode: 'all', free: ['/feed.xml'], extra: 1 } })).login, { mode: 'all', free: ['/feed.xml'] });
  assert.deepEqual(checkSite(app('a', 'a.example.com', { login: { mode: 'paths', paths: ['/admin'] } })).login, { mode: 'paths', paths: ['/admin'] });
  for (const login of [{}, 'all', [], { mode: 'some' }, { mode: 'paths', paths: [] }, { mode: 'all', paths: ['/admin'] }, { mode: 'paths', paths: ['/a'], free: [] },
    { mode: 'all', free: ['feed'] }, { mode: 'all', free: ['/a/*'] }, { mode: 'all', free: ['/a b'] }, { mode: 'all', free: ['/a"; deny all; #'] }, { mode: 'all', free: Array.from({ length: 21 }, (_, i) => `/p${i}`) }])
    assert.equal(field(app('a', 'a.example.com', { login })), 'login', JSON.stringify(login));
});

test('login address: one name below the domain and nothing of an application', () => {
  const s = checkSite(address('login', 'login.example.com'));
  assert.equal(s.kind, 'login');
  assert.equal(s.upstream, '');
  assert.equal(s.login, null);
  assert.equal(field(address('login', 'login.example.com', { kind: 'other' })), 'kind');
  for (const domains of [['example.com'], ['login.example.com', 'b.example.com'], [], ['login.example.co.uk'.replace('login.', '')], ['http://x.example.com']]) assert.equal(field(address('login', 'x.example.com', { domains })), 'domains', String(domains));
  for (const [k, v] of Object.entries({ upstream: '192.0.2.20:80', methods: ['PUT'], hiddenPaths: ['/x'], special: [{ path: '/up', kind: 'upload', maxBodyMB: 10 }], login: ALL, botCheck: { mode: 'all', ttlH: 24, skip: [] } }))
    assert.equal(field(address('login', 'login.example.com', { [k]: v })), k, k);
});

test('login addresses: at most five, and no two for the same domain', () => {
  const five = list(...[1, 2, 3, 4, 5].map((n) => address(`login-${n}`, `login.e${n}.example.com`)));
  assert.equal(five.length, 5);
  assert.equal(field(address('more', 'login.e6.example.com'), five), 'kind');
  const one = list(address('login', 'login.example.com'));
  assert.equal(field(address('b', 'sso.example.com'), one), 'domains');
  assert.equal(field(address('b', 'login.apps.example.com'), one), 'domains');
  assert.equal(field(address('b', 'login.example.org'), one), null);
});

test('forms: a protected site and a login address come through unchanged; new addresses get a free id', () => {
  const same = (raw: unknown, back: (d: ReturnType<typeof toDraft>) => unknown) => {
    const a = checkSite(raw);
    const b = checkSite(back(toDraft(a)));
    assert.deepEqual({ ...b, updated: null, updatedBy: null }, { ...a, updated: null, updatedBy: null });
  };
  same(app('a', 'a.example.com', { login: { mode: 'all', free: ['/feed.xml'] } }), toSite);
  same(app('a', 'a.example.com', { login: { mode: 'paths', paths: ['/admin', '/api/x'] } }), toSite);
  same(address('login', 'login.example.com', { lanOnly: true }), toLoginSite);
  assert.equal(newLoginDraft([]).id, 'login');
  assert.equal(newLoginDraft(['login', 'login-2']).id, 'login-3');
  assert.equal(fieldStep('login'), 'login');
  assert.equal(fieldStep('kind'), 'basics');
  assert.notEqual(primaryDomain(list(address('login', 'login.example.com'), app('a', 'a.example.com'))), 'login.example.com');
});

test('sites.json as the agent writes it: the login address with its placeholder target is read, nothing else passes', () => {
  const stored = agentRules.storedSites(list(address('login', 'login.example.com'), app('a', 'a.example.com')));
  assert.equal(stored[0].upstream, 'cordon-login:9091');
  const read = checkSites({ version: 1, sites: stored }).sites;
  assert.deepEqual(read.map((s) => [s.id, s.kind ?? null, s.upstream]), [['login', 'login', ''], ['a', null, app('a', 'a.example.com').upstream]]);
  for (const upstream of ['cordon-login:9092', 'cordon-login', 'CORDON-LOGIN:9091', ' cordon-login:9091', ['cordon-login:9091']])
    assert.equal(field(address('login', 'login.example.com', { upstream })), 'upstream', String(upstream));
});

test('the control agent decides the same: field, message and clean copy', () => {
  const same = (raw: Record<string, unknown>, others: Site[] = []) => {
    const r = validateSite(raw, others);
    let a: unknown;
    try { a = { site: agentRules.checkSite(raw, others, {}) }; } catch (e) { const x = e as { field?: string; message: string }; a = { field: x.field, message: x.message }; }
    assert.deepEqual(a, r.ok ? { site: r.site } : { field: r.field, message: r.message }, JSON.stringify(raw).slice(0, 300));
  };
  const one = list(address('login', 'login.example.com'));
  for (const x of [{}, { domains: ['example.com'] }, { domains: ['sso.example.com'] }, { domains: ['a.duckdns.org'] }, { upstream: 'x:1' }, { upstream: 'cordon-login:9091' }, { methods: ['PUT'] }, { special: [1] }, { login: ALL }, { kind: 'x' }, { botCheck: { mode: 'all' } }, { ingest: {} }, { lanOnly: true }]) {
    same(address('login', 'login.example.com', x));
    same(address('b', 'login.example.org', x), one);
  }
  for (const login of [null, {}, ALL, { mode: 'all' }, { mode: 'all', free: ['/a', '/a'] }, { mode: 'all', free: ['/'] }, { mode: 'all', free: ['/a/'] }, { mode: 'all', free: ['/a/*'] }, { mode: 'all', paths: [] }, { mode: 'paths' }, { mode: 'paths', paths: ['/A/b.c'] }, { mode: 'paths', paths: ['//x'] }, { mode: 'paths', paths: ['/a/../b'] }])
    same(app('a', 'a.example.com', { login }));
});

// ── saving ──

function mk(sites: unknown[], login: { status?: number; on?: boolean; wanted?: boolean } = { on: true }) {
  const calls: { m: string; p: string; body: any }[] = [];
  const agent: AgentFn = async (m, p, body) => {
    calls.push({ m, p, body });
    if (m === 'GET' && p === '/sites') return { ok: true, status: 200, data: { managed: true, sites: list(...sites), state: {}, error: null, sync: null } };
    if (p === '/login') return login.status ? { ok: false, status: login.status, data: { error: 'not found' } } : { ok: true, status: 200, data: { on: login.on === true, wanted: login.wanted ?? login.on === true, people: [] } };
    return { ok: true, status: 200, data: { ok: true, changed: true, state: { rendered: true }, site: (body as any)?.site } };
  };
  const deps: SitesDeps = { agent, t: en, passwordOk: () => true, stillHas: () => true, audit: () => {}, requireActiveAdmin: () => {} };
  const run = (b: Record<string, unknown>) => runSitesAction({ password: 'x', ...b }, { id: 1, email: 'a@example.com' }, deps);
  return { run, posts: () => calls.filter((c) => c.m === 'POST') };
}
const LOGIN = address('login', 'login.example.com');

test('protecting a site: needs an address for every domain and the running service', async () => {
  const site = app('a', 'a.example.com', { login: ALL });
  const open = app('a', 'a.example.com');
  const save = (d: ReturnType<typeof mk>, s: unknown = site) => d.run({ action: 'save', site: s, isNew: false });

  const good = mk([LOGIN, open]);
  assert.equal((await save(good)).status, 200);
  assert.deepEqual(good.posts()[0].body.site.login, ALL);

  for (const [d, status] of [[mk([open]), 422], [mk([{ ...LOGIN, enabled: false }, open]), 422], [mk([LOGIN, open], { on: false }), 409], [mk([LOGIN, open], { on: false, wanted: true }), 409],
    [mk([LOGIN, open], { on: true, wanted: false }), 409], [mk([LOGIN, open], { status: 404 }), 409]] as const) {
    const r = await save(d);
    assert.equal(r.status, status, JSON.stringify(r.json));
    assert.equal(r.json.field, 'login');
    assert.equal(d.posts().length, 0, 'nothing sent');
  }
  // protected before: other changes stay possible while the service is off
  assert.equal((await save(mk([LOGIN, site], { on: false }), { ...site, maxBodyMB: 5 })).status, 200);
  // and a site without sign-in never asks for the service
  assert.equal((await save(mk([open], { status: 500 }), { ...open, maxBodyMB: 5 })).status, 200);
});

test('a login address that sites need stays: no delete, no switch off, no other domain, no change of kind', async () => {
  const site = app('a', 'a.example.com', { login: ALL });
  const sites = [LOGIN, site];
  for (const b of [{ action: 'delete', id: 'login' }, { action: 'save', isNew: false, site: { ...LOGIN, enabled: false } }, { action: 'save', isNew: false, site: { ...LOGIN, domains: ['login.example.org'] } }]) {
    const d = mk(sites);
    const r = await d.run(b);
    assert.ok(r.status === 409 || r.status === 422, `${JSON.stringify(b)}: ${r.status}`);
    assert.match(String(r.json.error), /a\.example\.com/);
    assert.equal(d.posts().length, 0);
  }
  const kind = mk([LOGIN]);
  assert.equal((await kind.run({ action: 'save', isNew: false, site: app('login', 'login.example.com') })).json.field, 'kind');
  assert.equal(kind.posts().length, 0);
  const free = mk([LOGIN, app('a', 'a.example.com')]);
  assert.equal((await free.run({ action: 'delete', id: 'login' })).status, 200);
  assert.deepEqual(uncoveredSites(list(app('a', 'a.example.com', { login: ALL }))), [{ site: 'a', host: 'a.example.com' }]);
});

test('a login address goes to the agent without the fields of an application', async () => {
  const d = mk([]);
  assert.equal((await d.run({ action: 'save', isNew: true, site: LOGIN })).status, 200);
  const sent = d.posts()[0].body.site;
  assert.equal(sent.kind, 'login');
  for (const k of ['upstream', 'methods', 'hiddenPaths', 'special', 'ingest', 'botCheck', 'login']) assert.ok(!(k in sent), k);
});
