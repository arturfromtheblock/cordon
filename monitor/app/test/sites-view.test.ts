// "Getting started" and the site views (lib/sites-view.ts), the WAF engine read (lib/waf-engine.ts) and what the
// sites API hands to the browser (lib/sites-client.ts). Files live in a temp folder (CORDON_CONTROL), dummy data only.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { readFileSync } from 'node:fs';
import type { AgentFn, CertJob } from '../lib/sites-client.ts';
import { makeT } from '../lib/i18n/index.ts';
import { envDefaults, envVpnPrefixes } from '../lib/monitor-settings.ts';

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sites-view-'));
process.env.CORDON_CONTROL = dir;
delete process.env.CORDON_DOMAIN; delete process.env.DOMAIN;
let V: typeof import('../lib/sites-view.ts');
let W: typeof import('../lib/waf-engine.ts');
let C: typeof import('../lib/sites-client.ts');
before(async () => {
  V = await import('../lib/sites-view.ts');
  W = await import('../lib/waf-engine.ts');
  C = await import('../lib/sites-client.ts');
});
after(() => fs.rmSync(dir, { recursive: true, force: true }));

const F = JSON.parse(readFileSync(new URL('./fixtures/site-cases.json', import.meta.url), 'utf8'));
const site = (p: Record<string, unknown> = {}) => ({ ...JSON.parse(JSON.stringify(F.base)), ...p });
const file = path.join(dir, 'sites.json');
const en = makeT('en').t;
const cert = (p: Partial<import('../lib/sites-view.ts').CertView> = {}) => ({ notBefore: 0, notAfter: Date.now() + 86400000 * 50, selfSigned: false, subject: 'x', ...p });

test('readSitesFile: missing → null, broken → [], invalid entries skipped, both shapes', () => {
  fs.rmSync(file, { force: true });
  assert.equal(V.readSitesFile(), null);
  fs.writeFileSync(file, '{not json');
  assert.deepEqual(V.readSitesFile(), []);
  fs.writeFileSync(file, JSON.stringify({ sites: [site({ id: 'main' }), { id: 'Bad id' }] }));
  assert.deepEqual(V.readSitesFile()!.map((s) => s.id), ['main']);
  fs.writeFileSync(file, JSON.stringify([site({ id: 'main' })]));
  assert.equal(V.readSitesFile()!.length, 1);
  // a link is not followed
  fs.rmSync(file); fs.writeFileSync(path.join(dir, 'real.json'), JSON.stringify([site()])); fs.symlinkSync(path.join(dir, 'real.json'), file);
  assert.equal(V.readSitesFile(), null);
  fs.rmSync(file);
});

test('primaryDomain: first enabled site, else CORDON_DOMAIN, else none', () => {
  const a = site({ id: 'a', enabled: false, domains: ['off.example.com'] });
  const b = site({ id: 'b', domains: ['shop.example.com', 'www.example.com'] });
  assert.equal(V.primaryDomain([a, b] as never), 'shop.example.com');
  assert.equal(V.primaryDomain([a] as never), null);
  process.env.CORDON_DOMAIN = 'Edge.Example.com';
  assert.equal(V.primaryDomain([] as never), 'edge.example.com');
  process.env.CORDON_DOMAIN = 'bad domain!';
  assert.equal(V.primaryDomain(null), null);
  delete process.env.CORDON_DOMAIN;
});

test('setupSteps: what counts as done; the engine is never taken as On without data', () => {
  const all = V.setupSteps({ sites: null, cert: null, engine: null, countries: false });
  assert.deepEqual(all, ['site', 'cert', 'wafUnknown', 'countries']);
  assert.deepEqual(V.setupSteps({ sites: [], cert: cert({ selfSigned: true }), engine: 'DetectionOnly', countries: true }), ['site', 'cert', 'waf']);
  assert.deepEqual(V.setupSteps({ sites: [site() as never], cert: cert(), engine: 'On', countries: true }), []);
});

test('stepsFor: only steps the person may do', () => {
  const steps = V.setupSteps({ sites: null, cert: null, engine: 'DetectionOnly', countries: false });
  assert.deepEqual(V.stepsFor(steps, new Set()), []);
  assert.deepEqual(V.stepsFor(steps, new Set(['sites', 'countries'] as const)), ['site', 'countries']);
  assert.deepEqual(V.stepsFor(steps, new Set(['services', 'admin'] as const)), ['cert', 'waf']);
});

test('openSetupSteps reads sites.json and geo.policy from the control folder', () => {
  fs.writeFileSync(file, JSON.stringify([site()]));
  const s = V.openSetupSteps('On');
  assert.ok(!s.includes('site') && s.includes('countries') && s.includes('cert'));
  fs.rmSync(file);
});

const job = (p: Partial<CertJob>): CertJob => ({ id: 'j', site: 'main', domains: ['app.example.com'], staging: false, state: 'ok', started: '2026-01-01T00:00:00Z', finished: '2026-01-01T00:05:00Z', by: null, error: null, log: '', ...p });
test('renewalOf: shared → none; auto with dates; running; failed; domains changed; never requested', () => {
  const own = site({ id: 'main', cert: 'own' }) as never;
  const st = (certRenewal: boolean) => ({ rendered: true, ownCert: true, certRenewal, ingest: null });
  assert.equal(V.renewalOf(site({ cert: 'shared' }) as never, st(true), null, []), null);
  assert.equal(V.renewalOf(own, null, null, []), null);
  const c = cert({ notBefore: 1000 });
  assert.deepEqual(V.renewalOf(own, st(true), c, []), { kind: 'auto', issued: 1000, next: 1000 + V.RENEW_AFTER_MS });
  assert.deepEqual(V.renewalOf(own, st(true), c, [job({ state: 'running', started: '2026-02-01T00:00:00Z' })]), { kind: 'running' });
  assert.deepEqual(V.renewalOf(own, st(false), null, [job({ state: 'ok' }), job({ id: 'k', state: 'failed', started: '2026-02-01T00:00:00Z', finished: '2026-02-01T00:01:00Z' })]),
    { kind: 'failed', at: Date.parse('2026-02-01T00:01:00Z') });
  assert.deepEqual(V.renewalOf(own, st(false), c, [job({ site: 'other', state: 'failed' })]), { kind: 'changed' });
  assert.deepEqual(V.renewalOf(own, st(false), null, []), { kind: 'none' });
});

test('renewalOf: an own certificate with < 21 days left while renewal is on → overdue (the failed cron run is visible)', () => {
  const own = site({ id: 'main', cert: 'own' }) as never;
  const st = (certRenewal: boolean) => ({ rendered: true, ownCert: true, certRenewal, ingest: null });
  const now = Date.parse('2026-06-01T00:00:00Z');
  const day = 86400000;
  const fresh = cert({ notBefore: now - 10 * day, notAfter: now + 80 * day });
  assert.equal(V.renewalOf(own, st(true), fresh, [], now)?.kind, 'auto');
  assert.equal(V.renewalOf(own, st(true), cert({ notBefore: now - 69 * day, notAfter: now + 21 * day }), [], now)?.kind, 'auto');
  const late = cert({ notBefore: now - 70 * day, notAfter: now + 20 * day + 5000 });
  assert.deepEqual(V.renewalOf(own, st(true), late, [], now), { kind: 'overdue', notAfter: now + 20 * day + 5000, days: 20 });
  assert.deepEqual(V.renewalOf(own, st(true), cert({ notAfter: now - day }), [], now), { kind: 'overdue', notAfter: now - day, days: 0 });
  // a running job wins; renewal off (domains changed) keeps its own message
  assert.equal(V.renewalOf(own, st(true), late, [job({ state: 'running', started: '2026-05-31T00:00:00Z' })], now)?.kind, 'running');
  assert.equal(V.renewalOf(own, st(false), late, [], now)?.kind, 'changed');
});

test('wafEngine: value from GET /stack, cached 60 s, unknown on failure (cached shorter), one read at a time', async () => {
  W.resetWafEngine();
  let n = 0;
  let answer: unknown = { current: { MODSEC_RULE_ENGINE: 'DetectionOnly' } };
  const agent: AgentFn = async (m, p) => { n++; assert.equal(m + p, 'GET/stack'); await new Promise((r) => setTimeout(r, 5)); return { ok: true, status: 200, data: answer as Record<string, unknown> }; };
  const [a, b] = await Promise.all([W.wafEngine(agent, 1000), W.wafEngine(agent, 1000)]);
  assert.equal(a, 'DetectionOnly'); assert.equal(b, 'DetectionOnly'); assert.equal(n, 1);
  answer = { current: { MODSEC_RULE_ENGINE: 'On' } };
  assert.equal(await W.wafEngine(agent, 50000), 'DetectionOnly'); assert.equal(n, 1);
  assert.equal(await W.wafEngine(agent, 62000), 'On'); assert.equal(n, 2);
  W.resetWafEngine();
  const down: AgentFn = async () => ({ ok: false, status: 503, data: { error: 'control agent not reachable' } });
  assert.equal(await W.wafEngine(down, 0), null);
  assert.equal(await W.wafEngine(agent, 5000), null); // failure cached 10 s
  assert.equal(await W.wafEngine(agent, 11000), 'On');
  W.resetWafEngine();
  const thrower: AgentFn = async () => { throw new Error('boom'); };
  assert.equal(await W.wafEngine(thrower, 0), null);
  for (const v of [undefined, 'on', 'Off', 1]) assert.equal(W.engineOf({ current: { MODSEC_RULE_ENGINE: v } }), null);
  assert.equal(W.engineOf(null), null);
});

test('publicSitesReport: the raw sync text never reaches the browser, it is logged once', () => {
  const lines: string[] = [];
  const raw = { managed: true, sites: [], state: {}, error: null, sync: "EACCES: permission denied, open '/cordon/control/x'" };
  const a = C.publicSitesReport(raw, en, (l) => lines.push(l));
  const b = C.publicSitesReport(raw, en, (l) => lines.push(l));
  assert.equal(a.sync, en('sites.syncError')); assert.equal(b.sync, en('sites.syncError'));
  assert.equal(lines.length, 1); assert.match(lines[0], /EACCES/);
  assert.equal(C.publicSitesReport({ ...raw, sync: null }, en, (l) => lines.push(l)).sync, null);
});

test('jobViews: time formatted by the given function, errors translated', () => {
  const v = C.jobViews([job({ error: 'A certificate job is already running', finished: null, started: '2026-01-01T00:00:00Z' })], en, (ms) => `t${ms}`);
  assert.equal(v[0].when, `t${Date.parse('2026-01-01T00:00:00Z')}`);
  assert.equal(v[0].error, 'A certificate request is already running.');
});

test('VPN_PREFIXES from env: invalid entries skipped one by one', () => {
  assert.deepEqual(envVpnPrefixes('10.8.0., bad!, fd00:8::, 10.8.0.'), ['10.8.0.', 'fd00:8::']);
  assert.deepEqual(envVpnPrefixes(undefined), []);
  assert.deepEqual(envDefaults({ VPN_PREFIXES: 'x, 10.9.' } as NodeJS.ProcessEnv).vpnPrefixes, ['10.9.']);
  assert.equal(envVpnPrefixes(Array.from({ length: 30 }, (_, i) => `10.${i}.`).join(',')).length, 20);
});

// ── v0.13.0: target health (health.json of the agent) and certificate days on the site card ──
const hEntry = (p: Record<string, unknown> = {}) => ({ state: 'up', fails: 0, since: '2026-11-12T10:00:00.000Z', status: 200, ms: 42, checked: '2026-11-12T12:00:00.000Z', ...p });
const health = (sites: Record<string, unknown>, written = '2026-11-12T12:00:10.000Z') => ({ version: 1, written, sites }) as never;
const NOW = Date.parse('2026-11-12T12:01:00.000Z');

test('siteHealth: up with response time, down with since, unknown from the agent', () => {
  const h = health({ app: hEntry(), shop: hEntry({ state: 'down', fails: 4, since: '2026-11-12T11:50:00.000Z', status: null, ms: null }), api: hEntry({ state: 'unknown', ms: null, status: null }) });
  assert.deepEqual(V.siteHealth(h, 'app', NOW), { state: 'up', ms: 42, since: Date.parse('2026-11-12T10:00:00.000Z') });
  assert.deepEqual(V.siteHealth(h, 'shop', NOW), { state: 'down', ms: null, since: Date.parse('2026-11-12T11:50:00.000Z') });
  assert.deepEqual(V.siteHealth(h, 'api', NOW), { state: 'unknown', ms: null, since: Date.parse('2026-11-12T10:00:00.000Z') });
});

test('siteHealth: no file or no entry → null (not checked yet); a stale file or entry → unknown, never the old state', () => {
  assert.equal(V.siteHealth(null, 'app', NOW), null);
  assert.equal(V.siteHealth(health({ app: hEntry() }), 'other', NOW), null);
  assert.equal(V.siteHealth(health({ app: hEntry() }), '__proto__', NOW), null);
  // health.json written more than 5 minutes ago: the agent has stopped writing it
  const stale = health({ app: hEntry({ state: 'down' }) }, '2026-11-12T11:50:00.000Z');
  assert.deepEqual(V.siteHealth(stale, 'app', NOW), { state: 'unknown', ms: null, since: null });
  assert.deepEqual(V.siteHealth(stale, 'other', NOW), { state: 'unknown', ms: null, since: null });
  // the entry itself is old (site no longer probed)
  assert.deepEqual(V.siteHealth(health({ app: hEntry({ checked: '2026-11-12T11:00:00.000Z' }) }), 'app', NOW), { state: 'unknown', ms: null, since: null });
  // a wrong version or a broken entry says nothing
  assert.deepEqual(V.siteHealth({ version: 2, written: '2026-11-12T12:00:10.000Z', sites: { app: hEntry() } } as never, 'app', NOW), { state: 'unknown', ms: null, since: null });
  assert.deepEqual(V.siteHealth(health({ app: hEntry({ state: 'weird' }) }), 'app', NOW), { state: 'unknown', ms: null, since: null });
});

test('readHealth reads control/health.json without following links; broken → null', () => {
  const hf = path.join(dir, 'health.json');
  fs.rmSync(hf, { force: true });
  assert.equal(V.readHealth(), null);
  fs.writeFileSync(hf, '{nope');
  assert.equal(V.readHealth(), null);
  fs.writeFileSync(hf, JSON.stringify({ version: 1, written: '2026-11-12T12:00:10.000Z', sites: { app: hEntry() } }));
  assert.equal(V.siteHealth(V.readHealth(), 'app', NOW)?.state, 'up');
  fs.rmSync(hf); fs.writeFileSync(path.join(dir, 'h2.json'), '{}'); fs.symlinkSync(path.join(dir, 'h2.json'), hf);
  assert.equal(V.readHealth(), null);
  fs.rmSync(hf);
});

test('cardHealth: health of an enabled site, none for a disabled one; certificate days left (floor, negative when expired)', () => {
  const h = health({ app: hEntry() });
  const day = 86400000;
  assert.deepEqual(V.cardHealth(site({ id: 'app' }) as never, h, NOW + 61 * day + 5000, NOW), { health: { state: 'up', ms: 42, since: Date.parse('2026-11-12T10:00:00.000Z') }, certDaysLeft: 61 });
  assert.deepEqual(V.cardHealth(site({ id: 'app', enabled: false }) as never, h, null, NOW), { health: null, certDaysLeft: null });
  assert.equal(V.cardHealth(site({ id: 'app' }) as never, h, NOW - day / 2, NOW).certDaysLeft, -1);
  assert.equal(V.cardHealth(site({ id: 'app' }) as never, null, NOW + day - 1, NOW).certDaysLeft, 0);
});

test('setupSteps: "notify" is open only when it is known that no channel is switched on', () => {
  const base = { sites: [site() as never], cert: cert(), engine: 'On' as const, countries: true };
  assert.deepEqual(V.setupSteps(base), []);
  assert.deepEqual(V.setupSteps({ ...base, notifyReady: true }), []);
  assert.deepEqual(V.setupSteps({ ...base, notifyReady: false }), ['notify']);
  assert.deepEqual(V.stepsFor(['notify'], new Set(['sites'] as const)), []);
  assert.deepEqual(V.stepsFor(['notify'], new Set(['admin'] as const)), ['notify']);
});

test('readSitesFileStrict tells "no sites" (no file) from "not read" (broken file); readSitesFile stays lenient', () => {
  try { fs.rmSync(file, { force: true }); } catch { /* none */ }
  assert.deepEqual(V.readSitesFileStrict(), []);
  assert.equal(V.readSitesFile(), null);
  fs.writeFileSync(file, '{ broken');
  assert.equal(V.readSitesFileStrict(), null);
  assert.deepEqual(V.readSitesFile(), []);
  fs.writeFileSync(file, '{"sites": 5}');
  assert.equal(V.readSitesFileStrict(), null);
  fs.writeFileSync(file, JSON.stringify({ sites: [] }));
  assert.deepEqual(V.readSitesFileStrict(), []);
  fs.rmSync(file, { force: true });
});

test('set up with the assistant: the certificates of the enabled sites count instead of the main one', () => {
  const base = { sites: [site() as never], cert: cert({ selfSigned: true }), engine: 'On' as const, countries: true };
  assert.deepEqual(V.setupSteps(base), ['cert'], 'an installation from before: unchanged');
  assert.deepEqual(V.setupSteps({ ...base, siteCerts: true }), []);
  assert.deepEqual(V.setupSteps({ ...base, siteCerts: false }), ['siteCert']);
  assert.deepEqual(V.stepsFor(['siteCert'], new Set(['sites'] as const)), ['siteCert']);
  assert.equal(V.siteCertsReady(null), true, 'without a site nothing is missing yet');
  assert.equal(V.siteCertsReady([site({ cert: 'own' }) as never]), false);
  assert.equal(V.siteCertsReady([site({ cert: 'own', enabled: false }) as never]), true);
});

test('sites.json from the agent keeps its login addresses', async () => {
  const { storedSites } = await import('../../control/sites.mjs');
  const { demoSites } = await import('../lib/demo-data.ts');
  const now = Date.now();
  fs.writeFileSync(path.join(dir, 'sites.json'), JSON.stringify({ version: 1, sites: storedSites(demoSites(now)) }));
  for (const read of [V.readSitesFile(), V.readSitesFileStrict()]) {
    assert.deepEqual(read?.map((s) => s.id), demoSites(now).map((s) => s.id));
    assert.equal(read?.find((s) => s.kind === 'login')?.upstream, '');
  }
  const { writeDemoFiles } = await import('../lib/demo.ts');
  const demo = path.join(dir, 'demo');
  writeDemoFiles(demo, now, { temporary: [], permanent: [], manual: [], bips: [] });
  const raw = JSON.parse(fs.readFileSync(path.join(demo, 'control', 'sites.json'), 'utf8')) as { sites: { kind?: string; upstream: string }[] };
  assert.equal(raw.sites.find((s) => s.kind === 'login')?.upstream, 'cordon-login:9091', 'the demo has the stored form');
});

test('the site from .env: shown while no site is managed, only with values nginx serves', () => {
  const rep = (x: object) => ({ managed: false, sites: [], state: {}, error: null, sync: null, ...x }) as never;
  assert.deepEqual(C.fallbackSite(rep({ fallback: { domains: ['app.example.com', 'www.example.com'], upstream: 'app:3000' } }), null), { domains: ['app.example.com', 'www.example.com'], upstream: 'app:3000' });
  assert.equal(C.fallbackSite(rep({ fallback: null }), 'app.example.com'), null);
  assert.equal(C.fallbackSite(rep({ managed: true, fallback: { domains: ['a.example.com'], upstream: 'a:1' } }), null), null);
  // an agent from before v1.2.3 does not tell: the dashboard knows at least the domain
  assert.deepEqual(C.fallbackSite(rep({}), 'app.example.com'), { domains: ['app.example.com'], upstream: null });
  assert.equal(C.fallbackSite(rep({}), null), null);
});
