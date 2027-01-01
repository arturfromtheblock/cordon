// Known vulnerabilities as the person sees them: the finished texts of the pages (lib/vulns-view.ts) and the notification
// (lib/notify/vuln-rule.ts) – once per vulnerability and app, again when it becomes exploited, silent when fixed.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { SCHEMA } from '../lib/db.ts';
import { migrate } from '../lib/schema.ts';
import { makeT } from '../lib/i18n/index.ts';
import { seedDemoVulns } from '../lib/demo-vulns.ts';
import { demoSites } from '../lib/demo-data.ts';
import { buildMessage } from '../lib/notify/message.ts';
import { DEFAULT_THRESHOLDS, type Channel } from '../lib/notify/config.ts';
import { newEngineState, runTick, type TickDeps } from '../lib/notify/engine.ts';
import { bundleVulnerabilities, packageLines, vulnFindings } from '../lib/notify/vuln-rule.ts';
import { applyFindings } from '../lib/notify/state.ts';
import { NODE_PACKAGE, SELF_APP, type AppSoftware, type Finding } from '../lib/vulns.ts';
import { readApps, readKev, readState, saveFindings, saveInventory, type CheckState } from '../lib/vulns-store.ts';
import { softwareView } from '../lib/vulns-view.ts';

const NOW = Date.UTC(2026, 11, 28, 9), MIN = 60000, HOUR = 60 * MIN, DAY = 24 * HOUR;
const T = makeT('en'), DE = makeT('de');
const freshDb = () => { const d = new DatabaseSync(':memory:'); d.exec(SCHEMA); migrate(d, NOW); return d; };
const app = (o: Partial<AppSoftware> = {}): AppSoftware => ({ app: 'shop:3000', sites: ['shop'], container: 'shop', status: 'ok', reason: null, node: '22.14.0', packages: [{ name: 'next', version: '15.2.2' }], skipped: 0, excluded: 0, partial: false, ...o });
const finding = (id: string, o: Partial<Finding> = {}): Finding => ({ id, cve: null, package: 'next', version: '15.2.2', fixed: '15.2.6', safe: '15.2.6', severity: 'high', exploited: false, summary: '', ...o });
const good: CheckState = { inventoryAt: NOW, okAt: NOW - HOUR, triedAt: NOW - HOUR, error: null, hash: null };
const view = (d: DatabaseSync, s: CheckState = good, kev: number | null = NOW, name = 'shop:3000', t = T) => softwareView(readApps(d).find((a) => a.app === name), s, kev, t, NOW);

// ── pages ──
test('found: grouped, with fix, age and links to osv.dev', () => {
  const d = freshDb();
  saveInventory(d, [app({ skipped: 2 })], NOW - HOUR);
  saveFindings(d, 'shop:3000', [finding('GHSA-1x', { cve: 'CVE-2025-1111', severity: 'critical', exploited: true }), finding('GHSA-2x', { fixed: '15.2.3' }), finding('BIT-node-1', { package: NODE_PACKAGE, version: '22.14.0', fixed: null, severity: 'low' })], NOW - HOUR);
  const v = view(d);
  assert.equal(v.state, 'found');
  assert.equal(v.title, '3 known vulnerabilities');
  assert.match(v.scope!, /Node\.js 22\.14\.0, 1 package · 2 not readable · last check/);
  assert.deepEqual(v.badge && [v.badge.text, v.badge.tone], ['actively exploited', 'bad']);
  assert.deepEqual(v.groups.map((g) => [g.package, g.fix, g.exploited]), [['next', '15.2.6', true], [NODE_PACKAGE, 'no fix yet', false]]);
  assert.deepEqual(v.groups.map((g) => [g.installed, g.fixed, g.fixNote]), [['15.2.2', true, null], ['22.14.0', false, null]]);
  assert.deepEqual(v.groups[0].items.map((i) => i.fix), [null, 'fixed in 15.2.3'], 'only where it differs from the package');
  assert.deepEqual(v.mix.map((m) => m.text), ['1 critical', '1 high', '1 low']);
  assert.deepEqual([v.app, v.clean], [true, false]);
  assert.deepEqual([v.groups[0].items[0].name, v.groups[0].items[0].url], ['CVE-2025-1111', 'https://osv.dev/vulnerability/GHSA-1x']);
  assert.deepEqual(v.notes, []);
});

test('only medium and low ones: listed, but no badge', () => {
  const d = freshDb();
  saveInventory(d, [app()], NOW);
  saveFindings(d, 'shop:3000', [finding('GHSA-1x', { severity: 'medium' })], NOW);
  assert.deepEqual([view(d).state, view(d).badge], ['found', null]);
});

test('"none" only after a comparison that worked; pending, not checkable and failed say so', () => {
  const d = freshDb();
  assert.equal(view(d).state, 'pending');
  saveInventory(d, [app()], NOW);
  assert.equal(view(d).state, 'pending');
  const failed = view(d, { ...good, okAt: null, error: 'source' });
  assert.deepEqual([failed.state, failed.notes.length], ['pending', 1]);
  assert.match(failed.notes[0], /did not answer/);
  saveFindings(d, 'shop:3000', [], NOW - 9 * HOUR);
  assert.equal(view(d).state, 'none');
  const old = view(d, { ...good, error: 'source' });
  assert.match(old.notes[0], /The result is from/);
  assert.match(view(d, { ...good, error: 'agent' }).notes[0], /control agent/);
  assert.match(view(d, good, null).notes.join(), /exploited/, 'list of exploited ones missing');
  assert.match(view(d, good, NOW - 4 * DAY).notes.join(), /out of date/);
  for (const reason of ['not_found', 'not_node', 'unreadable', 'timeout', 'docker'] as const) {
    const e = freshDb();
    saveInventory(e, [app({ status: 'unknown', reason, packages: [] })], NOW);
    for (const t of [T, DE]) {
      const v = view(e, good, NOW, 'shop:3000', t);
      assert.equal(v.state, 'unknown');
      assert.ok(v.notes[0].length > 10 && !v.notes[0].startsWith('vuln.'), reason);
    }
  }
});

test('nothing found is no all-clear after a failed or old check, or when no package was read', () => {
  const at = (now: number, o: Partial<AppSoftware> = {}) => { const d = freshDb(); saveInventory(d, [app(o)], now); saveFindings(d, 'shop:3000', [], now); return d; };
  for (const [d, s, title] of [[at(NOW - HOUR), { ...good, error: 'agent' }, 'Last check failed'], [at(NOW - HOUR), { ...good, triedAt: NOW, error: 'source' }, 'Last check failed'],
    [at(NOW - 13 * HOUR), good, 'Result out of date'], [at(NOW - HOUR, { packages: [], partial: true, skipped: 3 }), good, 'Not checkable']] as const) {
    const v = view(d, s);
    assert.deepEqual([v.state, v.short], ['unknown', title]);
    assert.ok(v.notes.length >= 1 && v.scope);
  }
  assert.equal(view(at(NOW - HOUR, { skipped: 2, excluded: 1 })).short, 'none known · 2 not readable');
  assert.match(view(at(NOW - HOUR, { skipped: 2, excluded: 1 })).scope!, /1 not from npm and left out/);
});

test('an app that is gone for a moment still shows what was found, and says so', () => {
  const d = freshDb();
  saveInventory(d, [app()], NOW - DAY);
  saveFindings(d, 'shop:3000', [finding('GHSA-1x')], NOW - DAY);
  saveInventory(d, [app({ status: 'unknown', reason: 'not_found', packages: [] })], NOW);
  const v = view(d);
  assert.deepEqual([v.state, v.notes.length], ['found', 2]);
});

test('demo: every state on the pages, seeding again changes nothing, targets belong to demo sites', () => {
  const d = freshDb();
  seedDemoVulns(d, NOW);
  const first = JSON.stringify(readApps(d).map((a) => a.findings));
  seedDemoVulns(d, NOW);
  assert.equal(JSON.stringify(readApps(d).map((a) => a.findings)), first);
  const states = Object.fromEntries(readApps(d).map((a) => [a.app, softwareView(a, readState(d), readKev(d)!.at, T, NOW)]));
  assert.deepEqual(Object.fromEntries(Object.entries(states).map(([k, v]) => [k, v.state])), { 'app:3000': 'found', 'shop:8080': 'none', 'api:8000': 'found', [SELF_APP]: 'none' });
  assert.equal(states['app:3000'].counts.exploited, 2);
  assert.deepEqual([states['api:8000'].counts.total, states['api:8000'].os!.groups.length, states['api:8000'].os!.open!.text], [4, 2, 'perl (3), tar (1), util-linux (1)']);
  const sites = demoSites(NOW) as { id: string; upstream: string }[];
  for (const a of readApps(d)) for (const s of a.sites) assert.ok(JSON.stringify(sites.find((x) => x.id === s)).includes(a.app), `${s} → ${a.app}`);
});

// ── notification ──
const SITES = [{ id: 'shop', enabled: true, domains: ['shop.example.com'] }];
const announce = (d: DatabaseSync, now: number, sites = SITES) => bundleVulnerabilities(applyFindings(d, vulnFindings(d, sites), now));

test('one message per app, once; again when it becomes exploited; silent when fixed; new after a relapse', () => {
  const d = freshDb();
  saveInventory(d, [app(), app({ app: SELF_APP, sites: [] })], NOW);
  saveFindings(d, 'shop:3000', [finding('GHSA-1x', { severity: 'critical' }), finding('GHSA-2x'), finding('GHSA-3x', { severity: 'medium' })], NOW);
  const [a, ...rest] = announce(d, NOW);
  assert.equal(rest.length, 0);
  assert.deepEqual([a.kind, a.finding.subject, a.finding.data.count, a.finding.data.exploited], ['raised', 'shop', 2, 0]);
  const m = buildMessage(T.t, a, NOW);
  assert.equal(m.subject, 'shop.example.com: 2 known vulnerabilities');
  assert.match(m.text, /next 15\.2\.2: 2 vulnerabilities, 1 critical, fixed in 15\.2\.6/);
  assert.equal(m.priority, 'default');
  assert.deepEqual(announce(d, NOW + MIN), []);
  assert.deepEqual(announce(d, NOW + 9 * DAY), [], 'state is in the database: also after a restart');
  saveFindings(d, 'shop:3000', [finding('GHSA-1x', { severity: 'critical' }), finding('GHSA-2x'), finding('GHSA-3x', { severity: 'medium', exploited: true })], NOW + HOUR);
  const [b] = announce(d, NOW + HOUR);
  assert.deepEqual([b.finding.data.count, b.finding.data.exploited], [1, 1]);
  assert.match(buildMessage(T.t, b, NOW).subject, /actively exploited/);
  assert.equal(buildMessage(T.t, b, NOW).priority, 'high');
  saveFindings(d, 'shop:3000', [], NOW + 2 * HOUR);
  assert.deepEqual(announce(d, NOW + 2 * HOUR), []);
  saveFindings(d, 'shop:3000', [finding('GHSA-2x')], NOW + 3 * HOUR);
  assert.equal(announce(d, NOW + 3 * HOUR).length, 1);
});

test('one container behind several sites and ports: one message that names them all; gone ones leave no row', () => {
  const d = freshDb(), sites = [...SITES, { id: 'admin', enabled: true, domains: ['admin.example.com'] }, { id: 'off', enabled: false, domains: ['off.example.com'] }];
  const two = (o: Partial<AppSoftware> = {}) => [app(o), app({ app: 'shop:4000', sites: ['admin', 'off'], ...o })];
  saveInventory(d, two(), NOW);
  for (const a of ['shop:3000', 'shop:4000']) saveFindings(d, a, [finding('GHSA-1x')], NOW);
  const all = announce(d, NOW, sites);
  assert.equal(all.length, 1);
  assert.match(buildMessage(T.t, all[0], NOW).text, /admin\.example\.com, shop\.example\.com/);
  // being replaced: the agent knows no container name for a moment
  saveInventory(d, two({ status: 'unknown', reason: 'not_found', container: null, packages: [] }), NOW + HOUR);
  assert.deepEqual(announce(d, NOW + HOUR, sites), []);
  saveInventory(d, [], NOW + 2 * HOUR);
  assert.deepEqual(announce(d, NOW + 2 * HOUR, sites), []);
  assert.equal((d.prepare("SELECT COUNT(*) AS n FROM alert_state WHERE event = 'app_vulnerability'").get() as { n: number }).n, 0);
});

test('a known one that becomes exploited is announced a second time', () => {
  const d = freshDb();
  saveInventory(d, [app()], NOW);
  saveFindings(d, 'shop:3000', [finding('GHSA-1x')], NOW);
  assert.equal(announce(d, NOW).length, 1);
  saveFindings(d, 'shop:3000', [finding('GHSA-1x', { exploited: true })], NOW + DAY);
  assert.equal(announce(d, NOW + DAY).length, 1);
  assert.deepEqual(announce(d, NOW + 2 * DAY), []);
});

test('an app whose sites are switched off is neither announced nor cleared; a failed check changes nothing', () => {
  const d = freshDb();
  saveInventory(d, [app()], NOW);
  saveFindings(d, 'shop:3000', [finding('GHSA-1x')], NOW);
  const off = [{ ...SITES[0], enabled: false }];
  assert.deepEqual(announce(d, NOW, off), []);
  assert.equal(announce(d, NOW).length, 1);
  announce(d, NOW + MIN, off);
  assert.deepEqual(announce(d, NOW + 2 * MIN), []);
  saveInventory(d, [app({ status: 'unknown', reason: 'docker', packages: [] })], NOW + HOUR);
  announce(d, NOW + HOUR);
  saveInventory(d, [app()], NOW + 2 * HOUR);
  assert.deepEqual(announce(d, NOW + 2 * HOUR), []);
});

test('the dashboard itself has its own wording; foreign values never get into the list', () => {
  const d = freshDb();
  saveInventory(d, [app({ app: SELF_APP, sites: [], packages: [] })], NOW);
  saveFindings(d, SELF_APP, [finding('BIT-node-1', { package: NODE_PACKAGE, version: '22.14.0', fixed: null })], NOW);
  const m = buildMessage(DE.t, announce(d, NOW, [])[0], NOW);
  assert.match(m.subject, /^Cordon: /);
  assert.match(m.text, /Node\.js 22\.14\.0/);
  assert.equal(m.json.site, null);
  assert.equal(packageLines(T.t, '[{"p":"a b?token=x","v":"1.0.0"},{"p":"a","v":"$(x)"},null]'), '');
  assert.equal(packageLines(T.t, 'x'), '');
  const many = Array.from({ length: 14 }, (_, i) => ({ p: `p${i}`, v: '1.0.0', f: null, e: 0, n: 1, c: 0, x: 0 }));
  assert.equal(packageLines(T.t, JSON.stringify(many)).split('\n').length, 11);
});

test('through the whole tick: queued for the channel that wants it, not for the other, not twice', async () => {
  const d = freshDb();
  saveInventory(d, [app()], NOW);
  saveFindings(d, 'shop:3000', [finding('GHSA-1x'), finding('GHSA-2x')], NOW);
  const ch = (id: string, events: Channel['events']): Channel => ({ id, kind: 'webhook', name: id, enabled: true, lang: 'en', events, quiet: null, webhook: { url: 'https://example.com/h', headerName: null, hasSecret: false } });
  const sent: string[] = [];
  const deps: TickDeps = {
    d, state: newEngineState(), config: () => ({ channels: [ch('yes', ['app_vulnerability']), ch('no', ['target_down'])], thresholds: DEFAULT_THRESHOLDS }), secret: () => null, health: () => null,
    renewals: () => null, certs: () => [], sites: () => SITES, serviceStatus: async () => ({ containers: [{ name: 'cordon-nginx', exists: true, running: true, health: 'healthy' }], error: null }), updateStatus: async () => null,
    readMode: () => ({ mode: 'normal' }), certJobs: async () => [], deliver: async (c, _s, m) => { sent.push(`${c.id}: ${m.subject}`); return { ok: true }; }, keepEventsDays: () => 90, log: () => {}, deadlineMs: 200, clock: () => NOW,
  };
  await runTick(deps, NOW);
  await runTick({ ...deps, state: newEngineState() }, NOW + MIN);
  assert.equal(sent.length, 1, sent.join());
  assert.match(sent[0], /^yes: .*shop\.example\.com: 2 known vulnerabilities/);
});
