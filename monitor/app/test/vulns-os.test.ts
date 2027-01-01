// Packages of the operating system in the containers: releases and their end, the version order of dpkg and apk, entries of
// the distributions, storage, one run, the page and the message. Run: node --test 'test/*.test.ts'
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { makeT } from '../lib/i18n/index.ts';
import { applyFindings } from '../lib/notify/state.ts';
import { bundleVulnerabilities, packageLines, vulnFindings } from '../lib/notify/vuln-rule.ts';
import { migrate } from '../lib/schema.ts';
import { SCHEMA } from '../lib/db.ts';
import { compareApk, compareDeb, ecosystemOf, isDistro, supportEnded } from '../lib/vulns-distro.ts';
import type { Fetch } from '../lib/vulns-osv.ts';
import { runCheck } from '../lib/vulns-run.ts';
import { readApps, readState, saveFindings, saveInventory, saveOsFindings, type CheckState } from '../lib/vulns-store.ts';
import { softwareView } from '../lib/vulns-view.ts';
import { findingsFor, osQueriesOf, parseEntry, parseSoftware, type AppSoftware, type Entry, type Finding, type OsSoftware, type Query } from '../lib/vulns.ts';

const NOW = Date.UTC(2027, 0, 1, 9), HOUR = 3600000, DAY = 24 * HOUR;
const T = makeT('en'), DE = makeT('de');
const freshDb = () => { const d = new DatabaseSync(':memory:'); d.exec(SCHEMA); migrate(d, NOW); return d; };

test('database per release; rolling and foreign ones have none', () => {
  for (const [id, v, e] of [['alpine', '3.23.8', 'Alpine:v3.23'], ['debian', '12', 'Debian:12'], ['debian', '12.9', 'Debian:12'], ['ubuntu', '24.04', 'Ubuntu:24.04:LTS'], ['ubuntu', '25.04', 'Ubuntu:25.04'], ['ubuntu', '26.10', 'Ubuntu:26.10']] as const) {
    assert.equal(ecosystemOf(id, v), e);
    assert.ok(isDistro(e));
  }
  for (const [id, v] of [['alpine', '3.24.0_alpha20260101'], ['debian', null], ['fedora', '43'], ['ubuntu', '24'], ['alpine', 'edge'], ['constructor', '1']] as const) assert.equal(ecosystemOf(id, v), null, `${id} ${v}`);
  for (const e of ['Ubuntu:Pro:22.04:LTS', 'Ubuntu:22.04:LTS:FIPS', 'Ubuntu:24.04:LTS:for:NVIDIA:BlueField', 'Debian', 'npm', 'Alpine', 7]) assert.equal(isDistro(e), false, String(e));
});

test('releases without security updates', () => {
  const over = (id: string, v: string, now = NOW) => supportEnded(id, v, now);
  assert.deepEqual([['alpine', '3.19.1'], ['alpine', '3.20.3'], ['alpine', '2.7'], ['debian', '10'], ['debian', '11'], ['ubuntu', '20.04'], ['ubuntu', '25.10'], ['ubuntu', '23.10']].map(([i, v]) => over(i, v)), Array(8).fill(true));
  assert.deepEqual([['alpine', '3.22.1'], ['alpine', '3.24.4'], ['alpine', '3.30.0'], ['debian', '12'], ['debian', '13'], ['debian', '14'], ['ubuntu', '22.04'], ['ubuntu', '24.04'], ['ubuntu', '26.10'], ['ubuntu', '28.04'], ['fedora', '20']].map(([i, v]) => over(i, v)), Array(11).fill(false));
  assert.ok(over('ubuntu', '26.10', Date.UTC(2027, 8, 1)) && over('ubuntu', '27.04', Date.UTC(2028, 2, 2)) && !over('debian', '12', Date.UTC(2028, 5, 30, 12)) && over('debian', '12', Date.UTC(2028, 6, 1)));
});

/** ascending; equal ones are checked below. Compared with dpkg --compare-versions and apk version -t */
const DEB = ['0.9-1', '1.0~~', '1.0~rc1', '1.0', '1.0-1~deb12u1', '1.0-1', '1.0-1+b1', '1.0-1+deb12u2', '1.0-1+deb12u10', '1.0-2', '1.0a', '1.0+b1', '1.0.1', '1.10', '1:0.1'];
const APK = ['1.0_alpha', '1.0_alpha2', '1.0_rc1', '1.0', '1.0_git20200101', '1.0_p1', '1.0a', '1.0.05', '1.0.5', '1.0.10', '1.2.5-r3', '1.2.5-r10', '1.10', '3.0', '12.0'];
test('version order of dpkg and apk', () => {
  for (const [list, cmp] of [[DEB, compareDeb], [APK, compareApk]] as const) for (let i = 0; i < list.length; i++) for (let j = 0; j < list.length; j++) assert.equal(Math.sign(cmp(list[i], list[j])), Math.sign(i - j), `${list[i]} ${list[j]}`);
  for (const [a, b] of [['1.0', '1.00'], ['1.0', '0:1.0'], ['1.0', '1.0-0'], ['01.0', '1.0']]) assert.equal(compareDeb(a, b), 0, `${a} ${b}`);
});

// ── entries ──
const entry = (id: string, o: { pkg?: string; eco?: string; fixed?: string | null; upstream?: unknown; severity?: unknown; specific?: object; more?: object[] } = {}) => ({
  id, upstream: o.upstream ?? [id.replace(/^[A-Z]+-(?=CVE)/, '')], details: 'Text', severity: o.severity ?? [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' }],
  affected: [{ package: { ecosystem: o.eco ?? 'Debian:12', name: o.pkg ?? 'openssl' }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, ...(o.fixed === null ? [] : [{ fixed: o.fixed ?? '3.0.20-1' }])] }], ecosystem_specific: o.specific }, ...(o.more ?? [])],
});
const q = (version = '3.0.18-1~deb12u2', name = 'openssl', ecosystem: Query['ecosystem'] = 'Debian:12'): Query => ({ ecosystem, name, version });
const of = (query: Query, ...list: ReturnType<typeof entry>[]) => findingsFor(query, list.map((e) => parseEntry(e.id, e)!), new Set(['CVE-2026-0009']));

test('entries of a distribution: CVE, fix in its own order, notices joined, no danger left out', () => {
  const [a, b] = of(q(), entry('DEBIAN-CVE-2026-0001', { fixed: '3.0.9-1' }), entry('DEBIAN-CVE-2026-0002', { fixed: '3.0.20-1~deb12u2' }));
  assert.deepEqual([a.cve, a.severity, a.summary, a.fixed], ['CVE-2026-0001', 'critical', 'Text', null], '3.0.9 is older than 3.0.18');
  assert.deepEqual([b.fixed, b.safe, b.package], ['3.0.20-1~deb12u2', '3.0.20-1~deb12u2', 'openssl']);
  // a notice covers many vulnerabilities: it must not join them into one
  const notice = entry('DSA-6000-1', { upstream: ['CVE-2026-0001', 'CVE-2026-0002'] });
  assert.deepEqual(of(q(), entry('DEBIAN-CVE-2026-0001'), entry('DEBIAN-CVE-2026-0002'), notice).map((f) => f.cve), ['CVE-2026-0001', 'CVE-2026-0002']);
  assert.deepEqual(of(q(), entry('DSA-6001-1', { upstream: [] })).map((f) => f.id), ['DSA-6001-1'], 'one without a number stays');
  assert.deepEqual(of(q(), entry('DEBIAN-CVE-2026-0003', { specific: { urgency: 'unimportant' } })), []);
  assert.equal(of(q(), entry('DEBIAN-CVE-2026-0009', { fixed: null }))[0].exploited, true);
});

test('Ubuntu: its own rating; fixes with a subscription are none', () => {
  const pro = { package: { ecosystem: 'Ubuntu:Pro:22.04:LTS', name: 'openssl' }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '3.0.2-9' }] }] };
  const cvss = { type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' };
  const uq = q('3.0.2-1', 'openssl', 'Ubuntu:22.04:LTS');
  const rate = (score: string) => of(uq, entry('UBUNTU-CVE-2026-0001', { eco: 'Ubuntu:22.04:LTS', fixed: null, severity: [cvss, { type: 'Ubuntu', score }], more: [pro] }))[0];
  assert.deepEqual([rate('medium').severity, rate('negligible').severity, rate('untriaged').severity, rate('medium').fixed], ['medium', 'low', 'unknown', null]);
});

test('the agent’s answer: a system without a release or a usable list is not compared; no answer is not "none"', () => {
  const os = (v: unknown) => parseSoftware({ apps: [{ upstream: 'a:1', status: 'unknown', reason: 'not_node', ...(v === undefined ? {} : { os: v }) }] })![0].os;
  const good = { id: 'debian', version: '12', name: 'Debian GNU/Linux', state: 'ok', packages: [{ name: 'openssl', version: '3.0.18-1~deb12u2' }, { name: '../x', version: '1' }, { name: 'a', version: '1; x' }, null] };
  assert.equal(os(good)!.packages.length, 1);
  assert.deepEqual(osQueriesOf(os(good)), [q()]);
  assert.equal(os({ ...good, version: null })!.state, 'unsupported');
  assert.equal(os({ ...good, packages: [] })!.state, 'unreadable');
  assert.equal(os({ ...good, name: '<b>' })!.name, 'debian');
  assert.deepEqual([os(null), os(undefined), os('x'), os({ id: 'X Y', state: 'ok' })], [null, undefined, undefined, undefined]);
});

// ── storage and run ──
const system = (o: Partial<OsSoftware> = {}): OsSoftware => ({ id: 'debian', version: '12', name: 'Debian GNU/Linux', state: 'ok', packages: [{ name: 'openssl', version: '3.0.18-1~deb12u2' }], ...o });
const app = (o: Partial<AppSoftware> = {}): AppSoftware => ({ app: 'web:80', sites: ['web'], container: 'web', status: 'unknown', reason: 'not_node', node: null, packages: [], skipped: 0, excluded: 0, partial: false, os: system(), ...o });
const nodeApp = (o: Partial<AppSoftware> = {}) => app({ status: 'ok', reason: null, node: '24.0.0', packages: [{ name: 'next', version: '16.0.0' }], ...o });
const finding = (id: string, o: Partial<Finding> = {}): Finding => ({ id, cve: id.replace('DEBIAN-', ''), package: 'openssl', version: '3.0.18-1~deb12u2', fixed: '3.0.20-1', safe: '3.0.20-1', severity: 'high', exploited: false, summary: '', ...o });
const KEV = { vulnerabilities: Array.from({ length: 600 }, (_, i) => ({ cveID: `CVE-1999-${1000 + i}` })) };

test('a run: systems are compared after the apps, one answer serves every app with the same system', async () => {
  const d = freshDb();
  const calls: string[] = [];
  let down = false;
  const e = entry('DEBIAN-CVE-2026-0001');
  const fetch: Fetch = async (url, { body }) => {
    if (url.endsWith('querybatch')) {
      const qs = (body as { queries: { package: { ecosystem: string } }[] }).queries;
      calls.push(qs[0].package.ecosystem);
      const deb = qs[0].package.ecosystem === 'Debian:12';
      if (deb && down) return { status: 503, json: null };
      return { status: 200, json: { results: qs.map(() => (deb ? { vulns: [{ id: e.id, modified: '1' }] } : {})) } };
    }
    return { status: 200, json: url.includes('/vulns/') ? e : KEV };
  };
  let apps = [nodeApp({ app: 'a:1' }), app({ app: 'b:1' })];
  const run = (now: number) => runCheck({ d, software: async () => apps, fetch, log: () => {} }, now);
  down = true;
  assert.equal(await run(NOW), 'source');
  const row = (k: string) => readApps(d).find((a) => a.app === k)!;
  assert.deepEqual([row('a:1').checkedAt, row('a:1').os!.at, row('b:1').os!.at], [NOW, null, null], 'the app’s own result does not depend on the system');
  down = false; calls.length = 0;
  assert.equal(await run(NOW + HOUR), 'ok');
  assert.deepEqual(calls, ['Bitnami', 'Debian:12']);
  assert.deepEqual([row('a:1').findings.length, row('a:1').osFindings.length, row('b:1').osFindings[0].fixed], [0, 1, '3.0.20-1']);
  // another version in the image is compared at the next look, not after six hours
  apps = [nodeApp({ app: 'a:1' }), app({ app: 'b:1', os: system({ packages: [{ name: 'openssl', version: '3.0.20-1' }] }) })];
  assert.equal(await run(NOW + 2 * HOUR), 'ok');
  assert.equal(readState(d).okAt, NOW + 2 * HOUR);
});

test('stored: no answer keeps the result for a week, no or an unreadable system clears it, gone apps leave nothing', () => {
  const d = freshDb();
  const n = () => { const a = readApps(d)[0]; return [a.os?.state ?? null, a.osFindings.length]; };
  const save = (now = NOW) => { saveInventory(d, [app()], now); saveOsFindings(d, 'web:80', system(), [finding('DEBIAN-CVE-2026-0001')], now); };
  save();
  saveInventory(d, [app({ os: undefined, reason: 'docker' })], NOW + DAY);
  assert.deepEqual(n(), ['ok', 1]);
  save(NOW + DAY);
  assert.equal(readApps(d)[0].osFindings[0].firstSeen, NOW, 'known since the first time');
  saveInventory(d, [app({ os: undefined, reason: 'docker' })], NOW + 9 * DAY);
  assert.deepEqual(n(), [null, 0]);
  save(); saveInventory(d, [app({ os: system({ state: 'unreadable', packages: [] }) })], NOW);
  assert.deepEqual(n(), ['unreadable', 0]);
  save(); saveInventory(d, [app({ os: null })], NOW);
  assert.deepEqual(n(), [null, 0]);
  save(); d.exec('DELETE FROM vuln_apps'); saveInventory(d, [], NOW);
  assert.equal((d.prepare('SELECT count(*) AS n FROM vuln_os').get() as { n: number }).n, 0, 'left behind by an older version');
});

// ── page ──
const good: CheckState = { inventoryAt: NOW, okAt: NOW - HOUR, triedAt: NOW - HOUR, error: null, hash: null };
function show(a: AppSoftware, list: Finding[] | null = [], o: { s?: CheckState; at?: number; t?: typeof T; npm?: Finding[]; on?: boolean } = {}) {
  const d = freshDb(), at = o.at ?? NOW - HOUR;
  saveInventory(d, [a], at);
  if (a.status === 'ok') saveFindings(d, a.app, o.npm ?? [], at, a);
  if (list && a.os) saveOsFindings(d, a.app, a.os, list, at);
  return softwareView(readApps(d)[0], o.s ?? good, NOW, o.t ?? T, NOW, o.on ?? true);
}

test('page: what has a fix counts, the rest is named and folded away', () => {
  const v = show(app(), [finding('DEBIAN-CVE-2026-0001', { severity: 'critical' }), finding('DEBIAN-CVE-2026-0002', { package: 'zlib', severity: 'low' }), ...[3, 4].map((i) => finding(`DEBIAN-CVE-2026-000${i}`, { package: 'perl', fixed: null, safe: null, severity: 'critical' }))]);
  assert.deepEqual([v.state, v.title, v.badge?.text, v.badge?.tone], ['found', '2 known vulnerabilities', '1 vulnerability', 'bad']);
  assert.deepEqual([v.os!.title, v.os!.groups.map((g) => [g.package, g.minor]), v.os!.open], ['System: Debian GNU/Linux 12', [['openssl', false], ['zlib', true]], { title: '2 more without an update so far, not counted', text: 'perl (2)' }]);
  assert.match(v.os!.fix!, /docker build --pull/);
  assert.match(v.notes.join(), /no Node\.js app, so only/);
  const hot = show(app(), [finding('DEBIAN-CVE-2026-0003', { fixed: null, safe: null, exploited: true })]);
  assert.deepEqual([hot.counts.exploited, hot.os!.open, hot.os!.fix], [1, null, null], 'exploited counts also without a fix');
  const many = show(app(), Array.from({ length: 33 }, (_, i) => finding(`DEBIAN-CVE-2026-1${100 + i}`)));
  assert.deepEqual([many.os!.groups[0].items.length, many.os!.groups[0].more, many.counts.total], [20, '… and 13 more entries', 33]);
});

test('page: together with the packages of a Node app', () => {
  const v = show(nodeApp(), [finding('DEBIAN-CVE-2026-0001')], { npm: [finding('GHSA-1x', { package: 'next', version: '16.0.0' })] });
  assert.deepEqual([v.title, v.groups.length, v.os!.groups.length, v.badge!.text], ['2 known vulnerabilities', 1, 1, '2 vulnerabilities']);
  assert.equal(show(nodeApp()).state, 'none');
  assert.equal(show(nodeApp({ os: null })).os, null);
});

test('page: an all-clear only for a system that was compared and still gets updates', () => {
  const state = (...a: Parameters<typeof show>) => { const v = show(...a); return [v.state, v.short]; };
  assert.deepEqual(state(app()), ['none', 'none known']);
  const old = system({ id: 'debian', version: '11' });
  for (const a of [app({ os: old }), nodeApp({ os: old })]) {
    assert.deepEqual(state(a), ['unknown', 'System without security updates']);
    assert.match(show(a).os!.notes[0], /Debian GNU\/Linux 11 no longer gets security updates/);
  }
  assert.deepEqual(state(app({ os: system({ state: 'unsupported', id: 'fedora', packages: [] }) }), null), ['unknown', 'Not checkable']);
  assert.deepEqual(state(app({ os: null }), null), ['unknown', 'Not checkable']);
  assert.deepEqual(state(app(), null), ['pending', 'Not compared yet']);
  assert.deepEqual(state(app(), [], { at: NOW - 13 * HOUR }), ['unknown', 'Result out of date']);
  for (const a of [app(), nodeApp()]) assert.deepEqual(state(a, [], { s: { ...good, triedAt: NOW, error: 'source' } }), ['unknown', 'Last check failed']);
  assert.deepEqual(state(app(), [], { s: { ...good, error: 'agent' } }), ['unknown', 'Last check failed']);
  assert.match(show(nodeApp({ os: system({ state: 'unreadable', packages: [] }) }), null).os!.notes[0], /could not be read/);
  assert.equal(show(app(), [], { on: false }).state, 'off');
  for (const v of [show(app({ os: old }), [finding('DEBIAN-CVE-2026-0001')], { t: DE }), show(app(), [], { t: DE })]) assert.ok(!JSON.stringify(v).includes('vuln.'));
});

// ── message ──
test('message: one line for the system, only with a newer image to get or when exploited; once', () => {
  const d = freshDb();
  const sites = [{ id: 'web', enabled: true, domains: ['web.example.com'] }];
  const announce = (now: number) => bundleVulnerabilities(applyFindings(d, vulnFindings(d, sites), now));
  saveInventory(d, [app()], NOW);
  saveOsFindings(d, 'web:80', system(), [finding('DEBIAN-CVE-2026-0001', { severity: 'critical' }), finding('DEBIAN-CVE-2026-0002', { package: 'zlib' }), finding('DEBIAN-CVE-2026-0003', { fixed: null, severity: 'critical' }), finding('DEBIAN-CVE-2026-0004', { severity: 'medium' })], NOW);
  const [m, ...rest] = announce(NOW);
  assert.equal(rest.length, 0);
  assert.equal(m.finding.data.count, 2);
  assert.equal(packageLines(T.t, m.finding.data.packages), 'Debian GNU/Linux 12, the system in the container: 2 vulnerabilities in 2 packages, 1 critical, fixed in a newer image');
  assert.match(packageLines(DE.t, m.finding.data.packages), /2 Schwachstellen in 2 Paketen, 1 kritisch, behoben/);
  assert.equal(announce(NOW + HOUR).length, 0);
  assert.equal(packageLines(T.t, JSON.stringify([{ os: '<b>x', n: 1, k: 1 }])), '');
});
