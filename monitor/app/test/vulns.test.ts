// Known vulnerabilities: version ranges, CVSS, answers of the agent and of OSV.dev, joining of entries, the network side
// (paging, cache, errors) and the storage. Entries in the fixture are trimmed real ones.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { SCHEMA } from '../lib/db.ts';
import { migrate, SCHEMA_VERSION } from '../lib/schema.ts';
import { cvss3Score } from '../lib/cvss.ts';
import { compareSemver, matchRanges, parseSemver, type RangeEvent } from '../lib/vulns-range.ts';
import { countFindings, findingsFor, groupByPackage, parseEntry, parseKev, parseSoftware, queriesOf, SELF_APP, type AppSoftware, type Entry, type Finding, type Query } from '../lib/vulns.ts';
import { KEV_URL, loadEntries, loadKev, OSV_API, queryAll, safeFetch, type Fetch } from '../lib/vulns-osv.ts';
import { compareDue, fingerprint, inventoryDue, runCheck } from '../lib/vulns-run.ts';
import { cachedEntry, pruneEntries, readApps, readKev, readState, saveFindings, saveInventory, storeEntry, writeKev, writeState } from '../lib/vulns-store.ts';
import type { GetRequest } from '../lib/threat-download.ts';

const FIX = JSON.parse(fs.readFileSync(path.join(import.meta.dirname, 'fixtures', 'osv-entries.json'), 'utf8')) as { entries: { id: string }[]; kev: { vulnerabilities: unknown[] } };
const raw = (id: string) => FIX.entries.find((e) => e.id === id)!;
const entry = (id: string) => parseEntry(id, raw(id))!;
const [RSC, MIDDLEWARE, NODE_DOS, NODE_EOL] = ['GHSA-9qr9-h5gf-34mp', 'GHSA-f82v-jwr5-mffw', 'BIT-node-2025-23166', 'BIT-node-2025-23089'];
const KEV = new Set(parseKev(FIX.kev, 3)!);
const q = (name: string, version: string, ecosystem: Query['ecosystem'] = 'npm'): Query => ({ ecosystem, name, version });
const NOW = Date.UTC(2026, 11, 28, 9), MIN = 60000, HOUR = 60 * MIN, DAY = 24 * HOUR;
const freshDb = () => { const d = new DatabaseSync(':memory:'); d.exec(SCHEMA); migrate(d, NOW); return d; };

// ── versions ──
test('semver order: numbers, pre-releases, build data', () => {
  const order = ['1.0.0-alpha', '1.0.0-alpha.1', '1.0.0-alpha.beta', '1.0.0-beta.2', '1.0.0-beta.11', '1.0.0-rc.1', '1.0.0', '1.0.1', '1.10.0', '2.0.0'];
  const shuffled = [...order].reverse().sort((a, b) => compareSemver(parseSemver(a)!, parseSemver(b)!));
  assert.deepEqual(shuffled, order);
  assert.equal(compareSemver(parseSemver('1.0.0+a')!, parseSemver('1.0.0+b')!), 0);
  for (const v of ['', 'x', '1.2.3.4', '1..2', '^1.0.0', '1.0.0 ', 'latest']) assert.equal(parseSemver(v), null, v);
});

test('matchRanges: branches, borders, "last affected", open end, smallest fix above the version', () => {
  const node: RangeEvent[] = [{ introduced: '0' }, { fixed: '20.19.2' }, { introduced: '21.0.0' }, { fixed: '22.15.1' }, { introduced: '23.0.0' }, { fixed: '24.0.2' }];
  const m = (v: string, ...r: RangeEvent[][]) => { const x = matchRanges(v, r); return x.inside ? x.fixed ?? 'open' : null; };
  assert.equal(m('18.0.0', node), '20.19.2');
  assert.equal(m('20.19.2', node), null);
  assert.equal(m('22.15.0', node), '22.15.1');
  assert.equal(m('22.15.1', node), null);
  assert.equal(m('21.0.0', node), '22.15.1');
  assert.equal(m('24.0.2', node), null);
  assert.equal(m('22.0.0', [...node].reverse()), '22.15.1', 'order of the events does not matter');
  assert.equal(m('2.0.0', [{ introduced: '1.0.0' }]), 'open');
  assert.equal(m('2.0.0', [{ introduced: '1.0.0' }, { last_affected: '2.0.0' }]), 'open');
  assert.equal(m('2.0.1', [{ introduced: '1.0.0' }, { last_affected: '2.0.0' }]), null);
  assert.equal(m('1.5.0', [{ introduced: '1.0.0' }, { fixed: '3.0.0' }], [{ introduced: '1.0.0' }, { fixed: '2.0.0' }]), '2.0.0');
  assert.equal(m('16.0.0-canary.5', [{ introduced: '16.0.0-canary.0' }, { fixed: '16.0.7' }]), '16.0.7');
  assert.equal(m('nonsense', node), null);
  assert.equal(m('1.0.0', [{ introduced: 'git-sha' }]), null);
});

test('CVSS 3 base score as in the specification; other versions and broken vectors give nothing', () => {
  for (const [v, s] of [['CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H', 10], ['CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H', 7.5], ['CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N', 9.1],
    ['CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N', 6.1], ['CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N', 1.8], ['CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N', 0]] as const) assert.equal(cvss3Score(v), s, v);
  for (const v of ['CVSS:4.0/AV:N/AC:L', 'CVSS:3.1/AV:N', 'CVSS:3.1/AV:toString/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', 'AV:N/AC:L/Au:N/C:P/I:P/A:P', '', null, 7]) assert.equal(cvss3Score(v), null, String(v));
});

// ── answers from outside ──
const answer = (over: object = {}) => ({ apps: [{ upstream: 'shop:3000', self: false, sites: ['shop'], container: 'shop', status: 'ok', reason: null, node: '22.14.0', packages: [{ name: 'next', version: '15.2.2' }], skipped: 1, ...over }] });
test('parseSoftware checks the agent’s answer again', () => {
  const [a] = parseSoftware(answer())!;
  assert.deepEqual(a, { app: 'shop:3000', sites: ['shop'], container: 'shop', status: 'ok', reason: null, node: '22.14.0', packages: [{ name: 'next', version: '15.2.2' }], skipped: 1, excluded: 0, partial: false, indirect: [], missing: [], lock: null, os: undefined });
  assert.deepEqual(queriesOf(a), [q('node', '22.14.0', 'Bitnami'), q('next', '15.2.2')]);
  const bad = parseSoftware(answer({ packages: [{ name: '../x', version: '1.0.0' }, { name: 'a', version: '1 OR 1' }, { name: '__proto__', version: '1.0.0' }, null, 'x'], node: '22; rm', container: 'a b', sites: ['ok', 'NOT OK', 7] }))![0];
  assert.deepEqual([bad.packages, bad.node, bad.container, bad.sites], [[], null, null, ['ok']]);
  assert.deepEqual(parseSoftware(answer({ status: 'unknown', reason: 'something new' }))![0].reason, 'unreadable');
  assert.equal(parseSoftware({ apps: [{ self: true, status: 'ok', packages: [] }] })![0].app, SELF_APP);
  for (const v of [null, {}, { apps: {} }, { error: 'not found' }, { apps: [null] }, { apps: [{ status: 'ok' }] }]) assert.equal(parseSoftware(v), null, JSON.stringify(v));
});

test('real entries: severity, aliases and the fix of the installed branch', () => {
  const rsc = entry(RSC);
  assert.equal(rsc.severity, 'critical');
  assert.ok(rsc.aliases.includes('CVE-2025-55182'), 'number taken from the NVD advisory link');
  assert.ok(!rsc.aliases.includes('CVE-2025-71389'), 'related is not the same');
  const f = findingsFor(q('next', '15.2.2'), [rsc, entry(MIDDLEWARE)], KEV);
  assert.deepEqual(f.map((x) => [x.id, x.cve, x.fixed, x.severity, x.exploited]), [
    [RSC, 'CVE-2025-55182', '15.2.6', 'critical', true], [MIDDLEWARE, 'CVE-2025-29927', '15.2.3', 'critical', true]]);
  const [n] = findingsFor(q('node', '22.14.0', 'Bitnami'), [entry(NODE_DOS)], KEV);
  assert.deepEqual([n.package, n.fixed, n.severity, n.exploited, n.cve], ['Node.js', '22.15.1', 'high', false, 'CVE-2025-23166']);
  assert.ok(n.summary.length > 20 && n.summary.length <= 200, 'without a summary the beginning of the details');
  const [old] = findingsFor(q('node', '21.5.0', 'Bitnami'), [entry(NODE_EOL)], KEV);
  assert.deepEqual([old.fixed, old.severity], [null, 'unknown'], 'end of life: no fix');
});

const fake = (id: string, o: Partial<Entry> = {}): Entry => ({ id, aliases: [], severity: 'high', summary: id, withdrawn: false, affected: [], ...o });
test('entries for the same vulnerability become one, also through a third one; withdrawn ones are left out', () => {
  const fixed = (v: string) => [{ ecosystem: 'npm', name: 'x', ranges: [[{ introduced: '0' }, { fixed: v }]] }];
  const one = findingsFor(q('x', '1.0.0'), [fake('CVE-2025-1111', { severity: 'critical' }), fake('GHSA-aaaa-bbbb-cccc', { aliases: ['CVE-2025-1111'], severity: 'medium', affected: fixed('1.2.0') }), fake('BIT-x-1', { aliases: ['CVE-2025-1111'], affected: fixed('9.0.0') })], new Set());
  assert.deepEqual(one.map((f) => [f.id, f.cve, f.severity, f.fixed]), [['GHSA-aaaa-bbbb-cccc', 'CVE-2025-1111', 'critical', '9.0.0']], 'the later fix: the lower one may be incomplete');
  const bridge = findingsFor(q('x', '1.0.0'), [fake('GHSA-aaaa'), fake('GHSA-bbbb'), fake('PYSEC-1', { aliases: ['GHSA-aaaa', 'GHSA-bbbb'] })], new Set());
  assert.equal(bridge.length, 1);
  assert.equal(findingsFor(q('x', '1.0.0'), [fake('GHSA-aaaa', { withdrawn: true })], new Set()).length, 0);
});

test('the version for a whole package is checked against every entry; one that none covers is not named', () => {
  const of = (id: string, ...events: RangeEvent[]) => fake(id, { affected: [{ ecosystem: 'npm', name: 'next', ranges: [events] }] });
  const second = of('GHSA-second', { introduced: '13.4.0' }, { fixed: '14.1.1' });
  const f = findingsFor(q('next', '13.5.5'), [entry(MIDDLEWARE), second], KEV);
  assert.deepEqual(f.map((x) => x.fixed).sort(), ['13.5.9', '14.1.1']);
  const safe = f[0].safe!;
  assert.ok(compareSemver(parseSemver(safe)!, parseSemver('14.2.25')!) >= 0, `14.1.1 still has the middleware entry: ${safe}`);
  const [g] = groupByPackage(f);
  assert.deepEqual([g.fixed, g.open], [safe, 0]);
  const stuck = findingsFor(q('next', '1.0.0'), [of('GHSA-a1', { introduced: '0' }, { fixed: '1.1.0' }, { introduced: '2.0.0' }), of('GHSA-b1', { introduced: '0' }, { fixed: '2.1.0' })], KEV);
  assert.deepEqual([groupByPackage(stuck)[0].fixed, groupByPackage(stuck)[0].open], [null, 0]);
});

test('a follow-up entry that links the first vulnerability stays its own; only npm and Bitnami ranges are kept', () => {
  const nvd = (n: string) => ({ type: 'ADVISORY', url: `https://nvd.nist.gov/vuln/detail/${n}` });
  const e = parseEntry('GHSA-x1', { id: 'GHSA-x1', aliases: ['CVE-2025-2222'], references: [nvd('CVE-2025-2222'), nvd('CVE-2025-1111')],
    affected: [{ package: { ecosystem: 'PyPI', name: 'x' }, ranges: [] }, { package: { ecosystem: 'npm', name: 'x' }, ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '1'.repeat(200) }] }] }] })!;
  assert.deepEqual(e.aliases, ['CVE-2025-2222']);
  assert.deepEqual(e.affected, [{ ecosystem: 'npm', name: 'x', ranges: [[{ introduced: '0' }]] }]);
  assert.deepEqual(parseEntry('GHSA-x1', { id: 'GHSA-x1', references: [nvd('CVE-2025-2222'), nvd('CVE-2025-1111')] })!.aliases, [], 'two links: unclear which');
});

test('parseEntry: malware is critical, CVSS as fallback, foreign text is one plain line, wrong answers are refused', () => {
  assert.equal(parseEntry('MAL-2025-1', { id: 'MAL-2025-1' })!.severity, 'critical');
  assert.equal(parseEntry('GHSA-x1', { id: 'GHSA-x1', severity: [{ type: 'CVSS_V3', score: 'CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H' }] })!.severity, 'high');
  assert.equal(parseEntry('BIT-node-1', { id: 'BIT-node-1', database_specific: { severity: 'Unknown' }, affected: [{ severity: [{ score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N' }] }] })!.severity, 'medium');
  assert.equal(parseEntry('GHSA-x1', { id: 'GHSA-x1', database_specific: { severity: 'constructor' }, severity: [{ type: 'CVSS_V4', score: 'CVSS:4.0/AV:N' }] })!.severity, 'unknown');
  assert.equal(parseEntry('GHSA-x1', { id: 'GHSA-x1', summary: 'a\n\u202eb\u0007  c' })!.summary, 'a b c');
  for (const j of [null, [], 'x', {}, { id: 'GHSA-other' }]) assert.equal(parseEntry('GHSA-x1', j), null);
  assert.equal(parseEntry('../x', { id: '../x' }), null);
});

test('parseKev refuses anything that is not the whole list', () => {
  assert.ok(KEV.has('CVE-2025-29927'));
  assert.equal(parseKev(FIX.kev), null, 'implausibly short');
  assert.equal(parseKev({ vulnerabilities: 'x' }, 0), null);
  assert.deepEqual(parseKev({ vulnerabilities: [{ cveID: 'nope' }, null, { cveID: 'CVE-2025-1234' }] }, 1), ['CVE-2025-1234']);
});

test('groupByPackage: worst package first, the version that closes the whole group, entries without a fix counted', () => {
  const f = (p: string, id: string, fixed: string | null, severity: Finding['severity'], exploited = false): Finding => ({ id, cve: null, package: p, version: '1.0.0', fixed, safe: p === 'b' ? '1.10.0' : fixed, severity, exploited, summary: '' });
  const g = groupByPackage([f('a', 'A-1', '1.2.0', 'critical'), f('b', 'B-1', '1.10.0', 'low', true), f('b', 'B-2', '1.9.0', 'medium'), f('b', 'B-3', null, 'low')]);
  assert.deepEqual(g.map((x) => [x.package, x.fixed, x.open, x.items.length]), [['b', '1.10.0', 1, 3], ['a', '1.2.0', 0, 1]]);
  assert.deepEqual(countFindings([f('a', 'A', null, 'high'), f('a', 'B', null, 'low', true), f('a', 'C', null, 'low')]), { total: 3, exploited: 1, critical: 0, high: 1, notable: 2 });
});

// ── network ──
/** OSV.dev and the KEV list in memory: which entries concern "ecosystem|name|version" */
function osv(hits: Record<string, string[]>, o: { broken?: () => boolean; entries?: Record<string, unknown>; calls?: string[]; kev?: string[]; pageSize?: number } = {}): Fetch {
  return async (url, { body }) => {
    o.calls?.push(url.replace(OSV_API, ''));
    if (o.broken?.()) throw new Error('Connection failed (ECONNREFUSED)');
    if (url === KEV_URL) return { status: 200, json: { vulnerabilities: [...Array.from({ length: 600 }, (_, i) => `CVE-2000-${1000 + i}`), ...(o.kev ?? [])].map((cveID) => ({ cveID })) } };
    if (url === `${OSV_API}/querybatch`) {
      const size = o.pageSize ?? 1000;
      return { status: 200, json: { results: (body as { queries: { package: { name: string; ecosystem: string }; version: string; page_token?: string }[] }).queries.map((x) => {
        const all = hits[`${x.package.ecosystem}|${x.package.name}|${x.version}`] ?? [], from = Number(x.page_token ?? 0);
        if (!all.length) return {};
        return { vulns: all.slice(from, from + size).map((id) => ({ id, modified: 'm1' })), ...(from + size < all.length ? { next_page_token: String(from + size) } : {}) };
      }) } };
    }
    const id = decodeURIComponent(url.slice(`${OSV_API}/vulns/`.length));
    const e = o.entries?.[id] ?? FIX.entries.find((x) => x.id === id);
    return e ? { status: 200, json: e } : { status: 404, json: null };
  };
}

test('queryAll follows pages per query and refuses incomplete answers', async () => {
  const refs = await queryAll(osv({ 'npm|a|1.0.0': ['GHSA-1x', 'GHSA-2x', 'GHSA-3x'], 'npm|c|1.0.0': ['GHSA-4x'] }, { pageSize: 1 }), [q('a', '1.0.0'), q('b', '1.0.0'), q('c', '1.0.0')]);
  assert.deepEqual(refs.map((r) => r.map((x) => x.id)), [['GHSA-1x', 'GHSA-2x', 'GHSA-3x'], [], ['GHSA-4x']]);
  const say = (json: unknown, status = 200): Fetch => async () => ({ status, json });
  for (const f of [say({ results: [] }), say({}), say(null, 503), say({ results: [null] }), say({ results: [{ vulns: 'x' }] }), say({ results: [{ vulns: [{ id: '../../etc' }] }] }), say({ results: [{ next_page_token: 'again' }] })]) {
    await assert.rejects(queryAll(f, [q('a', '1.0.0')]), /unexpected answer/);
  }
  assert.deepEqual(await queryAll(say(null, 500), []), [], 'nothing to ask, nothing sent');
});

test('only names and versions are sent', async () => {
  const bodies: unknown[] = [];
  const net = osv({});
  await queryAll((u, o) => { bodies.push(o.body); return net(u, o); }, [q('next', '15.2.2'), q('node', '22.14.0', 'Bitnami')]);
  assert.deepEqual(bodies, [{ queries: [{ package: { name: 'next', ecosystem: 'npm' }, version: '15.2.2' }, { package: { name: 'node', ecosystem: 'Bitnami' }, version: '22.14.0' }] }]);
});

test('loadEntries: cached ones are not asked for, new ones are stored at once, one failure fails the whole', async () => {
  const calls: string[] = [], stored: string[] = [];
  const refs = [{ id: RSC, modified: 'm1' }, { id: MIDDLEWARE, modified: 'm1' }, { id: RSC, modified: 'm1' }, { id: 'GHSA-gone', modified: 'm1' }];
  const got = await loadEntries(osv({}, { calls }), refs, (r) => (r.id === RSC ? entry(RSC) : null), (_, e) => stored.push(e.id));
  assert.deepEqual([...got.keys()].sort(), [RSC, MIDDLEWARE, 'GHSA-gone'].sort());
  assert.equal(got.get('GHSA-gone')!.severity, 'unknown');
  assert.deepEqual(calls.sort(), [`/vulns/${MIDDLEWARE}`, '/vulns/GHSA-gone'].sort());
  assert.deepEqual(stored, [MIDDLEWARE]);
  await assert.rejects(loadEntries(async () => ({ status: 503, json: null }), refs, () => null, () => {}), /unexpected answer/);
  await assert.rejects(loadKev(async () => ({ status: 200, json: {} })), /KEV/);
});

test('safeFetch: public addresses only, fixed limits, POST body as JSON', async () => {
  const seen: Parameters<GetRequest>[0][] = [];
  const get: GetRequest = async (r) => { seen.push(r); return { status: 200, header: () => null, text: async () => '{"a":1}', discard: () => {} }; };
  const pub = async () => [{ address: '34.8.8.8', family: 4 }];
  assert.deepEqual(await safeFetch({ get, lookup: pub, internalCidrs: [] })(`${OSV_API}/querybatch`, { body: { q: 1 }, maxBytes: 5 }), { status: 200, json: { a: 1 } });
  assert.deepEqual([seen[0].address, seen[0].body, seen[0].maxBytes, seen[0].headers['Content-Type']], ['34.8.8.8', '{"q":1}', 5, 'application/json']);
  await assert.rejects(safeFetch({ get, lookup: async () => [{ address: '10.0.0.5', family: 4 }], internalCidrs: [] })(`${OSV_API}/x`, { maxBytes: 5 }), /private/);
  await assert.rejects(safeFetch({ get, lookup: pub, internalCidrs: [] })('http://api.osv.dev/v1/x', { maxBytes: 5 }));
  const redirect: GetRequest = async () => ({ status: 302, header: () => 'https://evil.example/', text: async () => '{}', discard: () => {} });
  assert.deepEqual(await safeFetch({ get: redirect, lookup: pub, internalCidrs: [] })(`${OSV_API}/x`, { maxBytes: 5 }), { status: 302, json: null }, 'redirects are not followed');
});

// ── storage ──
const app = (o: Partial<AppSoftware> = {}): AppSoftware => ({ app: 'shop:3000', sites: ['shop'], container: 'shop', status: 'ok', reason: null, node: null, packages: [{ name: 'next', version: '15.2.2' }], skipped: 0, excluded: 0, partial: false, ...o });
const finding = (id: string, o: Partial<Finding> = {}): Finding => ({ id, cve: null, package: 'next', version: '15.2.2', fixed: '15.2.6', safe: '15.2.6', severity: 'high', exploited: false, summary: '', ...o });

test('schema step: safe to run again, channels hear about the new event once, v1.1.2 can go on with the database', () => {
  const d = new DatabaseSync(':memory:');
  d.exec(SCHEMA);
  migrate(d, NOW);
  d.exec('PRAGMA user_version = 12');
  d.prepare('INSERT INTO settings(key, value) VALUES (?, ?)').run('notify_channels', JSON.stringify([{ id: 'a', events: ['service_down'] }, { id: 'b', events: ['update_available'] }, { id: 'c', events: ['attack_spike'] }, { id: 'd' }, null]));
  saveInventory(d, [app()], NOW);
  saveFindings(d, 'shop:3000', [finding('GHSA-1x')], NOW);
  assert.equal(migrate(d), SCHEMA_VERSION);
  const ch = JSON.parse((d.prepare("SELECT value FROM settings WHERE key = 'notify_channels'").get() as { value: string }).value);
  assert.deepEqual(ch.map((c: { events?: string[] } | null) => c?.events?.includes('app_vulnerability') ?? null), [true, true, false, null, null]);
  assert.equal(readApps(d)[0].findings.length, 1, 'data kept');
  d.exec('PRAGMA user_version = 12');
  migrate(d);
  const again = JSON.parse((d.prepare("SELECT value FROM settings WHERE key = 'notify_channels'").get() as { value: string }).value);
  assert.equal(again[0].events.filter((e: string) => e === 'app_vulnerability').length, 1);
});

test('findings keep the time they were first seen; what is fixed disappears', () => {
  const d = freshDb();
  saveInventory(d, [app()], NOW);
  assert.equal(readApps(d)[0].checkedAt, null);
  saveFindings(d, 'shop:3000', [finding('GHSA-1x'), finding('GHSA-2x', { exploited: true, severity: 'low' })], NOW);
  saveFindings(d, 'shop:3000', [finding('GHSA-1x', { fixed: null }), finding('GHSA-3x', { severity: 'critical' })], NOW + DAY);
  const [a] = readApps(d);
  assert.deepEqual(a.findings.map((f) => [f.id, f.firstSeen, f.fixed]), [['GHSA-3x', NOW + DAY, '15.2.6'], ['GHSA-1x', NOW, null]]);
  assert.equal(a.checkedAt, NOW + DAY);
});

test('saveInventory: gone targets are dropped; an app missing for a moment keeps its findings for 7 days', () => {
  const d = freshDb();
  saveInventory(d, [app(), app({ app: 'old:80' })], NOW);
  for (const a of ['shop:3000', 'old:80']) saveFindings(d, a, [finding('GHSA-1x')], NOW);
  const missing = app({ status: 'unknown', reason: 'not_found', packages: [] });
  saveInventory(d, [missing], NOW + DAY);
  assert.deepEqual(readApps(d).map((a) => [a.app, a.status, a.reason, a.findings.length, a.checkedAt]), [['shop:3000', 'unknown', 'not_found', 1, NOW]]);
  saveInventory(d, [missing], NOW + 8 * DAY);
  assert.deepEqual([readApps(d)[0].findings.length, readApps(d)[0].checkedAt], [0, null]);
  saveFindings(d, 'shop:3000', [finding('GHSA-1x')], NOW);
  saveInventory(d, [app({ status: 'unknown', reason: 'not_node', packages: [] })], NOW);
  assert.equal(readApps(d)[0].findings.length, 0);
  assert.equal((d.prepare('SELECT COUNT(*) AS n FROM vuln_findings').get() as { n: number }).n, 0);
});

test('entries are reused only while their change date is the same and dropped after 30 days without use', () => {
  const d = freshDb();
  storeEntry(d, entry(RSC), 'm1', NOW);
  storeEntry(d, entry(MIDDLEWARE), 'm1', NOW);
  assert.deepEqual(cachedEntry(d, RSC, 'm1'), entry(RSC));
  assert.equal(cachedEntry(d, RSC, 'm2'), null);
  pruneEntries(d, [RSC], NOW + 31 * DAY);
  assert.ok(cachedEntry(d, RSC, 'm1'));
  assert.equal(cachedEntry(d, MIDDLEWARE, 'm1'), null);
});

test('state and list of exploited ones survive nonsense in the settings', () => {
  const d = freshDb();
  const empty = { inventoryAt: null, okAt: null, triedAt: null, error: null, hash: null };
  assert.deepEqual(readState(d), empty);
  assert.equal(readKev(d), null);
  for (const v of ['{', '[]', '7', '{"okAt":"x","error":"boom","at":"x","ids":1}']) {
    for (const k of ['vulns:state', 'vulns:kev']) d.prepare('INSERT OR REPLACE INTO settings(key, value) VALUES (?, ?)').run(k, v);
    assert.deepEqual(readState(d), empty, v);
    assert.equal(readKev(d), null, v);
  }
  writeKev(d, NOW, ['CVE-2025-1234']);
  assert.deepEqual(readKev(d), { at: NOW, ids: ['CVE-2025-1234'] });
  writeState(d, { inventoryAt: 1, okAt: 2, triedAt: 3, error: 'source', hash: 'h' });
  assert.deepEqual(readState(d), { inventoryAt: 1, okAt: 2, triedAt: 3, error: 'source', hash: 'h' });
});

// ── a run ──
const HITS = { 'npm|next|15.2.2': [RSC, MIDDLEWARE], 'Bitnami|node|22.14.0': [NODE_DOS] };
test('a run: findings with fix and mark, a second one is idle, an update of the app is compared within the hour', async () => {
  const d = freshDb();
  let apps: AppSoftware[] | null = [app({ node: '22.14.0' }), app({ app: SELF_APP, sites: [], packages: [] })];
  const calls: string[] = [];
  const net = osv(HITS, { calls, kev: ['CVE-2025-55182'] });
  const run = (now: number) => runCheck({ d, software: async () => apps, fetch: net, log: () => {} }, now);
  assert.equal(await run(NOW), 'ok');
  assert.deepEqual(readApps(d).find((a) => a.app === 'shop:3000')!.findings.map((f) => [f.id, f.exploited, f.fixed]), [[RSC, true, '15.2.6'], [MIDDLEWARE, false, '15.2.3'], [NODE_DOS, false, '22.15.1']]);
  assert.equal(readApps(d).find((a) => a.app === SELF_APP)!.checkedAt, NOW, 'nothing installed that could be asked for, but compared');
  assert.equal(await run(NOW + 10 * MIN), 'idle');
  const n = calls.length;
  assert.equal(await run(NOW + HOUR), 'unchanged');
  assert.equal(calls.length, n, 'nothing sent');
  apps = [app({ node: '22.14.0', packages: [{ name: 'next', version: '15.2.6' }] })];
  assert.equal(await run(NOW + 2 * HOUR), 'ok');
  assert.deepEqual(readApps(d).map((a) => a.findings.map((f) => f.id)), [[NODE_DOS]]);
  assert.ok(!calls.slice(n).some((c) => c.startsWith('/vulns/') || c === KEV_URL), 'details from the cache, list of the day kept');
  assert.equal(await run(NOW + 8 * HOUR), 'ok', 'after 6 hours without a change');
});

test('source not reachable: the last result stays, the failure is visible, next try after half an hour', async () => {
  const d = freshDb();
  let down = false;
  const log: string[] = [];
  const net = osv(HITS, { broken: () => down });
  const run = (now: number) => runCheck({ d, software: async () => [app()], fetch: net, log: (l) => log.push(l) }, now);
  await run(NOW);
  down = true;
  assert.equal(await run(NOW + 7 * HOUR), 'source');
  assert.deepEqual([readApps(d)[0].findings.length, readApps(d)[0].checkedAt], [2, NOW]);
  assert.deepEqual([readState(d).error, readState(d).okAt], ['source', NOW]);
  assert.match(log.join(), /Connection failed/);
  assert.equal(await run(NOW + 7 * HOUR + 10 * MIN), 'idle');
  down = false;
  assert.equal(await run(NOW + 7 * HOUR + 30 * MIN), 'ok');
  assert.deepEqual([readState(d).error, readApps(d)[0].checkedAt], [null, NOW + 7 * HOUR + 30 * MIN]);
});

test('what is installed is shown only once it was compared', async () => {
  const d = freshDb();
  let down = false, version = '15.2.6';
  const net = osv(HITS, { broken: () => down });
  const run = (now: number) => runCheck({ d, software: async () => [app({ node: '22.15.1', packages: [{ name: 'next', version }, ...(down ? [{ name: 'b', version: '1.0.0' }] : [])] })], fetch: net, log: () => {} }, now);
  await run(NOW);
  down = true; version = '15.2.2';
  assert.equal(await run(NOW + HOUR), 'source');
  assert.deepEqual([readApps(d)[0].packages, readApps(d)[0].checkedAt], [1, NOW]);
  down = false;
  await run(NOW + 2 * HOUR);
  assert.equal(readApps(d)[0].findings.length, 2);
});

test('one app the source refuses does not stop the others', async () => {
  const d = freshDb();
  const net = osv(HITS);
  const r = await runCheck({ d, software: async () => [app({ app: 'bad:1', packages: [{ name: 'evil', version: '1.0.0' }] }), app()], log: () => {},
    fetch: async (u, o) => (JSON.stringify(o.body ?? '').includes('evil') ? { status: 400, json: null } : net(u, o)) }, NOW);
  assert.equal(r, 'source');
  assert.deepEqual(readApps(d).map((a) => [a.app, a.checkedAt, a.findings.length]), [['bad:1', null, 0], ['shop:3000', NOW, 2]]);
});

test('agent not reachable: nothing changes, next try after 10 minutes; without the list of exploited ones the rest still works', async () => {
  const d = freshDb();
  let apps: AppSoftware[] | null = [app()];
  const net = osv(HITS);
  const run = (now: number) => runCheck({ d, software: async () => apps, log: () => {}, fetch: async (u, o) => (u === KEV_URL ? { status: 500, json: null } : net(u, o)) }, now);
  assert.equal(await run(NOW), 'source');
  assert.equal(readApps(d)[0].findings.length, 2);
  apps = null;
  assert.equal(await run(NOW + HOUR), 'agent');
  assert.equal(readApps(d)[0].findings.length, 2);
  assert.equal(await run(NOW + HOUR + 5 * MIN), 'idle');
  apps = [app()];
  assert.equal(await run(NOW + HOUR + 10 * MIN), 'source', 'the list is still owed');
});

test('due times also after the clock was set back; the fingerprint follows content, not order', () => {
  const s = { inventoryAt: NOW, okAt: NOW, triedAt: NOW, error: null, hash: 'h' };
  assert.equal(inventoryDue(s, NOW + HOUR - 1), false);
  assert.equal(inventoryDue(s, NOW + HOUR), true);
  assert.equal(inventoryDue(s, NOW - DAY), true);
  assert.equal(compareDue(s, 'h', NOW + HOUR), false);
  assert.equal(compareDue(s, 'other', NOW + HOUR), true);
  assert.equal(compareDue({ ...s, error: 'source' }, 'other', NOW + 10 * MIN), false, 'no hammering after a failure');
  const two = [{ name: 'a', version: '1.0.0' }, { name: 'b', version: '1.0.0' }];
  assert.equal(fingerprint([app({ packages: two }), app({ app: 'z:1' })]), fingerprint([app({ app: 'z:1' }), app({ packages: [...two].reverse() })]));
  assert.notEqual(fingerprint([app()]), fingerprint([app({ node: '22.14.0' })]));
  assert.equal(fingerprint([app()]), fingerprint([app(), app({ app: 'x:1', status: 'unknown', reason: 'not_found' })]));
});
