// Uploaded lockfiles (lib/vulns-upload.ts, lib/software-run.ts): what they add to what the container shows, when they are not
// used, the check that follows at once, storage and the upload itself.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { SCHEMA } from '../lib/db.ts';
import { makeT } from '../lib/i18n/index.ts';
import { migrate, SCHEMA_VERSION } from '../lib/schema.ts';
import { runSoftwareAction, type SoftwareDeps } from '../lib/software-run.ts';
import { KEV_URL } from '../lib/vulns-osv.ts';
import { runCheck } from '../lib/vulns-run.ts';
import { readApps, readKev, readState, saveFindings, saveInventory, type CheckState } from '../lib/vulns-store.ts';
import { applyUploads, parseUploadData, readUploads, removeUpload, saveUpload, withUpload, type Upload, type UploadData } from '../lib/vulns-upload.ts';
import { softwareView } from '../lib/vulns-view.ts';
import type { AppSoftware, Finding } from '../lib/vulns.ts';

const NOW = Date.UTC(2026, 11, 30, 9), MIN = 60000, HOUR = 60 * MIN, DAY = 24 * HOUR;
const T = makeT('en');
const freshDb = () => { const d = new DatabaseSync(':memory:'); d.exec(SCHEMA); migrate(d, NOW); return d; };
const p = (name: string, version = '1.0.0') => ({ name, version });
const app = (o: Partial<AppSoftware> = {}): AppSoftware => ({ app: 'shop:3000', sites: ['shop'], container: 'shop', status: 'ok', reason: null, node: '22.24.0', packages: [p('next', '16.0.7')], skipped: 2, excluded: 0, partial: false, indirect: [], missing: ['zod', 'fresh'], lock: null, ...o });
const data = (o: Partial<UploadData> = {}): UploadData => ({ file: 'package-lock.json', direct: [{ dep: 'next', ...p('next', '16.0.7') }, { dep: 'zod', ...p('zod', '4.0.1') }], indirect: [{ ...p('ms', '2.1.0'), via: 'next' }], open: ['fresh'], secret: [], ...o });
const up = (o: Partial<Upload> = {}): Upload => ({ ...data(), at: NOW, stale: false, ...o });
const gone = (reason: AppSoftware['reason']) => app({ status: 'unknown', reason, node: null, container: null, packages: [], missing: [], skipped: 0 });

test('the file fills in what the container does not show; what was read there stays', () => {
  const { app: a, stale } = withUpload(app(), up());
  assert.deepEqual([a.packages, a.indirect, a.missing, a.skipped, stale], [[p('next', '16.0.7'), p('zod', '4.0.1')], [{ ...p('ms', '2.1.0'), via: 'next' }], ['fresh'], 1, false]);
  assert.deepEqual(a.upload, { state: 'used', at: NOW, checked: true });
});

test('another version, an unknown package or a new dependency: the file is from another state of the app', () => {
  for (const [why, a] of [['updated', app({ packages: [p('next', '16.0.8')] })], ['not in the file', app({ packages: [p('next', '16.0.7'), p('b')] })], ['new', app({ missing: ['zod', 'added'] })]] as const) {
    const r = withUpload(a, up());
    assert.deepEqual([r.app.upload?.state, r.stale, r.app.packages, r.app.indirect], ['stale', true, a.packages, []], why);
  }
  assert.equal(withUpload(app(), up({ stale: true })).app.upload?.state, 'used', 'fits again after going back');
});

test('no container to read: the file stands alone, but not one known to be out of date, and not while Docker is silent', () => {
  const alone = withUpload(gone('not_found'), up()).app;
  assert.deepEqual([alone.status, alone.packages.length, alone.missing, alone.skipped, alone.upload], ['ok', 2, ['fresh'], 1, { state: 'used', at: NOW, checked: false }]);
  assert.equal(withUpload(gone('not_node'), up()).app.status, 'ok');
  const old = withUpload(gone('not_found'), up({ stale: true }));
  assert.deepEqual([old.app.status, old.app.upload?.state, old.stale], ['unknown', 'stale', true]);
  for (const r of ['docker', 'timeout'] as const) assert.deepEqual([withUpload(gone(r), up()).app.status, withUpload(gone(r), up()).app.upload?.state], ['unknown', 'waiting']);
});

test('a lockfile in the image makes the upload unnecessary, whatever it says', () => {
  const a = app({ lock: { file: 'package-lock.json', state: 'ok' }, missing: [], packages: [p('next', '17.0.0')] });
  assert.deepEqual([withUpload(a, up()).app.upload?.state, withUpload(a, up()).app.packages], ['unneeded', a.packages]);
});

test('what must not be named: not from the file either, nor as the way to another package', () => {
  // "closed" was left out in the container without a word; "priv" is from another registry according to the file
  const u = up({ direct: [...data().direct, { dep: 'closed', ...p('closed') }], indirect: [{ ...p('x'), via: 'closed' }, { ...p('closed', '2.0.0'), via: 'next' }], secret: ['priv'], open: [] });
  const a = withUpload(app({ missing: ['zod', 'priv'], excluded: 1 }), u).app;
  assert.ok(!JSON.stringify([a.packages, a.indirect, a.missing]).match(/closed|priv/));
  assert.deepEqual([a.indirect, a.excluded, a.skipped, a.upload?.state], [[{ ...p('x'), via: '' }], 2, 0, 'used']);
});

test('applyUploads remembers a file that no longer fits; unused ones go after 30 days', () => {
  const d = freshDb();
  saveUpload(d, 'shop:3000', data(), NOW);
  saveUpload(d, 'old:80', data(), NOW);
  applyUploads(d, [app({ packages: [p('next', '16.0.8')] })], NOW + DAY);
  assert.deepEqual([...readUploads(d)].map(([k, u]) => [k, u.stale]).sort(), [['old:80', false], ['shop:3000', true]]);
  assert.equal(applyUploads(d, [gone('not_found')], NOW + 2 * DAY)[0].status, 'unknown');
  applyUploads(d, [app()], NOW + 31 * DAY);
  assert.deepEqual([...readUploads(d)].map(([k, u]) => [k, u.stale]), [['shop:3000', false]]);
  d.prepare("UPDATE vuln_uploads SET data = '{'").run();
  assert.equal(readUploads(d).size, 0, 'nonsense counts as none');
});

test('the answer of the agent is checked again', () => {
  assert.equal(parseUploadData(null), null);
  assert.equal(parseUploadData({ file: '../x', direct: [] }), null);
  assert.equal(parseUploadData({ file: 'yarn.lock', direct: [{ dep: '../x', name: 'a', version: '1.0.0' }] }), null);
  const r = parseUploadData({ file: 'yarn.lock', direct: [{ dep: 'a', name: 'a', version: '1.0.0', more: 1 }], indirect: [{ name: 'b', version: '1 OR 1' }, { name: 'c', version: '1.0.0', via: '<b>' }], open: ['ok', 7], secret: null });
  assert.deepEqual(r, { file: 'yarn.lock', direct: [{ dep: 'a', name: 'a', version: '1.0.0' }], indirect: [{ name: 'c', version: '1.0.0', via: '' }], open: ['ok'], secret: [] });
});

test('a package the file knows to be from another registry is not named, even when the file is old', () => {
  const a = app({ packages: [p('next', '16.0.7'), p('own-thing', '1.0.0')], excluded: 1 });
  for (const [version, state] of [['16.0.7', 'used'], ['15.0.0', 'stale']]) {
    const r = withUpload(a, up({ direct: [{ dep: 'next', ...p('next', version) }, { dep: 'zod', ...p('zod', '4.0.1') }], secret: ['own-thing'] })).app;
    assert.equal(r.upload?.state, state);
    assert.ok(!r.packages.some((x) => x.name === 'own-thing'));
    assert.equal(r.excluded, 2);
  }
});

const entry = (id: string, name: string, severity: string) => ({ id, database_specific: { severity }, summary: id, affected: [{ package: { ecosystem: 'npm', name }, ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '9.0.0' }] }] }] });
test('a run right after the upload: indirect findings with their way in, two versions of one package, names only', async () => {
  const d = freshDb();
  const sent: { package: { name: string }; version: string }[] = [];
  const hits: Record<string, string> = { ms: 'GHSA-ms11', zod: 'GHSA-zod1' };
  const run = (now: number) => runCheck({ d, software: async () => [app()], log: () => {}, fetch: async (url, { body }) => {
    if (url === KEV_URL) return { status: 200, json: { vulnerabilities: Array.from({ length: 600 }, (_, i) => ({ cveID: `CVE-2000-${1000 + i}` })) } };
    if (body) { const q = (body as { queries: typeof sent }).queries; sent.push(...q); return { status: 200, json: { results: q.map((x) => (hits[x.package.name] ? { vulns: [{ id: hits[x.package.name], modified: 'm' }] } : {})) } }; }
    const id = url.split('/').pop()!;
    return { status: 200, json: entry(id, id === 'GHSA-ms11' ? 'ms' : 'zod', id === 'GHSA-ms11' ? 'LOW' : 'HIGH') };
  } }, now);
  assert.equal(await run(NOW), 'ok');
  assert.equal(readApps(d)[0].findings.length, 0);
  assert.equal(await run(NOW + MIN), 'idle');
  saveUpload(d, 'shop:3000', data({ indirect: [{ ...p('ms', '2.1.0'), via: 'next' }, { ...p('ms', '1.0.0'), via: 'zod' }] }), NOW + 2 * MIN);
  assert.equal(await run(NOW + 3 * MIN), 'ok', 'does not wait for the hour');
  const [a] = readApps(d);
  assert.deepEqual(a.findings.map((f) => [f.package, f.version, f.via]).sort(), [['ms', '1.0.0', 'zod'], ['ms', '2.1.0', 'next'], ['zod', '4.0.1', undefined]]);
  assert.deepEqual([a.packages, a.indirect, a.missing, a.upload?.state], [2, 2, ['fresh'], 'used']);
  assert.ok(sent.every((q) => Object.keys(q).sort().join() === 'package,version'), 'the way in is not sent');
  assert.equal(await run(NOW + 4 * MIN), 'idle');
  removeUpload(d, 'shop:3000', NOW + 5 * MIN);
  assert.equal(await run(NOW + 6 * MIN), 'ok');
  assert.deepEqual([readApps(d)[0].findings.length, readApps(d)[0].upload], [0, null]);
});

const good: CheckState = { inventoryAt: NOW, okAt: NOW, triedAt: NOW, error: null, hash: null };
const finding = (o: Partial<Finding>): Finding => ({ id: 'GHSA-1x', cve: null, package: 'ms', version: '1.0.0', fixed: '2.0.0', safe: '2.0.0', severity: 'low', exploited: false, summary: '', ...o });
test('the page: names of what is missing and what to do, indirect ones marked, harmless ones folded away', () => {
  const d = freshDb();
  const show = (a: AppSoftware, f: Finding[] = [], u?: Upload, now = NOW) => { saveInventory(d, [a], now); saveFindings(d, a.app, f, now, a); return softwareView(readApps(d)[0], { ...good, okAt: now, triedAt: now }, now, T, now, true, u); };
  const plain = show(app(), [finding({ via: 'next' }), finding({ id: 'GHSA-2x', package: 'ws', severity: 'high', via: '' }), finding({ id: 'GHSA-3x', package: 'next' })]);
  assert.match(plain.notes[0], /not checked: zod, fresh\.$/);
  assert.match(plain.notes[1], /COPY package-lock\.json/);
  assert.deepEqual(plain.groups.map((g) => [g.package, g.via, g.minor]), [['ws', 'indirect', false], ['ms', 'indirect, through next', true], ['next', null, false]]);
  assert.equal(plain.upload, null);
  const used = show(withUpload(app(), up()).app, [], up());
  assert.ok(!used.notes.some((n) => /COPY/.test(n)), 'nothing more to do');
  assert.match(used.scope!, /2 packages · 1 indirect · 1 not readable/);
  assert.deepEqual([used.upload?.warn, /fills in/.test(used.upload!.text)], [false, true]);
  assert.match(softwareView(readApps(d)[0], good, NOW, T, NOW, true, up({ at: NOW + 1 })).upload!.text, /next check/, 'a newer file was not looked at yet');
  assert.equal(show(withUpload(app({ packages: [p('next', '1.0.0')] }), up()).app, [], up()).upload?.warn, true);
  const alone = (days: number) => show(withUpload(gone('not_found'), up()).app, [], up(), NOW + days * DAY).upload?.warn;
  assert.deepEqual([alone(29), alone(31)], [false, true]);
  assert.match(show(app({ lock: { file: 'yarn.lock', state: 'stale' } })).notes.join(' '), /yarn\.lock in the image does not match/);
  assert.equal(readKev(d), null); assert.equal(readState(d).error, null);
});

test('schema step 17: findings and their age are kept, safe to run again, v1.2.4 can go on writing', () => {
  const d = freshDb();
  // as v1.2.4 left it
  d.exec(`DROP TABLE vuln_uploads; DROP TABLE vuln_findings; DROP TABLE vuln_apps;
CREATE TABLE vuln_apps (app TEXT PRIMARY KEY, sites TEXT NOT NULL, container TEXT, status TEXT NOT NULL, reason TEXT, node TEXT, packages INTEGER NOT NULL, skipped INTEGER NOT NULL, excluded INTEGER NOT NULL, partial INTEGER NOT NULL, checked_at INTEGER);
CREATE TABLE vuln_findings (app TEXT NOT NULL, package TEXT NOT NULL, vuln TEXT NOT NULL, version TEXT NOT NULL, fixed TEXT, safe TEXT, severity TEXT NOT NULL, exploited INTEGER NOT NULL, cve TEXT, summary TEXT NOT NULL, first_seen INTEGER NOT NULL, PRIMARY KEY (app, package, vuln));
PRAGMA user_version = 16;`);
  const oldApp = d.prepare("INSERT INTO vuln_apps(app, sites, container, status, reason, node, packages, skipped, excluded, partial, checked_at) VALUES ('shop:3000', '[\"shop\"]', 'shop', 'ok', NULL, NULL, 1, 0, 0, 0, 5) ON CONFLICT(app) DO UPDATE SET status = excluded.status");
  const oldFinding = () => d.prepare("INSERT OR IGNORE INTO vuln_findings(app, package, vuln, version, fixed, safe, severity, exploited, cve, summary, first_seen) VALUES ('shop:3000', 'next', 'GHSA-1x', '1.0.0', NULL, NULL, 'high', 0, NULL, '', 5)").run();
  oldApp.run(); oldFinding();
  for (let i = 0; i < 2; i++) {
    assert.equal(migrate(d), SCHEMA_VERSION);
    const [a] = readApps(d);
    assert.deepEqual([a.findings.map((f) => [f.id, f.firstSeen, f.via]), a.indirect, a.missing, a.lock, a.upload], [[['GHSA-1x', 5, undefined]], 0, [], null, null]);
    d.exec('PRAGMA user_version = 16');
  }
  d.exec('DELETE FROM vuln_findings');
  oldApp.run(); oldFinding();
  assert.equal(readApps(d)[0].findings.length, 1);
});

test('the upload: password, permission and size first; the target comes from the agent, only names are kept', async () => {
  const d = freshDb();
  const calls: string[] = [], audits: unknown[][] = [];
  let may = true, kicks = 0, answer: { ok: boolean; status: number; data: Record<string, unknown> } = { ok: true, status: 200, data: { ...data() } };
  const deps: SoftwareDeps = { d, t: T.t, now: () => NOW, kick: () => { kicks++; }, stillHas: () => may, passwordOk: (_, pw) => pw === 'right', audit: (...a) => { audits.push(a.slice(1)); },
    agent: async (_m, path) => { calls.push(path); return path === '/sites' ? { ok: true, status: 200, data: { managed: true, sites: [{ id: 'shop', upstream: 'shop:3000' }, { id: 'login', kind: 'login', upstream: '' }], state: {}, error: null, sync: null } } : answer; } };
  const run = (b: Record<string, unknown>) => runSoftwareAction({ action: 'upload', site: 'shop', password: 'right', files: [{ name: 'package-lock.json', text: '{"secret-text":1}' }], ...b }, { id: 1, email: 'a@example.com' }, deps);
  assert.equal((await run({ action: 'x' })).status, 400);
  for (const files of [null, [], [{ name: 'x.json', text: '' }], [{ name: 'yarn.lock' }], [null]]) assert.equal((await run({ files })).status, 400, JSON.stringify(files));
  assert.equal((await run({ files: [{ name: 'yarn.lock', text: 'x'.repeat(8 * 1024 * 1024 + 1) }] })).status, 413);
  assert.equal((await run({ password: 'wrong' })).status, 403);
  assert.deepEqual(calls, [], 'nothing asked before the password');
  assert.equal((await run({ site: 'nope' })).status, 404);
  assert.equal((await run({ site: 'login' })).status, 404);
  answer = { ok: false, status: 422, data: { error: 'needsPackage' } };
  const no = await run({});
  assert.deepEqual([no.status, no.json.error], [422, T.t('vuln.up.err.needsPackage')]);
  answer = { ok: false, status: 404, data: { error: 'not found' } };
  assert.equal((await run({})).status, 502, 'an older agent');
  answer = { ok: true, status: 200, data: { ...data() } };
  may = false;
  assert.equal((await run({})).status, 403);
  assert.deepEqual([readUploads(d).size, kicks], [0, 0]);
  may = true;
  const ok = await run({});
  assert.deepEqual([ok.status, kicks, readUploads(d).get('shop:3000')?.direct.length], [200, 1, 2]);
  assert.ok(!JSON.stringify(d.prepare('SELECT * FROM vuln_uploads').all()).includes('secret-text'));
  assert.deepEqual(audits.at(-1), ['Lockfile uploaded', 'shop', null, true, 'package-lock.json']);
  assert.equal((await run({ action: 'remove', files: undefined })).status, 200);
  assert.equal(readUploads(d).size, 0);
});
