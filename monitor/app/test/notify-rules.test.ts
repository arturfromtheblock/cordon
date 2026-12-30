// Rules of the notification engine: pure functions from observations to findings (lib/notify/rules.ts).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { SCHEMA } from '../lib/db.ts';
import { DEFAULT_THRESHOLDS as T } from '../lib/notify/config.ts';
import { demoCertificate } from '../lib/demo-cert.ts';
import {
  MAIN_CERT, certFindings, loginFinding, modeFinding, readCerts, renewFindings, serviceFindings, spikeFinding, targetFindings, updateFinding,
} from '../lib/notify/rules.ts';

const NOW = Date.UTC(2026, 10, 12, 12, 0, 0);
const MIN = 60000, DAY = 86400000;
const iso = (ms: number) => new Date(ms).toISOString();
function freshDb(): DatabaseSync { const d = new DatabaseSync(':memory:'); d.exec(SCHEMA); return d; }

// ── targets ─────────────────────────────────────────────
const sites = [
  { id: 'app', enabled: true, domains: ['app.example.com', 'www.example.com'] },
  { id: 'shop', enabled: true, domains: ['shop.example.com'] },
  { id: 'old', enabled: false, domains: ['old.example.com'] },
];
const entry = (state: 'up' | 'down' | 'unknown', checked = NOW - 10000) =>
  ({ state, fails: state === 'down' ? 3 : 0, since: iso(NOW - 5 * MIN), status: state === 'down' ? 503 : state === 'up' ? 200 : null, ms: state === 'up' ? 40 : null, checked: iso(checked) });
const health = (s: Record<string, ReturnType<typeof entry>>, written = NOW - 20000) => ({ version: 1, written: iso(written), sites: s });

test('targetFindings: down is active, up is a known recovery, unknown says nothing', () => {
  const f = targetFindings(health({ app: entry('down'), shop: entry('up') }), sites, T, NOW);
  assert.deepEqual(f, [
    { event: 'target_down', subject: 'app', active: true, data: { name: 'app.example.com', fails: 3, since: NOW - 5 * MIN, status: 503 } },
    { event: 'target_down', subject: 'shop', active: false, data: { name: 'shop.example.com' } },
  ]);
  assert.deepEqual(targetFindings(health({ app: entry('unknown') }), sites, T, NOW), []);
});
test('targetFindings: file missing or older than 5 minutes gives nothing at all', () => {
  assert.deepEqual(targetFindings(null, sites, T, NOW), []);
  assert.deepEqual(targetFindings(health({ app: entry('down') }, NOW - 5 * MIN - 1), sites, T, NOW), []);
  assert.equal(targetFindings(health({ app: entry('down') }, NOW - 5 * MIN), sites, T, NOW).length, 1);
  assert.deepEqual(targetFindings(health({ app: entry('down') }, NOW + 10 * MIN), sites, T, NOW), []); // clock nonsense
  assert.deepEqual(targetFindings({ version: 2, written: iso(NOW), sites: {} } as never, sites, T, NOW), []);
});
test('targetFindings: disabled sites, missing entries and stale single entries give nothing', () => {
  assert.deepEqual(targetFindings(health({ old: entry('down') }), sites, T, NOW), []);
  assert.deepEqual(targetFindings(health({}), sites, T, NOW), []);
  assert.deepEqual(targetFindings(health({ app: entry('down', NOW - 5 * MIN - 1) }), sites, T, NOW), []);
});
test('targetFindings: the failed-checks threshold decides from the agent\'s count (2, 3 and 5); up is a recovery, else nothing', () => {
  const at = (fails: number, state: 'up' | 'down' | 'unknown') => ({ ...entry(state), fails });
  const active = (targetFails: number, fails: number, state: 'up' | 'down' | 'unknown') =>
    targetFindings(health({ app: at(fails, state) }), sites, { ...T, targetFails }, NOW).map((x) => x.active);
  // the agent marks a target down after 3 failures in a row; before that the entry keeps its previous state
  assert.deepEqual(active(2, 1, 'up'), [false]);
  assert.deepEqual(active(2, 2, 'up'), [true], 'two failed checks reach a threshold of 2 while the agent still says up');
  assert.deepEqual(active(2, 2, 'unknown'), [true]);
  assert.deepEqual(active(3, 2, 'up'), [false]);
  assert.deepEqual(active(3, 2, 'unknown'), []);
  assert.deepEqual(active(3, 3, 'down'), [true]);
  assert.deepEqual(active(5, 3, 'down'), [], 'down for the agent, but below a threshold of 5: nothing');
  assert.deepEqual(active(5, 4, 'down'), []);
  assert.deepEqual(active(5, 5, 'down'), [true]);
  assert.deepEqual(active(5, 0, 'up'), [false]);
  assert.deepEqual(active(5, 0, 'unknown'), []);
});
test('targetFindings: a site without a domain is named by its id', () => {
  const f = targetFindings(health({ x: entry('up') }), [{ id: 'x', enabled: true, domains: [] }], T, NOW);
  assert.equal(f[0].data.name, 'x');
});

// ── certificates ────────────────────────────────────────
test('certFindings: 14 days left is active, 15 is not, expired is active', () => {
  const f = (left: number) => certFindings([{ name: 'main', notAfter: NOW + left }], T, NOW)[0];
  assert.deepEqual(f(14 * DAY), { event: 'cert_expiring', subject: 'main', active: true, data: { days: 14, expired: 0 } });
  assert.equal(f(14 * DAY + 1).active, false);
  assert.equal(f(15 * DAY).active, false);
  assert.equal(f(14 * DAY - 1).active, true);
  assert.deepEqual(f(-3 * DAY).data, { days: 0, expired: 1 });
  assert.equal(certFindings([{ name: 'a', notAfter: NOW + 5 * DAY }], { ...T, certDays: 4 }, NOW)[0].active, false);
  assert.deepEqual(certFindings([], T, NOW), []);
});

test('readCerts: leaf validTo of main and site certificates; missing, unreadable and invalid give no entry', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'rules-certs-'));
  try {
    const main = path.join(dir, 'certs'), sc = path.join(dir, 'sitecerts');
    fs.mkdirSync(main); fs.mkdirSync(path.join(sc, 'app'), { recursive: true }); fs.mkdirSync(path.join(sc, 'bad'));
    const to = Math.floor((NOW + 30 * DAY) / 1000) * 1000;
    fs.writeFileSync(path.join(main, 'fullchain.pem'), demoCertificate(['main.example.com'], NOW - DAY, to));
    fs.writeFileSync(path.join(sc, 'app', 'fullchain.pem'), demoCertificate(['app.example.com'], NOW - DAY, to + DAY));
    fs.writeFileSync(path.join(sc, 'bad', 'fullchain.pem'), 'not a certificate');
    const r = readCerts({ main, sites: sc, siteIds: ['app', 'bad', 'none', '../escape'] });
    assert.equal(MAIN_CERT, '_main', 'fixed names start with "_": a site id must start with a letter, so they never collide');
    assert.deepEqual(r, [{ name: '_main', notAfter: to }, { name: 'app', notAfter: to + DAY }]);
    assert.deepEqual(readCerts({ main: path.join(dir, 'missing') }), []);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

// ── certificate renewal (jobs of the agent) ─────────────
const job = (site: string, state: 'ok' | 'failed' | 'timeout' | 'running', at: number) =>
  ({ site, state, started: iso(at - 60000), finished: state === 'running' ? null : iso(at) });
test('renewFindings: newest job per site decides; older than sinceTs and running say nothing', () => {
  const since = NOW - DAY;
  assert.deepEqual(renewFindings([job('app', 'failed', NOW - MIN)], null, since),
    [{ event: 'cert_renew_failed', subject: 'app', active: true, data: { site: 'app', at: NOW - MIN } }]);
  assert.equal(renewFindings([job('app', 'timeout', NOW - MIN)], null, since)[0].active, true);
  assert.equal(renewFindings([job('app', 'ok', NOW - MIN), job('app', 'failed', NOW - 2 * MIN)], null, since)[0].active, false);
  assert.equal(renewFindings([job('app', 'failed', NOW - 2 * MIN), job('app', 'ok', NOW - MIN)], null, since)[0].active, false);
  assert.deepEqual(renewFindings([job('app', 'failed', NOW - 2 * DAY)], null, since), []);
  assert.deepEqual(renewFindings([job('app', 'running', NOW - MIN), job('app', 'failed', NOW - 5 * MIN)], null, since), []);
  assert.deepEqual(renewFindings([], null, since), []);
});
const ren = (certs: Record<string, { ok: boolean; at: number; error: string | null }>) =>
  ({ version: 1, written: iso(NOW), certs: Object.fromEntries(Object.entries(certs).map(([k, v]) => [k, { ...v, at: iso(v.at) }])) }) as never;
test('renewFindings: automatic renewals (renewals.json) and jobs, newest outcome wins', () => {
  const since = NOW - DAY;
  // automatic failure only
  assert.deepEqual(renewFindings([], ren({ app: { ok: false, at: NOW - MIN, error: 'failed' } }), since),
    [{ event: 'cert_renew_failed', subject: 'app', active: true, data: { site: 'app', at: NOW - MIN } }]);
  // manual job ok after an automatic failure: recovered
  assert.equal(renewFindings([job('app', 'ok', NOW - MIN)], ren({ app: { ok: false, at: NOW - 2 * MIN, error: 'failed' } }), since)[0].active, false);
  // automatic failure after a manual ok: active
  assert.equal(renewFindings([job('app', 'ok', NOW - 2 * MIN)], ren({ app: { ok: false, at: NOW - MIN, error: 'timeout' } }), since)[0].active, true);
  // automatic ok after a manual failure: recovered
  assert.equal(renewFindings([job('app', 'failed', NOW - 2 * MIN)], ren({ app: { ok: true, at: NOW - MIN, error: null } }), since)[0].active, false);
  // stale entries and garbage say nothing
  assert.deepEqual(renewFindings([], ren({ app: { ok: false, at: NOW - 2 * DAY, error: 'failed' } }), since), []);
  assert.deepEqual(renewFindings([], { version: 2, certs: {} } as never, since), []);
  assert.deepEqual(renewFindings([], { version: 1, certs: { app: { ok: 'no', at: 5 } } } as never, since), []);
  // a running job holds the verdict back
  assert.deepEqual(renewFindings([job('app', 'running', NOW)], ren({ app: { ok: false, at: NOW - MIN, error: 'failed' } }), since), []);
});

// ── services ────────────────────────────────────────────
const c = (name: string, running: boolean, exists = true, health: string | null = null) => ({ name, exists, running, health });
const st = (...containers: ReturnType<typeof c>[]) => ({ containers, error: null as string | null });
test('serviceFindings: down for the threshold is active; running is a known recovery; shorter or unseen says nothing', () => {
  const down = new Map([['cordon-fail2ban', NOW - 120000], ['cordon-acme', NOW - 119999]]);
  const f = serviceFindings(st(c('cordon-nginx', true), c('cordon-fail2ban', false), c('cordon-acme', false)), 'normal', down, T, NOW);
  assert.deepEqual(f, [
    { event: 'service_down', subject: 'cordon-nginx', active: false, data: {} },
    { event: 'service_down', subject: 'cordon-fail2ban', active: true, data: { seconds: 120 } },
  ]);
  assert.deepEqual(serviceFindings(st(c('cordon-acme', false)), 'normal', new Map(), T, NOW), []);
});
test('serviceFindings: running but unhealthy counts as down; starting says nothing; healthy is fine', () => {
  const down = new Map([['cordon-nginx', NOW - 300000], ['cordon-acme', NOW - 300000], ['cordon-fail2ban', NOW - 60000]]);
  const f = serviceFindings(st(c('cordon-nginx', true, true, 'unhealthy'), c('cordon-acme', true, true, 'starting'), c('cordon-fail2ban', true, true, 'unhealthy'),
    c('cordon-control', true, true, 'healthy')), 'normal', down, T, NOW);
  assert.deepEqual(f, [
    { event: 'service_down', subject: 'cordon-nginx', active: true, data: { seconds: 300, unhealthy: 1 } },
    { event: 'service_down', subject: 'cordon-control', active: false, data: {} },
  ]);
  // unhealthy is judged even in mode off
  assert.equal(serviceFindings(st(c('cordon-nginx', true, true, 'unhealthy')), 'off', down, T, NOW)[0].active, true);
});
test('serviceFindings: nginx stopped in mode off gives none; other containers still count; errors and absent containers say nothing', () => {
  const down = new Map([['cordon-nginx', NOW - 600000], ['cordon-fail2ban', NOW - 600000]]);
  const f = serviceFindings(st(c('cordon-nginx', false), c('cordon-fail2ban', false)), 'off', down, T, NOW);
  assert.deepEqual(f.map((x) => x.subject), ['cordon-fail2ban']);
  assert.equal(serviceFindings(st(c('cordon-nginx', false)), 'normal', down, T, NOW)[0].active, true);
  assert.deepEqual(serviceFindings({ containers: [c('cordon-nginx', false)], error: 'agent down' }, 'normal', down, T, NOW), []);
  assert.deepEqual(serviceFindings(st(c('cordon-x', false, false)), 'normal', new Map([['cordon-x', 0]]), T, NOW), []);
  assert.equal(serviceFindings(st(c('cordon-nginx', false)), 'normal', down, { ...T, serviceSeconds: 601 }, NOW)[0]?.active ?? null, null);
});

// ── attack spike ────────────────────────────────────────
const waf = (d: DatabaseSync, ts: number, code: number | null, uid: string) =>
  d.prepare('INSERT INTO waf(ts, unique_id, ip, http_code, rule_id) VALUES (?,?,?,?,?)').run(ts, uid, '203.0.113.9', code, '942100');
const ban = (d: DatabaseSync, ts: number, action: string) =>
  d.prepare('INSERT INTO f2b_events(ts, jail, action, ip) VALUES (?,?,?,?)').run(ts, 'edge', action, '203.0.113.9');
const spike = (d: DatabaseSync) => Object.fromEntries(spikeFinding(d, T, NOW).map((x) => [x.subject, x]));
test('spikeFinding: 49 blocks inactive, 50 active; only 403s inside the window, each request once', () => {
  const d = freshDb();
  for (let i = 0; i < 49; i++) waf(d, NOW - MIN, 403, `u${i}`);
  waf(d, NOW - MIN, 403, 'u0');            // second rule hit of the same request
  waf(d, NOW - MIN, 200, 'logged');        // detect-only
  waf(d, NOW - MIN, null, 'nocode');
  waf(d, NOW - 10 * MIN - 1, 403, 'old');  // outside the window
  assert.deepEqual(spike(d).waf_blocks, { event: 'attack_spike', subject: 'waf_blocks', active: false, data: { count: 49, minutes: 10 } });
  waf(d, NOW - 10 * MIN, 403, 'edge');     // exactly at the window start counts
  assert.deepEqual(spike(d).waf_blocks, { event: 'attack_spike', subject: 'waf_blocks', active: true, data: { count: 50, minutes: 10 } });
});
test('spikeFinding: 19 new bans inactive, 20 active; restores and unbans do not count', () => {
  const d = freshDb();
  for (let i = 0; i < 19; i++) ban(d, NOW - 2 * MIN, 'ban');
  for (const a of ['restore', 'unban', 'found']) ban(d, NOW - 2 * MIN, a);
  ban(d, NOW - 10 * MIN - 1, 'ban');
  assert.deepEqual(spike(d).new_bans, { event: 'attack_spike', subject: 'new_bans', active: false, data: { count: 19, minutes: 10 } });
  ban(d, NOW, 'ban');
  assert.equal(spike(d).new_bans.active, true);
  assert.equal(spikeFinding(d, { ...T, spikeMinutes: 5, newBans: 2 }, NOW).find((x) => x.subject === 'new_bans')!.active, true);
});

// ── mode change ─────────────────────────────────────────
const auditRow = (d: DatabaseSync, ts: number, actor: string, action: string, target: string | null, reason: string | null, ok = 1) =>
  d.prepare('INSERT INTO audit(ts, actor, action, target, reason, ok) VALUES (?,?,?,?,?,?)').run(ts, actor, action, target, reason, ok);
test('modeFinding: successful mode switches since sinceTs, with mode, actor and reason only', () => {
  const d = freshDb();
  auditRow(d, NOW - 3 * MIN, 'a@example.com', 'Mode: Lockdown', 'lockdown', 'attack');
  auditRow(d, NOW - 2 * MIN, 'a@example.com', 'Mode: Normal', 'normal', null, 0);        // failed: not a change
  auditRow(d, NOW - 2 * MIN, 'a@example.com', 'Container restart', 'cordon-nginx', 'x');   // other action
  auditRow(d, NOW - 20 * MIN, 'b@example.com', 'Mode: Off', 'off', 'old');               // before sinceTs
  const f = modeFinding(d, NOW - 10 * MIN);
  assert.equal(f.length, 1);
  assert.deepEqual({ ...f[0], subject: typeof f[0].subject }, { event: 'mode_changed', subject: 'string', active: true,
    data: { mode: 'lockdown', actor: 'a@example.com', reason: 'attack' } });
  assert.deepEqual(modeFinding(d, NOW), []);
  auditRow(d, NOW - MIN, 'c@example.com', 'Mode: Maintenance', 'maintenance', null);
  const g = modeFinding(d, NOW - 10 * MIN);
  assert.equal(g.length, 2);
  assert.notEqual(g[0].subject, g[1].subject);
  assert.deepEqual(g[1].data, { mode: 'maintenance', actor: 'c@example.com', reason: '' });
});

// ── updates ─────────────────────────────────────────────
const upd = (current: string | null, tags: string[]) => ({ versions: { current, tags, checkedAt: iso(NOW) } }) as never;
test('updateFinding: the newer version is the subject; up to date is a known recovery; unknown says nothing', () => {
  assert.deepEqual(updateFinding(upd('v0.12.0', ['v0.12.0', 'v0.13.0', 'v0.12.5'])), [{ event: 'update_available', subject: 'v0.13.0', active: true, data: { version: 'v0.13.0' } }]);
  assert.deepEqual(updateFinding(upd('v0.13.0-2-gabc', ['v0.13.0', 'v0.12.0'])), [{ event: 'update_available', subject: null, active: false, data: {} }]);
  assert.deepEqual(updateFinding(null), []);
  assert.deepEqual(updateFinding({ versions: null } as never), []);
  assert.deepEqual(updateFinding(upd(null, ['v0.13.0'])), []);
  assert.deepEqual(updateFinding({ versions: { current: 'v0.12.0', tags: ['v0.13.0'], checkedAt: null, failedAt: iso(NOW) } } as never), []);
});

// ── sign-in failures ────────────────────────────────────
test('loginFinding: 9 failures in 15 minutes inactive, 10 active; older rows do not count', () => {
  const d = freshDb();
  const add = (ts: number) => d.prepare('INSERT INTO login_failures(ts, ip, email) VALUES (?,?,?)').run(ts, '203.0.113.9', 'x@example.com');
  for (let i = 0; i < 9; i++) add(NOW - MIN);
  add(NOW - 15 * MIN - 1);
  assert.deepEqual(loginFinding(d, T, NOW), [{ event: 'login_failures', subject: null, active: false, data: { count: 9, minutes: 15 } }]);
  add(NOW - 15 * MIN);
  assert.deepEqual(loginFinding(d, T, NOW), [{ event: 'login_failures', subject: null, active: true, data: { count: 10, minutes: 15 } }]);
});

test('updateFinding: new base images, once per distinct set; a failed or missing check says nothing', () => {
  const im = (images: Record<string, string>, extra: object = {}) =>
    ({ versions: { current: 'v0.13.0', tags: ['v0.13.0'], images, checkedAt: iso(NOW), ...extra } }) as never;
  assert.deepEqual(updateFinding(im({ nginx: 'new', acme: 'new', node: 'current' })),
    [{ event: 'update_available', subject: 'images:acme,nginx', active: true, data: { images: 'acme,nginx' } }]);
  assert.equal(updateFinding(im({ nginx: 'current', fail2ban: 'error' }))[0].active, false);
  // a newer version wins over images
  assert.equal(updateFinding({ versions: { current: 'v0.12.0', tags: ['v0.13.0'], images: { nginx: 'new' }, checkedAt: iso(NOW) } } as never)[0].subject, 'v0.13.0');
  assert.deepEqual(updateFinding(im({ nginx: 'new' }, { failedAt: iso(NOW) })), []);
  assert.deepEqual(updateFinding(im({ nginx: 'new' }, { checkedAt: null })), []);
});

test('modeFinding: with many switches the last ones are told', () => {
  const d = freshDb();
  for (let i = 0; i < 30; i++) d.prepare('INSERT INTO audit(ts, actor, action, target, ok) VALUES (?,?,?,?,1)').run(NOW + i, 'a@example.com', 'Mode: x', `m${i}`);
  assert.deepEqual(modeFinding(d, NOW).map((f) => f.data.mode), Array.from({ length: 20 }, (_, i) => `m${i + 10}`));
});
