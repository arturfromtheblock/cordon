// Demo mode: inert unless DEMO_MODE=1, deterministic invented data from documentation ranges only, every change refused.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { DatabaseSync } from 'node:sqlite';
import { DEMO_DEFAULT_PASSWORD, demoPassword, demoRefuses, isDemo, isDemoSetup } from '../lib/demo-flag.ts';
import { demoAllowlist, demoCountry, demoPool, demoSites, seedConfig, seedDb } from '../lib/demo-data.ts';
import { demoAgent, DEMO_REFUSED } from '../lib/demo-agent.ts';
import { demoCertificate } from '../lib/demo-cert.ts';
import { mapAnswer } from '../lib/sites-client.ts';
import { checkSite, type Site } from '../lib/sites.ts';
import { makeT } from '../lib/i18n/index.ts';
import { SCHEMA } from '../lib/db.ts';
import { migrate } from '../lib/schema.ts';
import { hashPassword, verifyPassword } from '../lib/password-rules.ts';
import { demoConflict, hasDemoMarker } from '../lib/demo-guard.ts';
import { prepareDemo } from '../lib/demo.ts';

const APP = path.join(import.meta.dirname, '..');
const NOW = Date.UTC(2026, 9, 27, 13, 37, 0);

function freshDb(): DatabaseSync {
  const d = new DatabaseSync(':memory:');
  d.exec(SCHEMA);
  migrate(d, NOW);
  return d;
}

const DOC = new net.BlockList();
DOC.addSubnet('192.0.2.0', 24, 'ipv4');
DOC.addSubnet('198.51.100.0', 24, 'ipv4');
DOC.addSubnet('203.0.113.0', 24, 'ipv4');
DOC.addSubnet('2001:db8::', 32, 'ipv6');
const docIp = (ip: string) => (net.isIPv4(ip) ? DOC.check(ip, 'ipv4') : net.isIPv6(ip) ? DOC.check(ip, 'ipv6') : false);
const docNet = (cidr: string) => { const [a, p] = cidr.split('/'); return docIp(a) && Number(p) >= (net.isIPv4(a) ? 24 : 32); };

test('only DEMO_MODE=1 switches the demo on', () => {
  for (const v of [undefined, '', '0', 'true', 'yes', 'on', '1 ', ' 1', '01', 'TRUE']) {
    assert.equal(isDemo({ DEMO_MODE: v }), false, `DEMO_MODE=${JSON.stringify(v)}`);
    assert.equal(demoRefuses({}, { DEMO_MODE: v }), false);
  }
  assert.equal(isDemo({ DEMO_MODE: '1' }), true);
  assert.equal(demoRefuses({}, { DEMO_MODE: '1' }), true);
  assert.equal(demoRefuses({ demoOk: true }, { DEMO_MODE: '1' }), false, 'language and appearance stay usable');
});

test('demo password: DEMO_PASSWORD when long enough, else the default', () => {
  assert.equal(demoPassword({}), DEMO_DEFAULT_PASSWORD);
  assert.equal(demoPassword({ DEMO_PASSWORD: 'short' }), DEMO_DEFAULT_PASSWORD);
  assert.equal(demoPassword({ DEMO_PASSWORD: 'a-longer-secret' }), 'a-longer-secret');
});

test('without DEMO_MODE=1 the paths stay the real ones and startDemo seeds nothing', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'demo-off-'));
  const script = `
    const { CORDON_CONTROL, CORDON_LOGS, FILES } = await import(${JSON.stringify(path.join(APP, 'lib/paths.ts'))});
    const { startDemo } = await import(${JSON.stringify(path.join(APP, 'lib/demo.ts'))});
    startDemo();
    console.log(JSON.stringify({ CORDON_CONTROL, CORDON_LOGS, f2bDb: FILES.f2bDb }));`;
  for (const v of [undefined, '0', 'true']) {
    const env: Record<string, string> = { PATH: process.env.PATH ?? '', DATA_DIR: dir };
    if (v !== undefined) env.DEMO_MODE = v;
    const out = execFileSync(process.execPath, ['--experimental-strip-types', '--disable-warning=ExperimentalWarning', '--input-type=module', '-e', script], { env, encoding: 'utf8' });
    assert.deepEqual(JSON.parse(out.trim().split('\n').pop()!), { CORDON_CONTROL: '/cordon/control', CORDON_LOGS: '/cordon/logs', f2bDb: '/cordon/fail2ban/db/fail2ban.sqlite3' });
    // no database, no demo account, no invented folders
    assert.deepEqual(fs.readdirSync(dir), [], `DEMO_MODE=${v}`);
  }
  // with DEMO_MODE=1 the edge folders are the invented ones inside DATA_DIR (paths only – nothing started here)
  const out = execFileSync(process.execPath, ['--experimental-strip-types', '--disable-warning=ExperimentalWarning', '--input-type=module', '-e',
    `const p = await import(${JSON.stringify(path.join(APP, 'lib/paths.ts'))}); console.log(p.CORDON_CONTROL);`],
  { env: { PATH: process.env.PATH ?? '', DATA_DIR: dir, DEMO_MODE: '1', CORDON_CONTROL: '/cordon/control' }, encoding: 'utf8' });
  assert.equal(out.trim().split('\n').pop(), path.join(dir, 'demo-edge', 'control'));
});

function digest(d: DatabaseSync): string {
  const h = crypto.createHash('sha256');
  for (const t of ['requests', 'waf', 'f2b_events', 'nginx_errors']) for (const r of d.prepare(`SELECT * FROM ${t} ORDER BY id`).all()) h.update(JSON.stringify(r));
  return h.digest('hex');
}

test('the seed is deterministic for the same moment', () => {
  const a = freshDb(), b = freshDb();
  const ba = seedDb(a, { now: NOW, days: 4, scale: 0.02 });
  const bb = seedDb(b, { now: NOW, days: 4, scale: 0.02 });
  assert.equal(digest(a), digest(b));
  assert.deepEqual(ba, bb);
  const c = freshDb();
  seedDb(c, { now: NOW + 86400000, days: 4, scale: 0.02 });
  assert.notEqual(digest(a), digest(c), 'another day gives other data');
});

test('the seed uses documentation addresses only and looks like a busy install', () => {
  const d = freshDb();
  const bans = seedDb(d, { now: NOW, scale: 0.05 });
  seedConfig(d, { now: NOW, hash: hashPassword, password: DEMO_DEFAULT_PASSWORD, bans });
  const ips = new Set<string>();
  for (const t of ['requests', 'waf', 'f2b_events']) for (const r of d.prepare(`SELECT DISTINCT ip FROM ${t}`).all() as { ip: string }[]) ips.add(r.ip);
  for (const r of d.prepare('SELECT DISTINCT client FROM nginx_errors WHERE client IS NOT NULL').all() as { client: string }[]) ips.add(r.client);
  for (const r of d.prepare('SELECT msg FROM nginx_errors').all() as { msg: string }[]) {
    for (const m of r.msg.matchAll(/client: ([0-9a-f.:]+)/g)) ips.add(m[1]);
  }
  for (const ip of [...bans.temporary, ...bans.permanent, ...bans.manual, ...bans.bips.map((b) => b.ip)]) ips.add(ip);
  for (const r of d.prepare('SELECT target FROM audit WHERE target IS NOT NULL').all() as { target: string }[]) if (net.isIP(r.target)) ips.add(r.target);
  assert.ok(ips.size > 300, `only ${ips.size} addresses`);
  for (const ip of ips) assert.ok(docIp(ip), `${ip} is not from a documentation range`);
  for (const e of demoAllowlist(NOW)) assert.ok(docNet(e.cidr), e.cidr);
  for (const s of demoSites(NOW)) for (const c of s.ingest?.allow ?? []) assert.ok(docNet(c), c);
  for (const p of demoPool().list) assert.ok(docIp(p.ip), p.ip);
  for (const [k, v] of Object.entries((demoAgent('GET', '/stack', NOW).data as { current: Record<string, unknown> }).current)) {
    if (typeof v === 'string' && /^\d+\.\d+\.\d+\.\d+$/.test(v)) assert.ok(docIp(v), `${k}=${v}`);
  }
  // hosts: example names only
  for (const r of d.prepare('SELECT DISTINCT host FROM requests WHERE host IS NOT NULL').all() as { host: string }[]) {
    assert.ok(/(^|\.)example\.(com|org|net)$/.test(r.host) || r.host === '192.0.2.11', r.host);
  }
  // every kind of row the pages show
  const statuses = new Set((d.prepare('SELECT DISTINCT status FROM requests').all() as { status: number }[]).map((r) => r.status));
  for (const s of [200, 304, 404, 444, 429, 403, 400, 502, 504]) assert.ok(statuses.has(s), `status ${s} missing`);
  const rules = new Set((d.prepare('SELECT DISTINCT rule_id FROM waf').all() as { rule_id: string }[]).map((r) => r.rule_id));
  for (const id of ['920350', '930120', '932100', '941100', '942100', '913100', '949110']) assert.ok(rules.has(id), `rule ${id} missing`);
  const jails = new Set((d.prepare("SELECT DISTINCT jail FROM f2b_events WHERE action = 'ban'").all() as { jail: string }[]).map((r) => r.jail));
  for (const j of ['cordon-probe', 'cordon-notfound', 'cordon-limit', 'cordon-auth', 'cordon-modsec', 'cordon-recidive']) assert.ok(jails.has(j), `jail ${j} missing`);
  assert.ok(bans.temporary.length > 0 && bans.permanent.length > 0 && bans.manual.length === 3, JSON.stringify({ t: bans.temporary.length, p: bans.permanent.length }));
  // countries stored directly; the home country leads, many others follow
  const cc = d.prepare('SELECT cc, COUNT(*) AS n FROM requests GROUP BY cc ORDER BY n DESC').all() as { cc: string | null; n: number }[];
  assert.equal(cc[0].cc, 'DE');
  assert.ok(cc.length > 40 && cc.every((x) => x.cc && /^[A-Z]{2}$/.test(x.cc)));
  for (const r of d.prepare('SELECT DISTINCT ip, cc FROM requests LIMIT 500').all() as { ip: string; cc: string }[]) assert.equal(demoCountry(r.ip), r.cc);
  // mostly passed
  const share = d.prepare('SELECT AVG(status < 400) AS ok FROM requests').get() as { ok: number };
  assert.ok(share.ok > 0.7 && share.ok < 0.95, String(share.ok));
  // people: the demo account (admin, no forced change) and two more
  const users = d.prepare('SELECT email, role_id, must_change, pw_hash FROM users ORDER BY id').all() as { email: string; role_id: number; must_change: number; pw_hash: string }[];
  assert.deepEqual(users.map((u) => [u.email, u.role_id, u.must_change]), [['demo@example.com', 1, 0], ['operator@example.com', 2, 0], ['viewer@example.com', 3, 0]]);
  assert.ok(verifyPassword(DEMO_DEFAULT_PASSWORD, users[0].pw_hash));
  assert.ok(!verifyPassword(DEMO_DEFAULT_PASSWORD, users[1].pw_hash));
  assert.equal((d.prepare('SELECT COUNT(*) AS n FROM threat_lists').get() as { n: number }).n, 3);
  assert.ok((d.prepare('SELECT COUNT(*) AS n FROM audit').get() as { n: number }).n >= 20);
});

test('a full-scale day has 20–45 k requests', () => {
  const d = freshDb();
  seedDb(d, { now: NOW, days: 2 });
  const day = d.prepare('SELECT COUNT(*) AS n FROM requests WHERE ts >= ? AND ts < ?').get(NOW - 86400000, NOW) as { n: number };
  assert.ok(day.n >= 20000 && day.n <= 45000, String(day.n));
});

test('the sample sites pass the site rules (the dashboard skips invalid ones)', () => {
  const out: Site[] = [];
  for (const s of demoSites(NOW)) out.push(checkSite(s, out));
  assert.deepEqual(out.map((s) => s.id), ['app', 'shop', 'api', 'login']);
  assert.deepEqual(out[1].login, { mode: 'all', free: ['/feed.xml'] });
  assert.equal(out[3].kind, 'login');
  assert.equal(out[0].cert, 'own');
  assert.equal(out[1].waf, 'detect');
  assert.equal(out[2].ingest?.enabled, true);
});

test('the agent is simulated: reads answer, every change is refused', () => {
  const st = demoAgent('GET', '/status', NOW);
  assert.equal(st.ok, true);
  const cs = (st.data as { containers: { running: boolean; cpu: number; memory: number }[] }).containers;
  assert.equal(cs.length, 3);
  assert.ok(cs.every((c) => c.running && c.cpu >= 0 && c.memory > 1e6));
  for (const p of ['/allowlist', '/sites', '/sites/cert-jobs', '/acme', '/stack']) assert.equal(demoAgent('GET', p, NOW).ok, true, p);
  for (const p of ['/ban', '/unban', '/mode', '/allowlist', '/sites/save', '/stack', '/threat/apply', '/containers/cordon-nginx/restart']) {
    const r = demoAgent('POST', p, NOW);
    assert.equal(r.status, 403, p);
    assert.equal(r.data.error, DEMO_REFUSED);
  }
  const en = mapAnswer(demoAgent('POST', '/sites/save', NOW), makeT('en').t);
  assert.deepEqual(en, { ok: false, status: 403, json: { ok: false, error: 'Not available in the demo' } });
  const de = mapAnswer(demoAgent('POST', '/stack', NOW), makeT('de').t);
  assert.equal(!de.ok && de.json.error, 'In der Demo nicht verfügbar');
});

test('demo --setup: optional features off, the normal demo unchanged', () => {
  const get = (p: string) => demoAgent('GET', p, NOW).data as Record<string, any>;
  assert.equal(isDemoSetup({ DEMO_SETUP: '1' }), false, 'only together with DEMO_MODE');
  assert.equal(get('/update/status').autoCheck, true);
  const was = { mode: process.env.DEMO_MODE, setup: process.env.DEMO_SETUP };
  process.env.DEMO_MODE = '1'; process.env.DEMO_SETUP = '1';
  try {
    assert.deepEqual([get('/update/status').autoCheck, get('/update/status').waf.enabled], [false, false]);
    assert.deepEqual(get('/ban-paths').rules, []);
    assert.deepEqual([get('/detect').bots.attack, get('/detect').decoyPath, get('/detect').watch], [false, false, false]);
    assert.ok((get('/sites').sites as { botCheck: { mode: string } }[]).every((s) => s.botCheck.mode === 'off'));
    assert.equal(demoAgent('POST', '/detect', NOW).status, 403);
  } finally {
    if (was.mode === undefined) delete process.env.DEMO_MODE; else process.env.DEMO_MODE = was.mode;
    if (was.setup === undefined) delete process.env.DEMO_SETUP; else process.env.DEMO_SETUP = was.setup;
  }
});

// every API handler that changes something passes stillAllowed (refused in the demo) or is one of the known exceptions
const API = path.join(APP, 'app', 'api');
const files = (dir: string): string[] => fs.readdirSync(dir, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? files(path.join(dir, e.name)) : e.name === 'route.ts' ? [path.join(dir, e.name)] : []));
const NOT_REFUSED = new Map([
  ['auth/login/route.ts', 'signing in'], ['auth/logout/route.ts', 'signing out'], ['auth/passkey/route.ts', 'passkey sign-in (no passkeys in the demo)'],
  ['invite/route.ts', 'lib/link-pages.ts refuses'], ['reset/route.ts', 'lib/link-pages.ts refuses'], ['enroll/route.ts', 'refuses itself (isDemo), checked below'],
]);
/** each exported handler's source (comments removed): from its export to the next export */
function handlers(code: string): { method: string; body: string }[] {
  const src = code.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:'"`\\])\/\/.*$/gm, '$1');
  const re = /export\s+(?:async\s+)?function\s+(GET|POST|PUT|PATCH|DELETE)\b/g;
  return [...src.matchAll(re)].map((m) => {
    const from = m.index! + m[0].length;
    const next = src.slice(from).search(/\nexport\s/);
    return { method: m[1], body: src.slice(m.index!, next < 0 ? src.length : from + next) };
  });
}
test('every write handler is refused in the demo', () => {
  assert.match(fs.readFileSync(path.join(API, 'enroll/route.ts'), 'utf8'), /if \(isDemo\(\)\) return fail\(t\('demo\.blocked'\), 403\);/);
  let n = 0;
  for (const f of files(API)) {
    const rel = path.relative(API, f);
    if (NOT_REFUSED.has(rel)) continue;
    for (const h of handlers(fs.readFileSync(f, 'utf8'))) {
      if (h.method === 'GET') continue;
      n++;
      assert.match(h.body, /stillAllowed\(/, `${rel} ${h.method}: changes something without stillAllowed`);
      // any demoOk at all: language and appearance always; the sites route only for its read-only "check" action
      const ok = /demoOk:/.test(h.body);
      assert.equal(ok, rel === 'me/locale/route.ts' || rel === 'me/appearance/route.ts' || rel === 'abuse/route.ts' || rel === 'sites/route.ts' || rel === 'transfer/route.ts', `${rel} ${h.method}: demoOk only for language, appearance, the abuse report (writes nothing), the site check, and check and export of the settings`);
      if (rel === 'sites/route.ts') assert.match(h.body, /demoOk: b\.action === 'check' \}/, 'sites: demoOk only for "check"');
      else if (rel === 'transfer/route.ts') assert.match(h.body, /demoOk: b\.action === 'check' \|\| \(b\.action === 'export' && b\.complete !== true\) \|\| b\.action === 'release' \}/, 'transfer: demoOk only for what changes nothing');
      else if (ok) assert.match(h.body, /demoOk:\s*true/);
    }
  }
  assert.ok(n >= 20, `only ${n} write handlers found`);
  // the per-handler split really separates handlers: a second handler without the check is caught
  const two = handlers('export async function POST() { await stillAllowed(u, {}); }\nexport async function DELETE() { run(); }');
  assert.deepEqual(two.map((h) => /stillAllowed\(/.test(h.body)), [true, false]);
  assert.match(fs.readFileSync(path.join(APP, 'lib', 'link-pages.ts'), 'utf8'), /if \(isDemo\(\)\) return fail\(t\('demo\.blocked'\), 403\)/);
});

// ── demo data and real data never mix ──
const realDb = () => {
  const d = freshDb();
  d.prepare("INSERT INTO users(email, pw_hash, must_change, created_at, updated_at, role_id) VALUES ('admin@example.org', 'scrypt$x', 0, 1, 1, 1)").run();
  d.prepare("INSERT INTO requests(ts, ip, status) VALUES (?, '198.51.100.9', 200)").run(NOW - 1000);
  return d;
};
const counts = (d: DatabaseSync) => ['users', 'requests', 'waf', 'f2b_events', 'settings', 'audit'].map((t) => (d.prepare(`SELECT COUNT(*) AS n FROM ${t}`).get() as { n: number }).n);
const ON = { DEMO_MODE: '1' };

test('demo mode on a database with real data: refused, nothing added (I-1)', () => {
  const d = realDb();
  const before = counts(d);
  assert.equal(demoConflict(d, ON), 'real-data-in-demo');
  assert.deepEqual(prepareDemo(d, NOW, ON, 0.02), { status: 'refused' });
  assert.deepEqual(counts(d), before);
  assert.equal(hasDemoMarker(d), false);
  // without the demo the same database is fine
  assert.equal(demoConflict(d, {}), null);
});

test('a demo database without DEMO_MODE refuses sign-in; no demo account is made (I-2)', () => {
  const d = freshDb();
  assert.equal(prepareDemo(d, NOW, ON, 0.02).status, 'seeded');
  assert.equal(hasDemoMarker(d), true);
  assert.equal(demoConflict(d, ON), null);
  for (const env of [{}, { DEMO_MODE: '0' }, { DEMO_MODE: 'true' }]) {
    assert.equal(demoConflict(d, env), 'demo-data-without-demo');
    assert.deepEqual(prepareDemo(d, NOW, env, 0.02), { status: 'refused' });
  }
  // an empty database without DEMO_MODE gets nothing from the demo
  const e = freshDb();
  assert.deepEqual(prepareDemo(e, NOW, {}, 0.02), { status: 'refused' });
  assert.deepEqual(counts(e), [0, 0, 0, 0, 0, 0]);
  // the refusal sits where every sign-in and every session ends up (userById) and before the initial admin
  const auth = fs.readFileSync(path.join(APP, 'lib', 'auth.ts'), 'utf8');
  assert.match(auth, /export function userById\(id: number\): User \| null \{\n[^\n]*\n\s*if \(checkDemoConflict\(db\(\)\)\) return null;/);
  assert.match(auth, /export function seedAdmin\(\) \{\n\s*if \(checkDemoConflict\(db\(\)\)\) return;/);
});

test('demo database: kept while fresh, seeded again when stale', () => {
  const d = freshDb();
  const first = prepareDemo(d, NOW, ON, 0.02);
  assert.equal(first.status, 'seeded');
  const n = counts(d);
  const kept = prepareDemo(d, NOW + 3600000, ON, 0.02);
  assert.equal(kept.status, 'kept');
  assert.deepEqual(first.status !== 'refused' && kept.status !== 'refused' && kept.bans, first.status !== 'refused' && first.bans);
  assert.deepEqual(counts(d), n);
  const later = NOW + 2 * 86400000;
  const again = prepareDemo(d, later, ON, 0.02);
  assert.equal(again.status, 'seeded');
  assert.equal((d.prepare('SELECT COUNT(*) AS n FROM users').get() as { n: number }).n, 3);
  const newest = (d.prepare('SELECT MAX(ts) AS t FROM requests').get() as { t: number }).t;
  assert.ok(newest > later - 3600000 && newest <= later);
  assert.ok((d.prepare('SELECT MIN(ts) AS t FROM requests').get() as { t: number }).t >= later - 15 * 86400000, 'old rows gone');
  assert.equal(hasDemoMarker(d), true);
});

test('startDemo with DEMO_MODE=1 on a real data folder: no seed, no files, no live data', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'demo-real-'));
  const real = new DatabaseSync(path.join(dir, 'monitor.db'));
  real.exec(SCHEMA); migrate(real, NOW);
  real.prepare("INSERT INTO users(email, pw_hash, must_change, created_at, updated_at, role_id) VALUES ('admin@example.org', 'scrypt$x', 0, 1, 1, 1)").run();
  real.close();
  const script = `
    const { startDemo } = await import(${JSON.stringify(path.join(APP, 'lib/demo.ts'))});
    startDemo();
    await new Promise((r) => setTimeout(r, 4500));`;
  const out = execFileSync(process.execPath, ['--experimental-strip-types', '--disable-warning=ExperimentalWarning', '--input-type=module', '-e', script],
    { env: { PATH: process.env.PATH ?? '', DATA_DIR: dir, DEMO_MODE: '1' }, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
  void out;
  const d = new DatabaseSync(path.join(dir, 'monitor.db'));
  assert.deepEqual(counts(d), [1, 0, 0, 0, 0, 0]);
  d.close();
  assert.equal(fs.existsSync(path.join(dir, 'demo-edge')), false);
});

test('the older week is 5–15 % below the last week (realistic weekly comparison)', () => {
  const d = freshDb();
  seedDb(d, { now: NOW, scale: 0.3 });
  const n = (from: number, to: number) => (d.prepare('SELECT COUNT(*) AS n FROM requests WHERE ts >= ? AND ts < ?').get(from, to) as { n: number }).n;
  const recent = n(NOW - 7 * 86400000, NOW), old = n(NOW - 14 * 86400000, NOW - 7 * 86400000);
  assert.ok(old <= recent * 0.95 && old >= recent * 0.85, `${old} vs ${recent}`);
});

test('demo certificates parse and are not self-signed', () => {
  const c = new crypto.X509Certificate(demoCertificate(['app.example.com'], NOW - 86400000, NOW + 60 * 86400000));
  assert.equal(c.subject, 'CN=app.example.com');
  assert.notEqual(c.issuer, c.subject);
  assert.equal(Date.parse(c.validTo), Math.floor((NOW + 60 * 86400000) / 1000) * 1000);
  assert.ok(c.checkHost('app.example.com'));
});

test('notifications in the demo: the channels pass the channel rules, the deliveries, health.json shows each state', async () => {
  const { readConfig } = await import('../lib/notify/config.ts');
  const { recentNotifications, lastDeliveries } = await import('../lib/notify/recent.ts');
  const { demoHealth } = await import('../lib/demo-data.ts');
  const { siteHealth } = await import('../lib/sites-view.ts');
  const d = freshDb();
  seedConfig(d, { now: NOW, hash: () => 'x', password: 'p', bans: { temporary: [], permanent: [], manual: [], bips: [] } });
  const get = (k: string) => (d.prepare('SELECT value FROM settings WHERE key = ?').get(k) as { value: string } | undefined)?.value ?? null;
  const cfg = readConfig(get);
  assert.deepEqual(cfg.channels.map((c) => [c.name, c.kind]), [['Ops mail', 'email'], ['Phone', 'ntfy'], ['Chat hook', 'webhook']]);
  assert.equal(cfg.channels[1].ntfy?.hasToken, true);
  const rows = recentNotifications(d);
  assert.equal(rows.length, 12);
  assert.ok(rows.some((r) => r.status === 'digested') && rows.some((r) => r.status === 'failed') && rows.some((r) => r.status === 'pending'));
  assert.equal(lastDeliveries(d).get('demo-hook')?.error, 'connection');
  const h = demoHealth(NOW, NOW - 7 * 60000);
  assert.equal(siteHealth(h as never, 'app', NOW)?.state, 'up');
  assert.equal(siteHealth(h as never, 'shop', NOW)?.state, 'down');
  assert.equal(siteHealth(h as never, 'api', NOW), null);
});

test('demo certificates always parse: the serial number is a positive minimal DER integer (500 in a row)', () => {
  for (let i = 0; i < 500; i++) {
    const c = new crypto.X509Certificate(demoCertificate(['loop.example.com'], NOW - 86400000, NOW + 86400000));
    const first = parseInt(c.serialNumber.slice(0, 2), 16);
    assert.ok(c.serialNumber.length === 24 && first >= 0x01 && first <= 0x7f, c.serialNumber);
  }
});
