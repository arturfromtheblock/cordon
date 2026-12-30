// The dashboard under a domain of its own (Settings › Access): one-time links, passkeys per address, the front door on the
// socket nginx uses (front-gate.mjs, launch.mjs) and the logic of /api/access.
import { after, before, beforeEach, test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn, type ChildProcess } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
// @ts-expect-error plain module of the front door, no types
import { domainOf, domainReader, frameworkHeader, openPath, sessionToken, signedIn } from '../front-gate.mjs';
import { ACCESS_LINK_MS, createAccessLink, dashboardDomain, linkDomain, peekAccessLink, redeemAccessLink } from '../lib/access.ts';
import { parseDevices, runAccess } from '../lib/access-run.ts';
import { SCHEMA } from '../lib/db.ts';
import { makeT } from '../lib/i18n/index.ts';
import { linkFor } from '../lib/links.ts';
import { addPasskey, passkeyCount, passwordSignInAllowed, removePasskey, setPasskeyRule } from '../lib/passkey-rule.ts';
import { RoleError } from '../lib/roles.ts';
import { migrate, ROLE_ADMIN } from '../lib/schema.ts';
import { checkSite, type Site } from '../lib/sites.ts';
import { toDashboardSite, toDraft } from '../lib/site-draft.ts';
import { runSitesAction, type SitesDeps } from '../lib/sites-run.ts';
import { createReset, setUserPassword } from '../lib/tokens.ts';

const HOST = 'cordon.example.com';
const DASH = { kind: 'dashboard', id: 'dashboard', enabled: true, domains: [HOST], waf: 'on', cert: 'shared' };
const F = JSON.parse(fs.readFileSync(new URL('./fixtures/site-cases.json', import.meta.url), 'utf8'));
let d: DatabaseSync, anna: number, ben: number;
const person = (email: string) => Number(d.prepare('INSERT INTO users(email, pw_hash, must_change, created_at, updated_at, role_id) VALUES (?,?,0,1,1,?)').run(email, 'scrypt$x', ROLE_ADMIN).lastInsertRowid);
const key = (id: string) => ({ id, publicKey: new Uint8Array([1]), counter: 0, transports: null, name: 'Phone' });
beforeEach(() => { d = new DatabaseSync(':memory:'); d.exec('PRAGMA foreign_keys = ON'); d.exec(SCHEMA); migrate(d); anna = person('anna@example.com'); ben = person('ben@example.com'); });

test('one-time link: one person, one domain, one use, 15 minutes; a new one replaces the old', () => {
  const now = 1e12, a = createAccessLink(d, { userId: anna, host: HOST }, now);
  assert.equal(a.expiresAt - now, ACCESS_LINK_MS); assert.ok(!JSON.stringify(d.prepare('SELECT * FROM access_links').all()).includes(a.token), 'only its hash is stored');
  assert.deepEqual(peekAccessLink(d, a.token, HOST, now), { userId: anna, email: 'anna@example.com' });
  for (const [tok, host, at] of [[a.token, 'other.example.com', now], [a.token, HOST, now + ACCESS_LINK_MS], [`${a.token}x`, HOST, now], ['', HOST, now], [null, HOST, now]] as const) assert.equal(peekAccessLink(d, tok, host, at), null);
  const b = createAccessLink(d, { userId: anna, host: HOST }, now); assert.equal(peekAccessLink(d, a.token, HOST, now), null);
  assert.equal(redeemAccessLink(d, b.token, HOST, ben, key('x'), now), false, 'not for somebody else'); assert.equal(redeemAccessLink(d, b.token, HOST, anna, key('k1'), now), true);
  assert.equal(redeemAccessLink(d, b.token, HOST, anna, key('k2'), now), false); assert.equal(peekAccessLink(d, b.token, HOST, now), null);
  assert.deepEqual({ ...d.prepare('SELECT id, rp FROM passkeys').get()! }, { id: 'k1', rp: HOST });
});

test('one-time link: gone for a locked person, after a new password and after a reset, which also removes the passkeys of the domain', () => {
  const link = () => createAccessLink(d, { userId: ben, host: HOST }).token;
  let tok = link(); d.prepare('UPDATE users SET disabled_at = 1 WHERE id = ?').run(ben); assert.equal(peekAccessLink(d, tok, HOST), null); assert.equal(redeemAccessLink(d, tok, HOST, ben, key('l')), false);
  d.prepare('UPDATE users SET disabled_at = NULL WHERE id = ?').run(ben); tok = link(); setUserPassword(d, ben, 'a-new-password-1'); assert.equal(peekAccessLink(d, tok, HOST), null);
  redeemAccessLink(d, link(), HOST, ben, key('dom')); addPasskey(d, { ...key('lan'), userId: ben }, ''); tok = link();
  createReset(d, { actorId: anna, userId: ben }); assert.equal(peekAccessLink(d, tok, HOST), null);
  assert.deepEqual(d.prepare('SELECT id FROM passkeys').all().map((r) => r.id), ['lan']);
});

test('a passkey of the domain opens nothing under the usual address, and the password alone replaces none', () => {
  for (const u of [anna, ben]) addPasskey(d, { ...key(`dom${u}`), userId: u, rp: HOST }, '');
  assert.equal(passkeyCount(d, anna), 1); assert.throws(() => setPasskeyRule(d, anna, ROLE_ADMIN, { on: true, available: true, viaPasskey: true }), (e: unknown) => e instanceof RoleError && e.code === 'passkey_missing');
  for (const u of [anna, ben]) addPasskey(d, { ...key(`lan${u}`), userId: u }, '');
  setPasskeyRule(d, anna, ROLE_ADMIN, { on: true, available: true, viaPasskey: true }); assert.equal(passwordSignInAllowed(d, anna), false);
  assert.equal(removePasskey(d, anna, `lan${anna}`), 'last'); assert.equal(removePasskey(d, anna, `dom${anna}`), 'removed', 'the one of the domain may go');
  d.prepare('DELETE FROM passkeys WHERE id = ?').run(`lan${ben}`); assert.equal(passwordSignInAllowed(d, ben), false, 'only a reset leads back in');
  assert.equal(removePasskey(d, ben, `dom${ben}`), 'last', 'without any the password would open the way to a new one');
  d.prepare("INSERT INTO sessions(id, user_id, created_at, expires_at, method) VALUES ('pw',?,1,9e15,'password')").run(ben);
  addPasskey(d, { ...key('dom-new'), userId: ben, rp: HOST }, 'pw'); assert.equal(d.prepare("SELECT method FROM sessions WHERE id = 'pw'").get()!.method, 'password', 'a passkey of the domain proves nothing here');
  assert.throws(() => addPasskey(d, { ...key('lan-new'), userId: ben }, 'pw'), /passkey/);
});

test('links to other people: the domain an admin is on, on a rented server the one there is, else the usual address', () => {
  const s = [checkSite(DASH)];
  assert.equal(linkDomain(null, false, s), null); assert.equal(linkDomain(null, true, s), HOST); assert.equal(linkDomain(HOST, false, []), HOST);
  assert.equal(linkDomain(null, true, [checkSite({ ...DASH, enabled: false })]), null); assert.equal(dashboardDomain(null), null);
  assert.equal(linkFor('invite', 't', '192.0.2.1', HOST), `https://${HOST}/invite#t`);
});

test('gate: domain from sites.json only while switched on', () => {
  assert.equal(domainOf(JSON.stringify({ version: 1, sites: [{ kind: 'login', enabled: true, domains: ['l.example.com'] }, DASH] })), HOST);
  for (const raw of ['', '{', 'null', '[]', JSON.stringify([{ ...DASH, enabled: false }]), JSON.stringify([{ ...DASH, enabled: 'true' }]), JSON.stringify([{ ...DASH, domains: ['a b'] }]), JSON.stringify([{ ...DASH, kind: undefined }])]) assert.equal(domainOf(raw), null, raw);
  assert.equal(domainReader('/does/not/exist')(), null);
});

test('gate: what answers without a session', () => {
  for (const u of ['/login', '/login?x=1', '/enroll', '/invite', '/reset', '/api/health', '/icon.svg', '/_next/static/chunks/a-1_b.js', '/_next/static/media/x.woff2']) assert.equal(openPath('GET', u), 'pass', u);
  for (const u of ['/', '/sites', '/settings?tab=access', '/login/', '/LOGIN', '/login%2f..', '/x/../login']) assert.equal(openPath('GET', u), 'login', u);
  for (const u of ['/api/sites', '/api/me/locale', '/_next/image?url=x', '/_next/data/x', '/_next/static/../../api/x', '/_next/static/./x', '/_next/static/%2e%2e/x', '/_next/static//x', '//login', 'http://x/login', '*', '']) assert.equal(openPath('GET', u), 'refuse', u);
  for (const u of ['/api/auth/passkey', '/api/enroll', '/api/invite', '/api/reset']) assert.equal(openPath('POST', u), 'pass', u);
  for (const u of ['/api/auth/login', '/login', '/', '/api/enroll/', '/api/passkeys', '/api/sites']) assert.equal(openPath('POST', u), 'refuse', u);
  for (const m of ['PUT', 'DELETE', 'PATCH', 'OPTIONS', 'TRACE']) assert.equal(openPath(m, '/api/enroll'), 'refuse', m);
  for (const h of ['rsc', 'next-action', 'next-router-state-tree', 'x-middleware-subrequest', 'x-nextjs-data', 'x-invoke-path', 'x-matched-path']) assert.ok(frameworkHeader(h), h);
  for (const h of ['content-type', 'cookie', 'origin', 'sec-fetch-site']) assert.ok(!frameworkHeader(h), h);
});

const TOKEN = 'abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG';
const addSession = (db: DatabaseSync, user: number, p: { via?: string | null; method?: string; until?: number } = {}) => {
  db.prepare('DELETE FROM sessions').run();
  db.prepare('INSERT INTO sessions(id, user_id, created_at, expires_at, method, via) VALUES (?,?,1,?,?,?)').run(crypto.createHash('sha256').update(TOKEN).digest('hex'), user, p.until ?? 9e15, p.method ?? 'passkey', p.via === undefined ? HOST : p.via);
};
test('gate: a session counts only with a passkey, under this domain, in time, for a person who is not locked', () => {
  const c = `theme=1; cordon_session=${TOKEN}`; addSession(d, anna); assert.equal(signedIn(d, c, HOST), true);
  assert.equal(signedIn(d, c, 'other.example.com'), false); assert.equal(signedIn(d, undefined, HOST), false); assert.equal(signedIn(null, c, HOST), false);
  for (const p of [{ via: null }, { method: 'password' }, { until: 5 }]) { addSession(d, anna, p); assert.equal(signedIn(d, c, HOST), false, JSON.stringify(p)); }
  addSession(d, anna); d.prepare('UPDATE users SET disabled_at = 1 WHERE id = ?').run(anna); assert.equal(signedIn(d, c, HOST), false);
  assert.equal(sessionToken(`cordon_session=${TOKEN}; cordon_session=${'b'.repeat(43)}`), null, 'two different ones'); assert.equal(sessionToken('xcordon_session=aaaaaaaaaaaaaaaaaaaaaaaaaa'), null);
});

// ── launch.mjs on the socket, with a stand-in for Next.js that shows what reached it ──
let dir: string, child: ChildProcess;
const at = (...p: string[]) => path.join(dir, ...p);
const ask = (o: { method?: string; path?: string; host?: string; headers?: Record<string, string>; body?: string } = {}) => new Promise<{ status: number; location?: string; seen: { headers: Record<string, string>; method: string } | null; hsts?: unknown }>((ok, no) => {
  const r = http.request({ socketPath: at('run', 'dashboard.sock'), method: o.method ?? 'GET', path: o.path ?? '/', headers: { host: o.host ?? HOST, 'x-real-ip': '198.51.100.7', ...o.headers } }, (res) => {
    let s = ''; res.on('data', (c) => { s += c; }); res.on('end', () => { let seen = null; try { const j = JSON.parse(s); seen = j.headers ? j : null; } catch { /* refused */ } ok({ status: res.statusCode!, location: res.headers.location, seen, hsts: res.headers['strict-transport-security'] }); });
  });
  r.on('error', no); r.end(o.body);
});
const list = (s: unknown[]) => { fs.writeFileSync(at('ctl', 'sites.json.t'), JSON.stringify({ version: 1, sites: s })); fs.renameSync(at('ctl', 'sites.json.t'), at('ctl', 'sites.json')); };
before(async () => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cordon-access-')); for (const x of ['run', 'ctl', 'data']) fs.mkdirSync(at(x));
  for (const f of ['launch.mjs', 'front-gate.mjs']) fs.copyFileSync(new URL(`../${f}`, import.meta.url), at(f));
  fs.writeFileSync(at('run', 'dashboard.sock'), 'left over'); // from a container that was killed
  fs.writeFileSync(at('server.js'), "require('node:http').createServer((q, r) => { q.resume(); q.on('end', () => { r.setHeader('content-type', 'application/json'); r.end(JSON.stringify({ headers: q.headers, method: q.method })); }); }).listen(Number(process.env.INTERNAL_PORT), '127.0.0.1');");
  const db = new DatabaseSync(at('data', 'monitor.db')); db.exec('PRAGMA journal_mode = WAL'); db.exec(SCHEMA); migrate(db);
  const id = Number(db.prepare("INSERT INTO users(email, pw_hash, must_change, created_at, updated_at, role_id) VALUES ('a@example.com','x',0,1,1,?)").run(ROLE_ADMIN).lastInsertRowid); addSession(db, id); db.close();
  list([DASH]);
  child = spawn(process.execPath, ['launch.mjs'], { cwd: dir, stdio: 'ignore', env: { PATH: process.env.PATH, INTERNAL_PORT: '13481', PUBLIC_HTTP_PORT: '18481', PUBLIC_HTTPS_PORT: '18444', MONITOR_IP: '172.30.250.10', DASHBOARD_SOCKET: at('run', 'dashboard.sock'), CORDON_CONTROL: at('ctl'), DATA_DIR: at('data') } });
  for (let i = 0; i < 100; i++) { try { if ((await ask()).status !== 502) return; } catch { /* not yet */ } await new Promise((r) => setTimeout(r, 50)); }
  throw new Error('launch.mjs did not start');
});
after(() => { child?.kill('SIGKILL'); fs.rmSync(dir, { recursive: true, force: true }); });
const SESSION = { cookie: `cordon_session=${TOKEN}` };

test('front door on the socket: closed without a session, only for its own name, socket for owner and group', async () => {
  assert.equal(fs.statSync(at('run', 'dashboard.sock')).mode & 0o777, 0o660);
  assert.deepEqual([(await ask()).status, (await ask()).location, (await ask({ path: '/api/sites' })).status, (await ask({ path: '/api/sites', method: 'POST', body: '{}' })).status], [302, '/login', 401, 401]);
  for (const host of ['localhost', '127.0.0.1', '172.30.250.10', 'other.example.com']) assert.equal((await ask({ host, path: '/login' })).status, 421, host);
  assert.equal((await ask({ path: '/sites', headers: { cookie: `cordon_session=${'x'.repeat(43)}` } })).status, 302);
});
test('front door on the socket: what Next.js gets', async () => {
  const forged = { 'x-cordon-via': 'evil.example', 'x-cordon-client-ip': '10.0.0.1', 'x-forwarded-host': 'evil.example', 'next-action': 'a'.repeat(40), rsc: '1', 'x-middleware-subrequest': 'middleware' };
  const open = await ask({ path: '/login', headers: forged }); assert.equal(open.status, 200); assert.equal(open.hsts, undefined, 'nginx sets it');
  const h = open.seen!.headers; assert.deepEqual([h['x-cordon-via'], h['x-cordon-client-ip'], h['x-forwarded-proto'], h['x-forwarded-host'], h['next-action'], h.rsc, h['x-middleware-subrequest'], h['x-real-ip']], [HOST, '198.51.100.7', 'https', undefined, undefined, undefined, undefined, undefined]);
  const inside = await ask({ path: '/sites', headers: { ...SESSION, rsc: '1' } }); assert.equal(inside.status, 200); assert.deepEqual([inside.seen!.headers.rsc, inside.seen!.headers['x-cordon-via']], ['1', HOST]);
  assert.equal((await ask({ path: '/api/enroll', method: 'POST', body: 'x'.repeat(70000) }).catch(() => ({ status: 413 }))).status, 413); assert.equal((await ask({ path: '/api/sites', method: 'POST', headers: SESSION, body: 'x'.repeat(70000) })).status, 200);
  // the other door never says that a request came through the domain
  const plain = await new Promise<string>((ok, no) => http.get({ host: '127.0.0.1', port: 18481, path: '/', headers: { host: 'localhost', 'x-cordon-via': HOST } }, (r) => { let s = ''; r.on('data', (c) => { s += c; }); r.on('end', () => ok(s)); }).on('error', no));
  assert.equal(JSON.parse(plain).headers['x-cordon-via'], undefined);
  assert.equal(await new Promise((ok, no) => http.get({ host: '127.0.0.1', port: 18481, path: '/', headers: { host: HOST } }, (r) => { r.resume(); ok(r.statusCode); }).on('error', no)), 421, 'the domain means nothing there');
});
test('front door on the socket: switched off or removed = closed at once, also for open sessions', async () => {
  for (const s of [[{ ...DASH, enabled: false }], []]) { list(s); assert.equal((await ask({ path: '/sites', headers: SESSION })).status, 421); assert.equal((await ask({ path: '/login' })).status, 421); }
  list([DASH]); assert.equal((await ask({ path: '/sites', headers: SESSION })).status, 200);
});

// ── /api/access ──
const U = { id: 7, email: 'ops@example.com' };
function deps(sites: Site[] = [], o: { answer?: (p: string, b: any) => any; stillHas?: boolean } = {}) {
  const calls: { p: string; body: any }[] = [], audits: unknown[][] = [];
  const x: SitesDeps = { t: makeT('en').t, passwordOk: (_i, pw) => pw === 'right', stillHas: () => o.stillHas ?? true, audit: (...a) => { audits.push(a); },
    agent: async (m, p, body: any) => {
      if (m === 'GET') return { ok: true, status: 200, data: { managed: true, sites, state: {}, error: null, sync: null } };
      calls.push({ p, body }); return o.answer?.(p, body) ?? { ok: true, status: 200, data: { ok: true, changed: true, site: body.site, state: null, deleted: true } };
    } };
  return { x, calls, audits };
}
test('/api/sites leaves the domain of the dashboard alone, /api/access touches nothing else', async () => {
  const dash = checkSite(DASH), shop = checkSite({ ...F.base, id: 'shop' });
  for (const b of [{ action: 'save', isNew: true, site: DASH }, { action: 'check', isNew: true, site: DASH }]) assert.equal((await runSitesAction({ ...b, password: 'right' }, U, deps([shop]).x)).status, 403);
  for (const b of [{ action: 'save', isNew: false, site: { ...F.base, id: 'dashboard', domains: ['z.example.com'] } }, { action: 'delete', id: 'dashboard' }]) { const m = deps([dash, shop]); assert.equal((await runSitesAction({ ...b, password: 'right' }, U, m.x)).status, 403); assert.equal(m.calls.length, 0); }
  let m = deps([shop]); assert.equal((await runAccess({ action: 'save', isNew: false, site: { ...F.base, id: 'shop' }, password: 'right' }, U, m.x)).status, 400); assert.equal(m.calls.length, 0);
  assert.equal((await runAccess({ action: 'delete', id: 'shop', password: 'right' }, U, m.x)).status, 404); assert.equal(m.calls.length, 0);
  assert.equal((await runAccess({ action: 'cert', id: 'shop', password: 'right' }, U, m.x)).status, 400);
  m = deps([dash, shop]); assert.equal((await runAccess({ action: 'delete', id: 'shop', password: 'right' }, U, m.x)).status, 200); assert.equal(m.calls[0].body.id, 'dashboard');
});
test('/api/access: saving needs password and admin, sends only what such a site has', async () => {
  for (const [password, stillHas, status] of [['wrong', true, 403], ['', true, 403], ['right', false, 403]] as const) { const m = deps([], { stillHas }); assert.equal((await runAccess({ action: 'save', isNew: true, site: DASH, password }, U, m.x)).status, status); assert.equal(m.calls.length, 0); }
  const m = deps(); assert.equal((await runAccess({ action: 'save', isNew: true, site: { ...DASH, deviceCert: true }, password: 'right' }, U, m.x)).status, 200);
  assert.equal(m.calls[0].body.site.kind, 'dashboard'); assert.equal(m.calls[0].body.site.deviceCert, true); assert.ok(!('upstream' in m.calls[0].body.site) && !('ingest' in m.calls[0].body.site));
  const form = toDashboardSite(toDraft(checkSite({ ...DASH, lanOnly: true })), true); assert.equal(checkSite(form).lanOnly, true); assert.equal(checkSite(form).deviceCert, true);
});
test('/api/access: device certificates pass through once and never into the log', async () => {
  const made = { ok: true, status: 200, data: { ok: true, device: {}, p12: 'QUJD', password: 'aaaaa-bbbbb' } };
  let m = deps([], { answer: () => made }); let r = await runAccess({ action: 'deviceAdd', name: ' Phone ', password: 'right' }, U, m.x);
  assert.deepEqual(r.json, { ok: true, p12: 'QUJD', password: 'aaaaa-bbbbb', name: 'Phone' }); assert.ok(!JSON.stringify(m.audits).includes('aaaaa') && !JSON.stringify(m.audits).includes('QUJD')); assert.deepEqual(m.calls[0].body, { name: 'Phone', by: U.email });
  m = deps([], { answer: () => made }); for (const b of [{ name: '' }, { name: 'x'.repeat(61) }, { name: 'a\nb' }]) assert.equal((await runAccess({ action: 'deviceAdd', ...b, password: 'right' }, U, m.x)).status, 400);
  assert.equal((await runAccess({ action: 'deviceAdd', name: 'x', password: 'no' }, U, m.x)).status, 403); assert.equal((await runAccess({ action: 'deviceRemove', serial: '../x', password: 'right' }, U, m.x)).status, 404); assert.equal(m.calls.length, 0);
  m = deps([], { answer: () => ({ ok: true, status: 200, data: { ok: true, p12: '<b>', password: 'x' } }) }); assert.equal((await runAccess({ action: 'deviceAdd', name: 'x', password: 'right' }, U, m.x)).status, 502);
  m = deps([], { answer: () => ({ ok: true, status: 200, data: { ok: true, removed: 'Phone' } }) }); r = await runAccess({ action: 'deviceRemove', serial: 'AB'.repeat(16), password: 'right' }, U, m.x); assert.equal(r.status, 200); assert.equal(m.audits[0][2], 'Phone');
  assert.equal(parseDevices({ devices: [{ serial: 'AB'.repeat(16), name: 'P', created: '2026-01-01T00:00:00Z', notAfter: '2028-01-01T00:00:00Z' }, { serial: 'x' }, null] }).length, 1); assert.deepEqual(parseDevices(null), []);
});
