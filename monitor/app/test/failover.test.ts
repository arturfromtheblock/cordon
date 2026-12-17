// DNS failover: input rules, observation, decision (lib/failover.ts), one run against a fake deSEC (lib/failover-run.ts)
// and the store (lib/failover-store.ts). Addresses are documentation ranges only.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { SCHEMA } from '../lib/db.ts';
import { migrate, ROLE_ADMIN } from '../lib/schema.ts';
import {
  BACK_AFTER_MS, CHECK_MS, DESEC_API, EMPTY_STATE, RECONCILE_MS, SWITCH_AFTER,
  checkConfig, nextStreak, observe, parseConfig, parseState, publicV4, retryAfter, subName, wanted, zoneName,
  type FailoverConfig, type FailoverState,
} from '../lib/failover.ts';
import { askAddress, type Http, type HttpAnswer } from '../lib/failover-desec.ts';
import { step } from '../lib/failover-run.ts';
import { failoverView } from '../lib/failover-view.ts';
import { failoverFinding } from '../lib/notify/rules.ts';
import { makeT } from '../lib/i18n/index.ts';
import { failoverToken, hasFailoverToken, readFailoverConfig, readFailoverState, saveFailover, writeFailoverState } from '../lib/failover-store.ts';

const MAIN = '203.0.113.10', BACKUP = '198.51.100.20', OTHER = '192.0.2.99';
const KEY = Buffer.alloc(32, 7).toString('base64');
const TOKEN = 'abcdefghijklmnopqrstuvwxyz12';
const CFG: FailoverConfig = { enabled: true, mode: 'auto', mainIp: MAIN, failoverIp: BACKUP, domain: 'acme.example.com', subname: 'edge' };

// ── input rules ──

test('public IPv4 only: private, reserved, multicast, leading zeros and IPv6 are refused', () => {
  assert.equal(publicV4(` ${MAIN} `), MAIN);
  for (const bad of ['10.0.0.1', '192.168.1.1', '172.16.0.1', '100.64.0.1', '127.0.0.1', '169.254.1.1', '0.0.0.0', '224.0.0.1', '255.255.255.255',
    '203.0.113.010', '2001:db8::1', 'example.com', '', null, 5]) assert.equal(publicV4(bad), null, String(bad));
});

test('zone and record names: lower-cased labels, no apex record, no odd characters', () => {
  assert.equal(zoneName('ACME.Example.com.'), 'acme.example.com');
  assert.equal(zoneName('com'), null);
  assert.equal(zoneName('a_b.example.com'), null);
  assert.equal(zoneName('-a.example.com'), null);
  assert.equal(subName('edge'), 'edge');
  assert.equal(subName('Edge.Lines'), 'edge.lines');
  for (const bad of ['', '@', '*', 'a/b', '../x', 'a b', 'x'.repeat(64)]) assert.equal(subName(bad), null, bad);
});

test('checkConfig: switched on needs every value and a token; switched off may be empty', () => {
  const ok = checkConfig({ ...CFG, token: TOKEN }, false);
  assert.ok('config' in ok);
  assert.deepEqual(ok.config, CFG);
  assert.equal(ok.token, TOKEN);
  assert.deepEqual(checkConfig({ ...CFG }, false), { problem: 'token' });
  assert.ok('config' in checkConfig({ ...CFG }, true), 'stored token is enough');
  assert.deepEqual(checkConfig({ ...CFG, failoverIp: MAIN }, true), { problem: 'sameIp' });
  assert.deepEqual(checkConfig({ ...CFG, mainIp: '10.0.0.1' }, true), { problem: 'mainIp' });
  assert.deepEqual(checkConfig({ ...CFG, mode: 'other' }, true), { problem: 'mode' });
  assert.deepEqual(checkConfig({ ...CFG, token: 'short' }, true), { problem: 'token' });
  assert.deepEqual(checkConfig({ ...CFG, token: `${TOKEN}\nx` }, true), { problem: 'token' });
  const off = checkConfig({ enabled: false }, false);
  assert.ok('config' in off);
  assert.equal(off.config.enabled, false);
  assert.deepEqual(checkConfig({ enabled: false, mainIp: '10.0.0.1' }, false), { problem: 'mainIp' }, 'what is there must be valid');
  const yes = checkConfig({ ...CFG, enabled: 'yes' }, true);
  assert.ok('config' in yes && yes.config.enabled === false, 'only true switches it on');
});

test('stored values: unreadable config is off, unreadable state is empty', () => {
  assert.equal(parseConfig('{').enabled, false);
  assert.equal(parseConfig(JSON.stringify({ ...CFG, mainIp: '10.0.0.1' })).enabled, false);
  assert.deepEqual(parseConfig(JSON.stringify(CFG)), CFG);
  assert.deepEqual(parseState('nope'), EMPTY_STATE);
  const s = parseState(JSON.stringify({ line: 'failover', dnsIp: BACKUP, streak: { line: 'main', count: 2, since: 5 }, error: 'evil', failures: -3 }));
  assert.equal(s.line, 'failover');
  assert.deepEqual(s.streak, { line: 'main', count: 2, since: 5 });
  assert.equal(s.error, null);
  assert.equal(s.failures, 0);
});

// ── observation and decision ──

test('observe: agreeing answers of a configured address; anything else is unclear', () => {
  assert.equal(observe([MAIN, MAIN], CFG), 'main');
  assert.equal(observe([BACKUP, null], CFG), 'failover', 'one service down: the other one counts');
  assert.equal(observe([MAIN, BACKUP], CFG), 'unclear', 'disagreement');
  assert.equal(observe([OTHER, OTHER], CFG), 'unclear', 'neither address');
  assert.equal(observe([null, null], CFG), 'unclear');
  assert.equal(observe(['nonsense', MAIN], CFG), 'main');
});

test('streak: counts agreeing checks, restarts on a change, ends on unclear', () => {
  let s = nextStreak(null, 'failover', 1000);
  s = nextStreak(s, 'failover', 2000);
  assert.deepEqual(s, { line: 'failover', count: 2, since: 1000 });
  assert.deepEqual(nextStreak(s, 'main', 3000), { line: 'main', count: 1, since: 3000 });
  assert.equal(nextStreak(s, 'unclear', 3000), null);
});

test('wanted: failover after three checks, back to main only after ten stable minutes', () => {
  const t0 = 1_000_000;
  assert.equal(wanted('auto', 'main', { line: 'failover', count: SWITCH_AFTER - 1, since: t0 }, t0), null);
  assert.equal(wanted('auto', 'main', { line: 'failover', count: SWITCH_AFTER, since: t0 }, t0), 'failover');
  assert.equal(wanted('auto', 'failover', { line: 'failover', count: 9, since: t0 }, t0), null, 'already there');
  assert.equal(wanted('auto', 'failover', { line: 'main', count: 5, since: t0 }, t0 + BACK_AFTER_MS - 1), null);
  assert.equal(wanted('auto', 'failover', { line: 'main', count: 20, since: t0 }, t0 + BACK_AFTER_MS), 'main');
  assert.equal(wanted('auto', null, { line: 'main', count: SWITCH_AFTER, since: t0 }, t0), 'main', 'unknown record: the line seen three times');
  assert.equal(wanted('auto', null, null, t0), null);
  assert.equal(wanted('failover', 'main', null, t0), 'failover', 'set by hand');
  assert.equal(wanted('main', 'main', { line: 'failover', count: 9, since: t0 }, t0), null, 'by hand wins over the checks');
});

test('retryAfter: 30 s, 1 min, 2 min, then 5 min; a longer Retry-After wins, capped at an hour', () => {
  assert.deepEqual([1, 2, 3, 4, 9].map((n) => retryAfter(n, 0)), [30_000, 60_000, 120_000, 300_000, 300_000]);
  assert.equal(retryAfter(1, 0, 90), 90_000);
  assert.equal(retryAfter(1, 0, 99999), 3600_000);
  assert.equal(retryAfter(4, 0, 10), 300_000);
});

// ── one run against a fake deSEC ──

/** fake network: the address services answer `ip`, deSEC keeps one record */
function fakeNet(opts: { ip: () => string | null; record?: string[] | null; status?: number; zone?: boolean; minTtl?: number }) {
  const calls: { method: string; url: string; headers: Record<string, string>; body?: string }[] = [];
  let record = opts.record === undefined ? [MAIN] : opts.record;
  const zone = opts.zone ?? true;
  const http: Http = async (req) => {
    calls.push(req);
    const ans = (status: number, body: unknown = '', retryAfter: number | null = null): HttpAnswer => ({ status, body: typeof body === 'string' ? body : JSON.stringify(body), retryAfter });
    if (!req.url.startsWith(DESEC_API)) { const ip = opts.ip(); return ip ? ans(200, `${ip}\n`) : ans(503); }
    assert.equal(req.headers.authorization, `Token ${TOKEN}`);
    if (opts.status) return ans(opts.status, 'remote text with secrets', opts.status === 429 ? 120 : null);
    const rr = `${DESEC_API}/domains/acme.example.com/rrsets/edge/A/`;
    if (req.url === `${DESEC_API}/domains/acme.example.com/`) return zone ? ans(200, { name: 'acme.example.com', minimum_ttl: opts.minTtl ?? 900 }) : ans(404);
    if (req.method === 'GET' && req.url === rr) return record ? ans(200, { records: record }) : ans(404);
    if (req.method === 'PATCH' && req.url === rr) {
      if (!record) return ans(404);
      record = JSON.parse(req.body ?? '{}').records; return ans(200, { records: record });
    }
    if (req.method === 'POST' && req.url === `${DESEC_API}/domains/acme.example.com/rrsets/`) {
      const b = JSON.parse(req.body ?? '{}');
      assert.deepEqual({ subname: b.subname, type: b.type, ttl: b.ttl }, { subname: 'edge', type: 'A', ttl: opts.minTtl ?? 900 });
      record = b.records; return ans(201, b);
    }
    return ans(400);
  };
  return { http, calls, record: () => record };
}

const SRC = ['https://ip-a.test/', 'https://ip-b.test/'];

test('main line fails: three checks, then the record points at the failover line; back after ten minutes', async () => {
  let ip = MAIN;
  const net = fakeNet({ ip: () => ip });
  let s: FailoverState = { ...EMPTY_STATE };
  let now = 1_000_000;
  const run = async () => { const r = await step(CFG, TOKEN, s, net.http, now, { sources: SRC }); s = r.state; now += CHECK_MS; return r; };
  await run();
  assert.equal(s.line, 'main', 'record read on the first run');
  ip = BACKUP;
  assert.equal((await run()).switched, null);
  assert.equal((await run()).switched, null);
  const r = await run();
  assert.deepEqual(r.switched, { from: 'main', to: 'failover', by: 'auto' });
  assert.deepEqual(net.record(), [BACKUP]);
  ip = MAIN;
  const first = now;
  while (now - first < BACK_AFTER_MS) assert.equal((await run()).switched, null, 'not before ten minutes');
  const back = await run();
  assert.deepEqual(back.switched, { from: 'failover', to: 'main', by: 'auto' });
  assert.deepEqual(net.record(), [MAIN]);
  assert.equal(s.error, null);
});

test('a single unclear check during the ten minutes starts them again', async () => {
  let ip: string | null = MAIN;
  const net = fakeNet({ ip: () => ip, record: [BACKUP] });
  let s: FailoverState = { ...EMPTY_STATE };
  let now = 0;
  const run = async () => { const r = await step(CFG, TOKEN, s, net.http, now, { sources: SRC }); s = r.state; now += CHECK_MS; return r; };
  for (let i = 0; i < 15; i++) await run();
  ip = OTHER;
  await run();
  ip = MAIN;
  for (let i = 0; i < 15; i++) assert.equal((await run()).switched, null);
  assert.deepEqual(net.record(), [BACKUP]);
});

test('missing record is created with the zone minimum TTL; a missing zone is reported as not found', async () => {
  const net = fakeNet({ ip: () => MAIN, record: null, minTtl: 3600 });
  let s: FailoverState = { ...EMPTY_STATE };
  for (let i = 0; i < SWITCH_AFTER; i++) s = (await step(CFG, TOKEN, s, net.http, i * CHECK_MS, { sources: SRC })).state;
  assert.deepEqual(net.record(), [MAIN]);
  assert.equal(s.line, 'main');
  const noZone = fakeNet({ ip: () => MAIN, record: null, zone: false });
  const r = await step(CFG, TOKEN, { ...EMPTY_STATE }, noZone.http, 0, { sources: SRC });
  assert.equal(r.state.error, 'dns_not_found');
});

test('deSEC errors: category only, backoff, Retry-After on 429, nothing written while waiting', async () => {
  for (const [status, cat] of [[401, 'dns_auth'], [403, 'dns_auth'], [429, 'dns_rate'], [500, 'dns_connection'], [400, 'dns_rejected']] as const) {
    const net = fakeNet({ ip: () => BACKUP, status });
    const r = await step(CFG, TOKEN, { ...EMPTY_STATE }, net.http, 0, { sources: SRC });
    assert.equal(r.state.error, cat, String(status));
    assert.equal(r.state.failures, 1);
    assert.equal(r.state.retryAt, status === 429 ? 120_000 : 30_000);
    assert.ok(!JSON.stringify(r.state).includes('secrets'), 'no remote text in the state');
    const waiting = fakeNet({ ip: () => BACKUP });
    const r2 = await step(CFG, TOKEN, r.state, waiting.http, 10_000, { sources: SRC });
    assert.equal(waiting.calls.filter((c) => c.url.startsWith(DESEC_API)).length, 0, 'no deSEC call before retryAt');
    assert.equal(r2.state.failures, 1);
  }
});

test('no token, unreadable token, switched off: nothing is sent to deSEC', async () => {
  const net = fakeNet({ ip: () => BACKUP });
  const r = await step(CFG, { error: 'no_secret' }, { ...EMPTY_STATE }, net.http, 0, { sources: SRC });
  assert.equal(r.state.error, 'no_secret');
  const off = await step({ ...CFG, enabled: false }, TOKEN, { ...EMPTY_STATE }, net.http, 0, { sources: SRC });
  assert.deepEqual(off.state, EMPTY_STATE);
  assert.equal(net.calls.filter((c) => c.url.startsWith(DESEC_API)).length, 0);
});

test('address services down: error ip_sources, the record stays', async () => {
  const net = fakeNet({ ip: () => null, record: [MAIN] });
  let s: FailoverState = { ...EMPTY_STATE };
  for (let i = 0; i < 5; i++) s = (await step(CFG, TOKEN, s, net.http, i * CHECK_MS, { sources: SRC })).state;
  assert.equal(s.error, 'ip_sources');
  assert.deepEqual(net.record(), [MAIN]);
});

test('set by hand: written at once and kept, also against the checks; a record changed at deSEC is put back on the next reading', async () => {
  const net = fakeNet({ ip: () => MAIN, record: [MAIN] });
  const manual = { ...CFG, mode: 'failover' as const };
  let r = await step(manual, TOKEN, { ...EMPTY_STATE }, net.http, 0, { sources: SRC });
  assert.deepEqual(r.switched, { from: 'main', to: 'failover', by: 'manual' });
  for (let i = 1; i < 5; i++) { r = await step(manual, TOKEN, r.state, net.http, i * CHECK_MS, { sources: SRC }); assert.equal(r.switched, null); }
  const changed = fakeNet({ ip: () => MAIN, record: [OTHER] });
  const auto = await step(CFG, TOKEN, { ...r.state }, changed.http, RECONCILE_MS + 1, { sources: SRC });
  assert.deepEqual(auto.switched, { from: null, to: 'main', by: 'auto' }, 'foreign address read back, main line seen: put back');
  assert.deepEqual(changed.record(), [MAIN]);
});

test('askAddress takes a plain IPv4 answer only', async () => {
  const h = (status: number, body: string): Http => async () => ({ status, body, retryAfter: null });
  assert.equal(await askAddress(h(200, `${MAIN}\n`), 'https://x.test/'), MAIN);
  for (const [st, b] of [[200, '<html>'], [200, `${MAIN} ${MAIN}`], [500, MAIN], [200, '2001:db8::1']] as const) assert.equal(await askAddress(h(st, b), 'https://x.test/'), null);
  assert.equal(await askAddress(async () => { throw new Error('x'); }, 'https://x.test/'), null);
});

// ── store ──

function freshDb(): DatabaseSync {
  const d = new DatabaseSync(':memory:');
  d.exec(SCHEMA);
  migrate(d);
  d.prepare('INSERT INTO users(id, email, pw_hash, must_change, created_at, updated_at, role_id) VALUES (1, ?, ?, 0, 0, 0, ?)').run('a@example.test', 'x', ROLE_ADMIN);
  d.prepare('INSERT INTO users(id, email, pw_hash, must_change, created_at, updated_at, role_id) VALUES (2, ?, ?, 0, 0, 0, NULL)').run('b@example.test', 'x');
  return d;
}

test('store: token sealed and write-only, a moved record resets the state', () => {
  const d = freshDb();
  assert.throws(() => saveFailover(d, 2, CFG, TOKEN, KEY), /not_admin|admin/i, 'only an active admin');
  assert.equal(hasFailoverToken(d), false);
  assert.deepEqual(failoverToken(d, KEY), { error: 'no_token' });
  saveFailover(d, 1, CFG, TOKEN, KEY);
  const raw = (d.prepare("SELECT value FROM settings WHERE key = 'failover:token'").get() as { value: string }).value;
  assert.ok(!raw.includes(TOKEN), 'sealed');
  assert.equal(failoverToken(d, KEY), TOKEN);
  assert.deepEqual(failoverToken(d, Buffer.alloc(32, 8).toString('base64')), { error: 'no_secret' });
  assert.deepEqual(readFailoverConfig(d), CFG);
  writeFailoverState(d, { ...EMPTY_STATE, line: 'failover', dnsIp: BACKUP });
  saveFailover(d, 1, { ...CFG, mode: 'main' }, undefined, KEY);
  assert.equal(readFailoverState(d).line, 'failover', 'mode change keeps the state');
  saveFailover(d, 1, { ...CFG, subname: 'other' }, undefined, KEY);
  assert.equal(readFailoverState(d).line, null, 'new record: unknown again');
});

test('notification finding: active on the failover line, recovery on the main line, nothing when off or unknown', () => {
  assert.deepEqual(failoverFinding(null), []);
  assert.deepEqual(failoverFinding({ enabled: false, line: 'failover' }), []);
  assert.deepEqual(failoverFinding({ enabled: true, line: null }), []);
  assert.equal(failoverFinding({ enabled: true, line: 'failover' })[0].active, true);
  assert.equal(failoverFinding({ enabled: true, line: 'main' })[0].active, false);
  assert.equal(failoverFinding({ enabled: true, line: 'main' })[0].event, 'dns_failover');
});

test('settings view: status words, streak, error text, never the token', () => {
  const en = makeT('en');
  const off = failoverView({ ...CFG, enabled: false }, EMPTY_STATE, true, true, en);
  assert.equal(off.status.line, 'Off');
  assert.equal(off.status.tone, 'neutral');
  const st = { ...EMPTY_STATE, line: 'main' as const, dnsIp: MAIN, lastCheck: Date.now() - 5000, streak: { line: 'failover' as const, count: 2, since: Date.now() } };
  const on = failoverView(CFG, st, true, true, en);
  assert.equal(on.status.line, 'Main line');
  assert.equal(on.status.tone, 'ok');
  assert.match(on.status.streak ?? '', /Failover line seen 2 of 3 times/);
  assert.ok(!JSON.stringify(on).includes('token"'), 'no token field');
  const bad = failoverView(CFG, { ...st, error: 'dns_auth', retryAt: null }, true, true, makeT('de'));
  assert.equal(bad.status.tone, 'bad');
  assert.match(bad.status.error ?? '', /deSEC hat den Token abgelehnt/);
});
