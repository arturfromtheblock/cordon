// Bans › Attack protection: the checks (shared cases with the agent), the figures, the decision of the automatic, its look
// at the traffic, the change logic, the finding of the notification. Invented data only.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import { checkMinutes, checkProtect, cleanProtect, decide, protectDefaultView, ProtectError, protectMessage, type ProtectView } from '../lib/protect.ts';
import * as L from '../lib/protect-limits.ts';
import { busiestMinute, requestsLastMinute } from '../lib/protect-traffic.ts';
import { runProtectOp } from '../lib/protect-run.ts';
import { protectLook, type AutoState } from '../lib/protect-tick.ts';
import type { DtAgentAnswer } from '../lib/detect-run.ts';
import { attackFinding } from '../lib/notify/rules.ts';
import { makeT } from '../lib/i18n/index.ts';
import { SCHEMA } from '../lib/db.ts';
import { migrate } from '../lib/schema.ts';

const NOW = Date.parse('2026-12-20T10:00:00Z'), MIN = 60000;
const CASES = JSON.parse(readFileSync(new URL('./fixtures/protect-cases.json', import.meta.url), 'utf8')) as { ok: { in: unknown; out: unknown }[]; bad: { in: unknown; error: string }[] };
const at = (ms: number) => new Date(ms).toISOString();
const view = (o: Partial<ProtectView> = {}, set: Partial<L.ProtectSet> = {}): ProtectView => ({ ...protectDefaultView(), ...o, set: { ...L.PROTECT_DEFAULT, skipSites: [], ...set } });
const on = (until: number | null, auto: boolean) => ({ since: at(NOW - MIN), until: until === null ? null : at(until), auto, by: null });

test('the same rules, limits and messages as the agent; everything is off by default', async () => {
  for (const c of CASES.ok) assert.deepEqual(checkProtect(c.in), c.out);
  for (const c of CASES.bad) {
    assert.throws(() => checkProtect(c.in), (e) => e instanceof ProtectError && e.message === c.error, JSON.stringify(c.in));
    assert.notEqual(protectMessage(c.error, makeT('de').t), c.error, 'translated');
  }
  for (const bad of [0, 4, 1441, '60', undefined]) assert.throws(() => checkMinutes(bad), ProtectError);
  for (const d of L.DURATIONS) assert.equal(checkMinutes(d), d);
  const a = (await import(new URL('../../control/protect.mjs', import.meta.url).href)) as Record<string, unknown>;
  for (const k of ['DROP_MODES', 'RATE_MIN', 'RATE_MAX', 'RATE_DEFAULT', 'MAX_SKIP', 'MINUTES_MIN', 'MINUTES_MAX', 'AUTO_MIN', 'PAUSE_MIN'] as const) assert.deepEqual(a[k], L[k], k);
  assert.deepEqual(L.PROTECT_DEFAULT, { auto: false, perMinute: 3000, skipSites: [], drop: 'off' });
});

test('cleanProtect: answer of the agent and protect.json; an attack mode whose time is up is off', () => {
  const raw = { ...L.PROTECT_DEFAULT, attack: { since: at(NOW - MIN), until: at(NOW + MIN), auto: true, by: 'Cordon' }, dropping: { on: true, running: true, figures: { networks: 7, busy: 'x' } }, updated: at(NOW), updatedBy: 'a@example.com' };
  const v = cleanProtect(raw, NOW)!;
  assert.deepEqual([v.attack?.auto, v.dropping.networks, v.dropping.busy, v.updatedBy], [true, 7, null, 'a@example.com']);
  assert.equal(cleanProtect(raw, NOW + MIN)!.attack, null);
  assert.equal(cleanProtect({ ...raw, attack: { since: 'x', until: null } }, NOW)!.attack, null);
  assert.ok(cleanProtect({ ...raw, attack: { ...raw.attack, until: null } }, NOW + 1e12)!.attack);
  assert.equal(cleanProtect({ error: 'x' }, NOW), null);
});

test('decide: two looks in a row, renewed while half the limit keeps coming, never against a hand', () => {
  const v = view({}, { auto: true, perMinute: 1000 });
  assert.deepEqual(decide(v, 999, 1, NOW), { act: null, hot: 0 });
  assert.deepEqual(decide(v, 1000, 0, NOW), { act: null, hot: 1 });
  assert.deepEqual(decide(v, 1000, 1, NOW), { act: 'start', hot: 2 });
  assert.equal(decide(view({}, { perMinute: 1000 }), 1e6, 5, NOW).act, null, 'automatic off');
  assert.equal(decide({ ...v, pausedUntil: at(NOW + MIN) }, 5000, 5, NOW).act, null, 'paused');
  assert.equal(decide({ ...v, attack: on(NOW + 15 * MIN, true) }, 5000, 5, NOW).act, null, 'renewed only once a minute');
  assert.equal(decide({ ...v, attack: on(NOW + 14 * MIN, true) }, 500, 0, NOW).act, 'renew');
  assert.equal(decide({ ...v, attack: on(NOW + 14 * MIN, true) }, 499, 0, NOW).act, null);
  for (const until of [NOW + MIN, null]) assert.equal(decide({ ...v, attack: on(until, false) }, 5000, 5, NOW).act, null, 'by hand');
});

function database(rows: { ago: number; n?: number; status?: number; cc?: string | null; allow?: string | null }[]): DatabaseSync {
  const d = new DatabaseSync(':memory:');
  d.exec(SCHEMA); migrate(d);
  const st = d.prepare('INSERT INTO requests(ts, ip, cc, method, uri, status, allow) VALUES (?, ?, ?, ?, ?, ?, ?)');
  for (const r of rows) for (let i = 0; i < (r.n ?? 1); i++) st.run(NOW - r.ago, '203.0.113.9', r.cc ?? null, 'GET', '/', r.status ?? 200, r.allow ?? null);
  return d;
}

test('figures: only what nginx has to work for, from the internet', () => {
  const d = database([{ ago: 1000, n: 5 }, { ago: 1000, n: 3, status: 429 }, { ago: 1000, n: 7, status: 444 }, { ago: 1000, n: 7, cc: 'LAN' }, { ago: 1000, n: 7, cc: 'VPN' }, { ago: 1000, n: 7, allow: 'r' }, { ago: MIN, n: 7 }, { ago: 3 * 3600000, n: 20 }, { ago: 25 * 3600000, n: 90 }]);
  assert.equal(requestsLastMinute(d, NOW), 8);
  assert.deepEqual(busiestMinute(d, NOW), { at: Math.floor((NOW - 3 * 3600000) / MIN) * MIN, n: 20 });
  assert.equal(busiestMinute(database([]), NOW), null);
});

test('automatic: switches on once, logs it and its end; not when switched off by hand; a failure is logged once', async () => {
  const log: unknown[][] = [], calls: unknown[] = [];
  let v: ProtectView | null = view({}, { auto: true, perMinute: 300 }), answer: DtAgentAnswer = { ok: true, status: 200, data: { ok: true, attack: { auto: true } } };
  const d = database([{ ago: 1000, n: 400 }]);
  const st: AutoState = { hot: 0, running: false, error: null };
  const look = () => protectLook(st, { read: () => v, d: () => d, now: () => NOW, log: () => {}, audit: (...a) => { log.push(a); }, agent: (async (_m: string, p: string, b: unknown) => { calls.push([p, b]); return answer; }) as never });
  await look(); assert.equal(calls.length, 0);
  await look();
  assert.deepEqual(calls, [['/protect/attack', { on: true, auto: true, minutes: 15, meta: { by: 'Cordon' } }]]);
  assert.deepEqual(log, [['Cordon', 'Attack mode on', '400 requests in one minute', null, true, 'threshold 300']]);
  v = view({ attack: on(NOW + 15 * MIN, true) }, { auto: true, perMinute: 300 }); await look();
  v = view({}, { auto: false }); await look();
  assert.deepEqual(log.at(-1), ['Cordon', 'Attack mode off', 'automatic', null, true, null]);
  // switched off by hand: the person is in the log already
  v = view({ attack: on(NOW + 15 * MIN, true) }, { auto: true, perMinute: 300 }); await look();
  v = view({ pausedUntil: at(NOW + MIN) }, { auto: true, perMinute: 300 }); await look();
  assert.equal(log.length, 2);
  // the agent refuses
  answer = { ok: false, status: 503, data: {} }; v = view({}, { auto: true, perMinute: 300 });
  await look(); await look(); await look();
  assert.deepEqual(log.slice(2).map((l) => [l[1], l[4], l[5]]), [['Attack mode on', false, 'agent answered 503']]);
  v = null; await look();
  assert.equal(st.hot, 0, 'nothing known, nothing done');
});

test('changes: password, permission at the last moment, log, messages; a damaged setting is repaired by saving', async () => {
  const log: unknown[][] = [], posts: unknown[] = [];
  let get: DtAgentAnswer = { ok: true, status: 200, data: { ...L.PROTECT_DEFAULT } }, post: DtAgentAnswer = { ok: true, status: 200, data: { ok: true } }, still = true;
  const op = (body: Record<string, unknown>, password = 'right') => runProtectOp({ password, ...body }, { id: 1, email: 'a@example.com' }, {
    agent: async (m, p, b) => { if (m === 'GET') return get; posts.push([p, b]); return post; }, passwordOk: (_i, p) => p === 'right', audit: (...a) => { log.push(a); }, now: () => new Date(NOW), stillHas: () => still,
  });
  const set = { op: 'set', auto: true, perMinute: 5000, skipSites: ['api'], drop: 'always' };
  assert.equal((await op(set, 'wrong')).status, 403);
  assert.equal((await op({ op: 'x' })).status, 400);
  assert.equal((await op({ ...set, perMinute: 1 })).status, 400);
  assert.equal((await op({ ...L.PROTECT_DEFAULT, op: 'set' })).status, 400, 'nothing changed');
  assert.deepEqual(posts, []);
  assert.equal((await op(set)).status, 200);
  assert.deepEqual(posts.pop(), ['/protect', { auto: true, perMinute: 5000, skipSites: ['api'], drop: 'always', meta: { by: 'a@example.com' } }]);
  assert.deepEqual(log.at(-1)!.slice(0, 5), ['a@example.com', 'Attack protection changed', 'automatic on, threshold 3000 → 5000 per minute, early drop always, left out: api', null, true]);
  assert.equal((await op({ op: 'attack', on: true, minutes: null, auto: true })).status, 200);
  assert.deepEqual(posts.pop(), ['/protect/attack', { on: true, minutes: null, meta: { by: 'a@example.com' } }], '"auto" never comes from the browser');
  assert.equal((await op({ op: 'attack', on: false })).status, 200);
  assert.equal((await op({ op: 'attack', on: true })).status, 400);
  get = { ok: false, status: 500, data: {} };
  assert.equal((await op({ ...L.PROTECT_DEFAULT, op: 'set' })).status, 200, 'repaired');
  get = { ok: false, status: 404, data: {} };
  assert.equal((await op(set)).status, 502, 'older agent');
  post = { ok: false, status: 409, data: { error: 'secret detail' } };
  const r = await op({ op: 'attack', on: true, minutes: 60 });
  assert.ok(r.status === 502 && !JSON.stringify(r.json).includes('secret'));
  still = false;
  assert.equal((await op({ op: 'attack', on: true, minutes: 60 })).status, 403);
});

test('notification: on, off, not known', () => {
  assert.deepEqual(attackFinding({ on: true, auto: true }), [{ event: 'attack_mode', subject: null, active: true, data: { auto: 1 } }]);
  assert.equal(attackFinding({ on: false, auto: false })[0].active, false);
  assert.deepEqual(attackFinding(null), []);
});
