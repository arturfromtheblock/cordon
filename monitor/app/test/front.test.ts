// Settings › System › Protection service in front: the checks (shared cases with the agent), where a domain leads, the daily
// list, the change logic. Invented data only; the networks of the service are the published ones the agent ships.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import * as F from '../lib/front.ts';
import { answers, checkDomains, requestsOfService, RESOLVER } from '../lib/front-check.ts';
import { readFront, runFrontSave } from '../lib/front-run.ts';
import { RANGE_URLS, refreshRanges } from '../lib/front-tick.ts';
import type { DtAgentAnswer } from '../lib/detect-run.ts';
import { makeT } from '../lib/i18n/index.ts';
import { SCHEMA } from '../lib/db.ts';
import { migrate } from '../lib/schema.ts';

const CASES = JSON.parse(readFileSync(new URL('./fixtures/front-cases.json', import.meta.url), 'utf8')) as { ok: { in: unknown; out: unknown }[]; bad: { in: unknown; error: string }[] };
const NOW = Date.parse('2026-12-20T10:00:00Z');
const NETS = ['203.0.113.0/24', '2001:db8:1::/48'];
const stored = (o: object = {}) => ({ ...F.FRONT_DEFAULT, inForce: NETS, rangesAt: null, updated: null, updatedBy: null, ...o });
const AGENT = '../../control/front.mjs';

test('the same rules, limits and messages as the agent; off by default', async () => {
  for (const c of CASES.ok) assert.deepEqual(F.checkFront(c.in), c.out);
  const de = makeT('de').t;
  for (const c of CASES.bad) {
    assert.throws(() => F.checkFront(c.in), (e) => e instanceof F.FrontError && e.message === c.error, JSON.stringify(c.in));
    assert.notEqual(F.frontMessage(c.error, de), de('front.err.failed'), c.error);
  }
  const A = await import(AGENT);
  for (const k of ['PROVIDERS', 'HEADERS', 'MAX_NETS', 'MAX_ONLY', 'MIN_PREFIX'] as const) assert.deepEqual(A[k], F[k], k);
  assert.deepEqual(F.checkNets(A.CLOUDFLARE_NETS), A.CLOUDFLARE_NETS);
  const d = A.defaultFront();
  assert.deepEqual(F.cleanFront({ ...d, inForce: A.frontNets(d) })?.set, F.FRONT_DEFAULT);
  assert.equal(F.FRONT_DEFAULT.enabled, false);
  assert.equal(F.cleanFront({}), null);
});

test('where a domain leads', async () => {
  assert.deepEqual([['203.0.113.9', '2001:db8:1::5'], ['198.51.100.1'], ['203.0.113.9', '198.51.100.1'], [], null].map((a) => F.domainState(a, NETS)), ['service', 'direct', 'mixed', 'none', 'failed']);
  assert.deepEqual(answers('{"Status":0,"Answer":[{"type":5,"data":"x.example."},{"type":1,"data":"203.0.113.9"},{"type":1,"data":"no"}]}', 1), ['203.0.113.9']);
  assert.deepEqual([answers('{"Status":3}', 1), answers('{"Status":2}', 1), answers('<html>', 1)], [[], null, null]);
  const asked: string[] = [];
  const got = await checkDomains(['a.example.com', 'b.example.com', 'a.example.com'], NETS, async (url) => {
    asked.push(url);
    if (url.includes('b.example')) throw new Error('down');
    return url.endsWith('=A') ? '{"Status":0,"Answer":[{"type":1,"data":"203.0.113.9"}]}' : '{"Status":0}';
  });
  assert.deepEqual(got, { 'a.example.com': 'service', 'b.example.com': 'failed' });
  assert.equal(asked.length, 4);
  assert.ok(asked.includes(`${RESOLVER}?name=a.example.com&type=AAAA`));
});

test('requests under an address of the service', () => {
  const d = new DatabaseSync(':memory:');
  d.exec(SCHEMA); migrate(d);
  const add = d.prepare('INSERT INTO requests (ts, ip, status) VALUES (?, ?, 200)');
  for (const [ago, ip] of [[1000, '203.0.113.9'], [2000, '203.0.113.9'], [3000, '2001:db8:1::7'], [4000, '198.51.100.1'], [7200000, '203.0.113.9']] as const) add.run(NOW - ago, ip);
  assert.equal(requestsOfService(d, NETS, NOW), 3);
});

test('daily list: only while it is on and Cloudflare; handed over, logged when it changed; no answer keeps the old one', async () => {
  const posts: unknown[] = [], log: unknown[][] = [];
  let get: DtAgentAnswer = { ok: true, status: 200, data: stored() }, post: DtAgentAnswer = { ok: true, status: 200, data: { ok: true, changed: false } }, down = false;
  const run = () => refreshRanges({
    agent: async (m, p, b) => { if (m === 'GET') return get; posts.push([p, b]); return post; }, log: () => undefined, audit: (...a) => { log.push(a); },
    get: async (u) => { if (down) throw new Error('down'); return u === RANGE_URLS[0] ? '203.0.113.0/24\n' : '2001:db8:1::/48\n'; },
  });
  assert.equal(await run(), true);
  get = { ok: true, status: 200, data: stored({ enabled: true, provider: 'other', nets: NETS }) };
  assert.equal(await run(), true);
  assert.deepEqual(posts, [], 'off or another service: nothing fetched');
  get = { ok: true, status: 200, data: stored({ enabled: true }) };
  assert.equal(await run(), true);
  assert.deepEqual(posts, [['/front/ranges', { nets: NETS, meta: { by: 'Cordon' } }]]);
  assert.equal(log.length, 0);
  post = { ok: true, status: 200, data: { ok: true, changed: true, before: 2, now: 3 } };
  await run();
  assert.equal(log.at(-1)![2], '2 → 3');
  post = { ok: false, status: 422, data: { error: 'The list differs too much from the one in force' } };
  assert.equal(await run(), true, 'asked again tomorrow, not every hour');
  assert.equal(log.at(-1)![4], false);
  down = true;
  assert.equal(await run(), false);
  assert.equal(posts.length, 3);
});

test('changes: password, permission at the last moment, log, messages; a damaged setting is repaired by saving', async () => {
  const log: unknown[][] = [], posts: unknown[] = [];
  let get: DtAgentAnswer = { ok: true, status: 200, data: stored() }, post: DtAgentAnswer = { ok: true, status: 200, data: { ok: true } }, still = true;
  const agent = async (m: string, p: string, b?: unknown) => { if (m === 'GET') return get; posts.push([p, b]); return post; };
  const op = (body: Record<string, unknown>, password = 'right') => runFrontSave({ op: 'set', ...F.FRONT_DEFAULT, ...body, password }, { id: 1, email: 'a@example.com' }, {
    agent, passwordOk: (_i, p) => p === 'right', audit: (...a) => { log.push(a); }, now: () => new Date(NOW), stillHas: () => still,
  });
  assert.equal((await op({ enabled: true }, 'wrong')).status, 403);
  assert.equal((await op({ enabled: true, provider: 'other' })).status, 400);
  assert.equal((await op({})).status, 400, 'nothing changed');
  assert.deepEqual(posts, []);
  assert.equal((await op({ enabled: true, only: ['shop'] })).status, 200);
  assert.deepEqual(posts.pop(), ['/front', { ...F.FRONT_DEFAULT, enabled: true, only: ['shop'], meta: { by: 'a@example.com' } }]);
  assert.deepEqual(log.at(-1)!.slice(1, 5), ['Protection service in front changed', 'switched on; only through it: shop', null, true]);
  still = false;
  assert.equal((await op({ enabled: true })).status, 403);
  still = true;
  post = { ok: false, status: 409, data: { error: 'nginx rejected the configuration: secret path' } };
  const r = await op({ enabled: true });
  assert.equal(r.status, 409);
  assert.ok(!JSON.stringify(r.json).includes('secret path'));
  assert.equal(log.at(-1)![4], false);
  get = { ok: false, status: 409, data: { error: 'damaged' } }; post = { ok: true, status: 200, data: { ok: true } };
  assert.equal(await readFront(agent), 'broken');
  assert.equal((await op({})).status, 200);
  get = { ok: false, status: 404, data: {} };
  assert.equal((await op({ enabled: true })).status, 502, 'an older agent');
});
