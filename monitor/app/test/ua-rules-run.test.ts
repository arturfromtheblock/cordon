// POST logic of /api/ua-rules and /api/botcheck with an invented agent: password step-up, one operation per call, the
// complete set posted, the action log, and neutral answers (never the agent's raw text, a path or a token).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { botStateOf, readBotState, readUaRules, runBotReset, runUaRulesOp, UA_AGENT, type UaAgentAnswer, type UaDeps } from '../lib/ua-rules-run.ts';
import { UA_PRESETS } from '../lib/ua-presets.ts';
import { makeT } from '../lib/i18n/index.ts';
import { demoAgent } from '../lib/demo-agent.ts';
import { demoUaRules } from '../lib/demo-data.ts';
import { checkUaRules } from '../lib/ua-rules.ts';

const USER = { id: 7, email: 'ops@example.com' };
const NOW = new Date('2026-11-16T10:20:30.456Z');
const en = makeT('en').t;
type Call = { method: string; path: string; body: unknown };
type Log = { actor: string; action: string; target: string | null; ok: boolean; detail: string | null | undefined };
const ans = (status: number, data: Record<string, unknown> = {}): UaAgentAnswer => ({ ok: status >= 200 && status < 300, status, data });
const START = { blockEmpty: false, rules: [{ text: 'sqlmap', action: 'block', note: 'old', by: 'first@example.com', at: '2026-01-02T03:04:05Z' }] };

function setup(o: { get?: UaAgentAnswer; post?: UaAgentAnswer; password?: string; stillHas?: (id: number) => boolean } = {}) {
  const calls: Call[] = [];
  const log: Log[] = [];
  const deps: UaDeps = {
    agent: async (method, path, body) => {
      calls.push({ method, path, body });
      return method === 'GET' ? (o.get ?? ans(200, structuredClone(START))) : (o.post ?? ans(200, { ok: true }));
    },
    passwordOk: (id, pw) => id === USER.id && pw === (o.password ?? 'right'),
    audit: (actor, action, target, _reason, ok, detail) => { log.push({ actor, action, target, ok, detail }); },
    now: () => NOW,
    stillHas: o.stillHas ?? (() => true),
  };
  const posted = () => calls.find((c) => c.method === 'POST')?.body as { blockEmpty: boolean; rules: Record<string, unknown>[] } | undefined;
  return { calls, log, deps, posted };
}
// the raw agent texts used below: paths, a token value, a stack line, an address
const SECRET = /\/data\/|\/etc\/|token=|bad token|at file|\.mjs|\.conf|\.key|ECONNREFUSED|192\.0\.2\.5|emerg/i;

test('add: the complete set is posted, the new rule carries who and when, old rules keep theirs', async () => {
  const s = setup();
  const r = await runUaRulesOp({ op: 'add', rule: { text: 'nikto', action: 'check', note: ' scanners ' }, password: 'right' }, USER, s.deps);
  assert.deepEqual(r, { status: 200, json: { ok: true, added: 1 } });
  assert.deepEqual(s.calls.map((c) => `${c.method} ${c.path}`), ['GET /ua-rules', 'POST /ua-rules']);
  const p = s.posted()!;
  assert.equal(p.blockEmpty, false);
  assert.deepEqual(p.rules[0], START.rules[0]);
  assert.equal(p.rules[1].text, 'nikto');
  assert.equal(p.rules[1].action, 'check');
  assert.equal(p.rules[1].by, 'ops@example.com');
  assert.equal(p.rules[1].at, '2026-11-16T10:20:30Z');
  assert.deepEqual(Object.keys(p).sort(), ['blockEmpty', 'rules']); // no password, nothing else
  assert.deepEqual(s.log, [{ actor: 'ops@example.com', action: 'User-agent rule added', target: 'nikto', ok: true, detail: null }]);
});

test('remove and the switch for requests without a user agent', async () => {
  const a = setup();
  assert.equal((await runUaRulesOp({ op: 'remove', text: 'SQLMAP', password: 'right' }, USER, a.deps)).status, 200);
  assert.deepEqual(a.posted(), { blockEmpty: false, rules: [] });
  assert.equal(a.log[0].action, 'User-agent rule removed');
  assert.equal(a.log[0].target, 'sqlmap');

  const b = setup();
  assert.equal((await runUaRulesOp({ op: 'blockEmpty', value: true, password: 'right' }, USER, b.deps)).status, 200);
  assert.equal(b.posted()!.blockEmpty, true);
  assert.equal(b.posted()!.rules.length, 1);
  assert.equal(b.log[0].action, 'Requests without user agent: blocked');

  const c = setup({ get: ans(200, { blockEmpty: true, rules: [] }) });
  await runUaRulesOp({ op: 'blockEmpty', value: false, password: 'right' }, USER, c.deps);
  assert.equal(c.log[0].action, 'Requests without user agent: allowed again');
});

test('wrong or missing password: refused before the agent is asked, and logged without the password', async () => {
  for (const password of ['wrong', '', undefined, 42, 'x'.repeat(201)]) {
    const s = setup();
    const r = await runUaRulesOp({ op: 'add', rule: { text: 'nikto', action: 'block' }, password }, USER, s.deps);
    assert.equal(r.status, 403);
    assert.equal(r.json.error, en('err.api.wrongPassword'));
    assert.equal(s.calls.length, 0);
    assert.equal(s.log.length, 1);
    assert.equal(s.log[0].action, 'Action refused (ban_rules)');
    assert.equal(s.log[0].ok, false);
    assert.equal(JSON.stringify(s.log).includes('wrong'), false);
  }
});

test('unknown operation: 400 without a password check, a log entry or an agent call', async () => {
  for (const op of [undefined, 'save', 'delete', 7, null]) {
    const s = setup();
    const r = await runUaRulesOp({ op, password: 'right' }, USER, s.deps);
    assert.equal(r.status, 400);
    assert.equal(s.calls.length + s.log.length, 0);
  }
});

test('a rule the dashboard refuses never reaches the agent; the answer is translated', async () => {
  const de = makeT('de').t;
  const cases: [Record<string, unknown>, number, string][] = [
    [{ op: 'add', rule: { text: 'x', action: 'block' } }, 400, de('uar.err.length', { min: 2, max: 100 })],
    [{ op: 'add', rule: { text: 'Mozilla', action: 'block' } }, 400, de('uar.err.browser')],
    [{ op: 'add', rule: { text: 'SqlMap', action: 'check' } }, 400, de('uar.err.duplicate')],
    [{ op: 'add', rule: { text: 'nikto', action: 'drop' } }, 400, de('uar.err.action')],
    [{ op: 'remove', text: 'nikto' }, 404, de('uar.err.notFound')],
    [{ op: 'blockEmpty', value: false }, 400, de('uar.err.nothing')],
    [{ op: 'preset', group: 'everything' }, 400, de('err.api.unknownAction')],
  ];
  for (const [b, status, error] of cases) {
    const s = setup();
    const r = await runUaRulesOp({ ...b, password: 'right' }, USER, { ...s.deps, t: de });
    assert.deepEqual(r, { status, json: { ok: false, error } }, JSON.stringify(b));
    assert.equal(s.calls.filter((c) => c.method === 'POST').length, 0);
    assert.equal(s.log.length, 0);
  }
});

test('preset: the texts come from the server list, existing ones are left out, the browser cannot add its own', async () => {
  const scanners = UA_PRESETS.find((p) => p.id === 'scanners')!;
  const s = setup();
  const r = await runUaRulesOp({ op: 'preset', group: 'scanners', rules: [{ text: 'injected', action: 'block' }], password: 'right' }, USER, s.deps);
  assert.deepEqual(r, { status: 200, json: { ok: true, added: scanners.texts.length - 1 } });
  const texts = s.posted()!.rules.map((x) => x.text);
  assert.deepEqual(texts, ['sqlmap', ...scanners.texts.filter((t) => t !== 'sqlmap')]);
  assert.equal(texts.includes('injected'), false);
  assert.ok(s.posted()!.rules.slice(1).every((x) => x.action === 'block' && x.note === 'preset' && x.by === USER.email));
  assert.equal(s.log[0].action, 'User-agent rules added');
  assert.ok((s.log[0].target ?? '').length <= 300);
  // the posted set passes the rules (the agent checks the same)
  assert.doesNotThrow(() => checkUaRules(s.posted()));

  // everything there already: nothing to change
  const all = setup({ get: ans(200, { blockEmpty: false, rules: scanners.texts.map((text) => ({ text, action: 'block' })) }) });
  assert.equal((await runUaRulesOp({ op: 'preset', group: 'scanners', password: 'right' }, USER, all.deps)).status, 400);
  assert.equal(all.calls.filter((c) => c.method === 'POST').length, 0);
});

test('the agent refuses the set (422): its rule message, translated; logged as failed', async () => {
  const s = setup({ post: ans(422, { error: 'At most 200 rules' }) });
  const r = await runUaRulesOp({ op: 'add', rule: { text: 'nikto', action: 'block' }, password: 'right' }, USER, s.deps);
  assert.deepEqual(r, { status: 422, json: { ok: false, error: en('uar.err.count', { max: 200 }) } });
  assert.equal(s.log[0].ok, false);
  assert.equal(s.log[0].detail, 'At most 200 rules');
});

test('agent failures give neutral answers – no raw text, path or token', async () => {
  const raw = 'nginx: [emerg] unexpected "}" in /etc/nginx/conf.d/ua-rules.conf:3 token=abc stack at file.mjs';
  const cases: [UaAgentAnswer, number, string][] = [
    [ans(500, { error: raw }), 502, en('uar.err.failed')],
    [ans(503, { error: 'CONTROL_TOKEN missing' }), 503, en('sites.err.notSetUp')],
    [ans(503, { error: 'The operation was aborted due to timeout' }), 504, en('sites.err.timeout')],
    [ans(503, { error: 'connect ECONNREFUSED 192.0.2.5:9000' }), 502, en('sites.err.unreachable')],
    [ans(401, { error: 'bad token' }), 502, en('sites.err.agentRefused')],
    [ans(403, { error: 'Not available in the demo', demo: true }), 403, en('demo.blocked')],
  ];
  for (const [post, status, error] of cases) {
    const s = setup({ post });
    const r = await runUaRulesOp({ op: 'add', rule: { text: 'nikto', action: 'block' }, password: 'right' }, USER, s.deps);
    assert.deepEqual(r, { status, json: { ok: false, error } });
    assert.equal(SECRET.test(JSON.stringify(r.json)), false);
    assert.equal(s.log[0].ok, false);
    assert.equal(SECRET.test(String(s.log[0].detail)), false);
  }
});

test('the current rules cannot be read: nothing is posted (never an empty list by mistake)', async () => {
  for (const get of [ans(503, { error: 'down' }), ans(200, { rules: 'nope' }), ans(200, {})]) {
    const s = setup({ get });
    const r = await runUaRulesOp({ op: 'add', rule: { text: 'nikto', action: 'block' }, password: 'right' }, USER, s.deps);
    assert.deepEqual(r, { status: 502, json: { ok: false, error: en('uar.err.unreadable') } });
    assert.equal(s.calls.filter((c) => c.method === 'POST').length, 0);
    assert.equal(await readUaRules(s.deps.agent), 'unavailable');
  }
});

test('two quick changes run one after the other and both survive', async () => {
  let store = structuredClone(START) as { blockEmpty: boolean; rules: Record<string, unknown>[] };
  const deps = setup().deps;
  deps.agent = async (method, _p, body) => {
    await new Promise((res) => setTimeout(res, 5));
    if (method === 'GET') return ans(200, structuredClone(store));
    store = structuredClone(body) as typeof store;
    return ans(200, { ok: true });
  };
  const [a, b] = await Promise.all([
    runUaRulesOp({ op: 'add', rule: { text: 'nikto', action: 'block' }, password: 'right' }, USER, deps),
    runUaRulesOp({ op: 'add', rule: { text: 'zgrab', action: 'check' }, password: 'right' }, USER, deps),
  ]);
  assert.equal(a.status, 200); assert.equal(b.status, 200);
  assert.deepEqual(store.rules.map((r) => r.text), ['sqlmap', 'nikto', 'zgrab']);
});

test('bot check state from the agent answer', async () => {
  assert.equal(botStateOf({ available: true, key: true }), 'on');
  assert.equal(botStateOf({ available: false, key: true }), 'noModule');
  assert.equal(botStateOf({ available: false, key: false }), 'noModule');
  assert.equal(botStateOf({ available: true, key: false }), 'noKey');
  assert.equal(botStateOf({ available: null, key: true }), 'unknown');
  for (const v of [null, undefined, 'x', {}, { available: 'yes' }, { available: true }]) assert.equal(botStateOf(v), 'unknown');
  assert.equal(await readBotState(async () => ans(200, { available: true, key: true })), 'on');
  assert.equal(await readBotState(async () => ans(503, { available: true, key: true })), 'unknown');
});

test('reset of the bot check: password, one POST without a body of ours, logged', async () => {
  const s = setup();
  assert.deepEqual(await runBotReset({ action: 'reset', password: 'right' }, USER, s.deps), { status: 200, json: { ok: true } });
  assert.deepEqual(s.calls, [{ method: 'POST', path: UA_AGENT.botReset.path, body: {} }]);
  assert.deepEqual(s.log, [{ actor: USER.email, action: 'Bot check reset (new signing key)', target: null, ok: true, detail: null }]);

  const w = setup();
  assert.equal((await runBotReset({ action: 'reset', password: 'no' }, USER, w.deps)).status, 403);
  assert.equal(w.calls.length, 0);
  assert.equal(w.log[0].ok, false);

  const f = setup({ post: ans(500, { error: 'ENOENT: /data/control/botcheck.key' }) });
  const r = await runBotReset({ action: 'reset', password: 'right' }, USER, f.deps);
  assert.deepEqual(r, { status: 502, json: { ok: false, error: en('uar.err.failed') } });
  assert.equal(f.log[0].ok, false);
  assert.equal(SECRET.test(String(f.log[0].detail)), false);
});

test('demo: the invented agent answers the reads and refuses the writes', async () => {
  const now = Date.parse('2026-11-16T12:00:00Z');
  const agent: UaDeps['agent'] = async (m, p) => demoAgent(m, p, now);
  const set = await readUaRules(agent);
  assert.notEqual(set, 'unavailable');
  assert.deepEqual(set, demoUaRules(now));
  assert.doesNotThrow(() => checkUaRules(demoUaRules(now)));
  assert.equal(await readBotState(agent), 'on');
  const s = setup();
  const r = await runUaRulesOp({ op: 'add', rule: { text: 'nikto-x', action: 'block' }, password: 'right' }, USER, { ...s.deps, agent });
  assert.deepEqual(r, { status: 403, json: { ok: false, error: en('demo.blocked') } });
  assert.equal((await runBotReset({ action: 'reset', password: 'right' }, USER, { ...s.deps, agent })).status, 403);
});

test('rights removed while a change or a reset waits in the queue: refused before the agent write, logged', async () => {
  let release!: () => void;
  const hold = new Promise<void>((r) => { release = r; });
  let allowed = true;
  const asked: number[] = [];
  const s = setup({ stillHas: (id) => { asked.push(id); return allowed; } });
  const agent = s.deps.agent;
  let first = true;
  s.deps.agent = async (m, p, b) => {
    if (m === 'POST' && first) { first = false; await hold; }
    return agent(m, p, b);
  };
  const p1 = runUaRulesOp({ op: 'add', rule: { text: 'nikto', action: 'block' }, password: 'right' }, USER, s.deps);
  const p2 = runUaRulesOp({ op: 'add', rule: { text: 'zgrab', action: 'check' }, password: 'right' }, USER, s.deps);
  const p3 = runBotReset({ action: 'reset', password: 'right' }, USER, s.deps);
  await new Promise((r) => setTimeout(r, 20));
  // an admin locks the person (or takes "ban_rules" away) while the other two are queued
  allowed = false;
  release();
  const [r1, r2, r3] = await Promise.all([p1, p2, p3]);
  assert.equal(r1.status, 200);
  assert.deepEqual(r2, { status: 403, json: { ok: false, error: en('err.api.notAllowed') } });
  assert.deepEqual(r3, { status: 403, json: { ok: false, error: en('err.api.notAllowed') } });
  assert.equal(s.calls.filter((c) => c.method === 'POST').length, 1, 'only the first change reaches the agent');
  assert.deepEqual(asked, [USER.id, USER.id, USER.id]);
  const refused = s.log.filter((l) => l.detail === 'not_allowed');
  assert.equal(refused.length, 2);
  assert.ok(refused.every((l) => l.actor === USER.email && l.ok === false));
});
