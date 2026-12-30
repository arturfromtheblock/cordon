import { test } from 'node:test';
import assert from 'node:assert/strict';
import { banCandidate, banPathChoices, banPathState, pathHit, pathProbe } from '../lib/ban-path-suggest.ts';
import { banPathHits, banPathProblem, type BanPathSet } from '../lib/ban-paths.ts';
import { uriPath } from '../lib/ban-path-preview.ts';
import { runBanPathsOp, type BpAgentAnswer } from '../lib/ban-paths-run.ts';
import type { BpStop } from '../lib/ban-path-check.ts';

test('candidate: the decoded path of a request; ordinary paths, a "*" of the request and other characters are none', () => {
  assert.equal(banCandidate(uriPath('/api/config.json?x=1')), '/api/config.json');
  assert.equal(banCandidate(uriPath('/%2eenv')), '/.env');
  for (const u of ['/', '/login', '/robots.txt?a', '/a*b.php', '/**/x.php', '/a b', '/x%0ay', '', null, `/${'a'.repeat(120)}`, '/a/../b']) assert.equal(banCandidate(uriPath(u)), null, String(u));
});

test('choices: the path itself first, then the same file in every folder or the hidden folder; each is valid and hits the path', () => {
  const of = (p: string) => banPathChoices(p).map((c) => [c.kind, c.path]);
  assert.deepEqual(of('/api/config.json'), [['exact', '/api/config.json'], ['anywhere', '**/config.json']]);
  assert.deepEqual(of('/.env'), [['exact', '/.env'], ['anywhere', '**/.env']]);
  assert.deepEqual(of('/app/.git/config'), [['exact', '/app/.git/config'], ['folder', '**/.git/']]);
  assert.deepEqual(of('/.aws/'), [['exact', '/.aws/'], ['folder', '**/.aws/']]);
  assert.deepEqual(of('/api/orders'), [['exact', '/api/orders']]);
  // wider patterns that would hit what ordinary visitors request are not offered
  assert.deepEqual(of('/x/favicon.ico'), [['exact', '/x/favicon.ico']]);
  assert.deepEqual(of('/.well-known/x.php'), [['exact', '/.well-known/x.php']]);
  for (const p of ['/api/config.json', '/a/.git/x', '/.env']) for (const c of banPathChoices(p)) {
    assert.equal(banPathProblem({ path: c.path }), null);
    assert.ok(banPathHits(c.path, p), c.path);
  }
});

test('state: a rule in force wins, then what the check says', () => {
  const stop = (why: BpStop['why']): BpStop => ({ why, site: 'app', path: '/x', n: 1 });
  assert.deepEqual(banPathState('/api/Config.json', [{ path: '/a' }, { path: '**/config.json' }], stop('route')), { state: 'banned', rule: '**/config.json' });
  assert.equal(banPathState('/x', [], undefined).state, 'free');
  assert.equal(banPathState('/x', [], stop('log')).state, 'answered');
  assert.equal(banPathState('/x', [], stop('route')).state, 'needed');
  assert.equal(banPathState('/x', [], stop('site')).state, 'needed');
});

test('several paths at once: password, checked like a template, needed ones left out, nothing broad or unreadable gets in', async () => {
  let set: BanPathSet = { rules: [{ path: '/old', note: '', by: null, at: null }] };
  let posts = 0;
  const deps = {
    agent: async (m: 'GET' | 'POST', _p: string, b?: unknown): Promise<BpAgentAnswer> => {
      if (m === 'GET') return { ok: true, status: 200, data: { ...set } as Record<string, unknown> };
      posts++; set = b as BanPathSet; return { ok: true, status: 200, data: { ok: true } };
    },
    passwordOk: (_: number, pw: string) => pw === 'pw', audit: () => {}, now: () => new Date('2026-12-30T10:00:00Z'), sites: () => [], stillHas: () => true,
    check: async (paths: readonly string[]) => new Map(paths.filter((p) => p === '/api/orders').map((p) => [p, { why: 'route', site: 'app', path: p, n: 0 } as BpStop])),
  };
  const me = { id: 1, email: 'me@example.com' };
  const run = (b: Record<string, unknown>) => runBanPathsOp({ op: 'paths', password: 'pw', ...b }, me, deps);
  assert.equal((await run({ paths: ['/a.json'], password: 'no' })).status, 403);
  for (const paths of [undefined, [], 'x', [1], Array.from({ length: 201 }, (_, i) => `/p${i}`)]) assert.equal((await run({ paths })).status, 400);
  assert.equal((await run({ paths: ['/a.json', '/'] })).status, 400);
  assert.equal((await run({ paths: ['/api/orders'] })).status, 409);
  assert.equal(posts, 0);
  assert.deepEqual(await run({ paths: ['/a.json', '/A.json', '/api/orders', '/OLD', '/b.json'], note: 'WAF' }), { status: 200, json: { ok: true, added: 2, skipped: 1 } });
  assert.deepEqual(set.rules.map((r) => [r.path, r.note, r.by]), [['/old', '', null], ['/a.json', 'WAF', me.email], ['/b.json', 'WAF', me.email]]);
});

test('in one go: only hits on the path itself and tried paths nobody answered', () => {
  assert.ok(pathHit('Matched Data: config.json found within REQUEST_FILENAME: /api/config.json'));
  for (const d of [null, 'DELETE', 'Matched Data: s&sos found within ARGS:id: 1', 'Matched Data: x found within ARGS:q: found within REQUEST_URI']) assert.equal(pathHit(d), false, String(d));
  assert.ok(pathProbe('/.DS_Store', 444) && pathProbe('/x.php', 404));
  for (const [u, s] of [['/download?file=x', 404], ['/orders/1', 403], ['/a', 200]] as const) assert.equal(pathProbe(u, s), false, u);
});

test('a hit whose text names a place itself decides nothing', () => {
  assert.equal(pathHit('Matched Data: x found within REQUEST_URI: y found within ARGS:q: x'), false);
  assert.equal(pathHit('Matched Data: .env found within REQUEST_FILENAME: /.env'), true);
});
