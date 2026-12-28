// Ban paths: a change that waits in the queue behind another one is checked again for the person's right just before
// the agent write (kept apart from ban-paths.test.ts so the two can change independently).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { type BanPathSet } from '../lib/ban-paths.ts';
import { runBanPathsOp, type BpAgentAnswer } from '../lib/ban-paths-run.ts';

const NOW = new Date('2026-12-02T10:00:00.123Z');

test('run: rights removed while the change waits in the queue: refused before the agent write, logged', async () => {
  let release!: () => void;
  const hold = new Promise<void>((r) => { release = r; });
  let allowed = true, first = true;
  const asked: number[] = [];
  const posts: unknown[] = [];
  const audits: unknown[][] = [];
  let set: BanPathSet = { rules: [] };
  const deps = {
    agent: async (method: 'GET' | 'POST', _path: string, body?: unknown): Promise<BpAgentAnswer> => {
      if (method === 'GET') return { ok: true, status: 200, data: { ...set } as Record<string, unknown> };
      posts.push(body);
      if (first) { first = false; await hold; }
      set = body as BanPathSet;
      return { ok: true, status: 200, data: { ok: true } };
    },
    passwordOk: (_id: number, pw: string) => pw === 'pw',
    audit: (...a: unknown[]) => { audits.push(a); },
    now: () => NOW,
    sites: () => [], check: async () => new Map(),
    stillHas: (id: number) => { asked.push(id); return allowed; },
  };
  const me = { id: 4, email: 'me@example.com' };
  const p1 = runBanPathsOp({ op: 'add', rule: { path: '/.env' }, password: 'pw' }, me, deps);
  const p2 = runBanPathsOp({ op: 'add', rule: { path: '/.git/' }, password: 'pw' }, me, deps);
  await new Promise((r) => setTimeout(r, 20));
  // an admin locks the person (or takes "ban_rules" away) while the second change is queued
  allowed = false;
  release();
  const [r1, r2] = await Promise.all([p1, p2]);
  assert.equal(r1.status, 200);
  assert.equal(r2.status, 403);
  assert.equal(posts.length, 1, 'the queued change must not reach the agent');
  assert.deepEqual(set.rules.map((x) => x.path), ['/.env']);
  assert.deepEqual(asked, [me.id, me.id]);
  const last = audits.at(-1)!;
  assert.equal(last[0], me.email);
  assert.equal(last[4], false);
  assert.equal(last[5], 'not_allowed');
});
