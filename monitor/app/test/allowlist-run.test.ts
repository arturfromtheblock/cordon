import { test } from 'node:test';
import assert from 'node:assert/strict';
import { runAllowlistOp, ALLOW_UNCLEAR, type AllowDeps } from '../lib/allowlist-run.ts';
import type { AllowEntry } from '../lib/allowlist.ts';

const NOW = new Date('2026-10-27T12:00:00.000Z');
const U = { id: 3, email: 'a@example.com' };
const entry = (cidr: string): AllowEntry => ({ cidr, note: '', created: NOW.toISOString(), createdBy: 'b@example.com', expires: null, f2b: true, rate: false, bans: false, geo: false, waf: 'on' });
const add = (cidr: string) => ({ op: 'add', entry: { cidr, expiresIn: '1d', f2b: true, rate: false, bans: false, geo: false, waf: 'on' } });

function mk(initial: AllowEntry[] | 'unavailable', answer: (n: number, body: any) => Promise<any> | any = () => ({ ok: true, status: 200, data: { ok: true } }), stillHas: (id: number) => boolean = () => true) {
  let list = initial;
  const posts: any[] = [];
  const audits: any[][] = [];
  const deps: AllowDeps = {
    readAllowlist: async () => (list === 'unavailable' ? 'unavailable' : { entries: structuredClone(list) }),
    agent: async (m, p, body) => {
      posts.push({ m, p, body });
      const r = await answer(posts.length, body);
      if (r.ok) list = (body as any).entries;
      return r;
    },
    audit: (...a) => { audits.push(a); },
    now: () => NOW,
    stillHas,
  };
  return { deps, posts, audits };
}

test('valid add: agent gets the full list as {by, reason, entries}; audited', async () => {
  const t = mk([entry('5.6.0.0/16')]);
  const r = await runAllowlistOp(add('1.2.3.4'), U, 'scan', t.deps);
  assert.equal(r.status, 200);
  assert.equal(t.posts.length, 1);
  assert.equal(t.posts[0].p, '/allowlist');
  assert.deepEqual(Object.keys(t.posts[0].body).sort(), ['by', 'entries', 'reason']);
  assert.equal(t.posts[0].body.by, U.email);
  assert.equal(t.posts[0].body.reason, 'scan');
  assert.deepEqual(t.posts[0].body.entries.map((e: AllowEntry) => e.cidr), ['5.6.0.0/16', '1.2.3.4/32']);
  assert.equal(t.audits[0][1], 'Allowlist entry added');
  assert.equal(t.audits[0][4], true);
});

test('remove unknown → 404, invalid → 400, no POST', async () => {
  const t = mk([entry('5.6.0.0/16')]);
  assert.equal((await runAllowlistOp({ op: 'remove', cidr: '1.2.3.4' }, U, null, t.deps)).status, 404);
  assert.equal((await runAllowlistOp(add('10.1.2.3'), U, null, t.deps)).status, 400);
  assert.equal((await runAllowlistOp({ op: 'zap' }, U, null, t.deps)).status, 400);
  assert.equal(t.posts.length, 0);
});

test('agent unreachable on read → 502, no POST', async () => {
  const t = mk('unavailable');
  assert.equal((await runAllowlistOp(add('1.2.3.4'), U, null, t.deps)).status, 502);
  assert.equal(t.posts.length, 0);
});

test('POST timeout → 504 with "may still be applying"; unreachable → 502; audited as failed', async () => {
  const t = mk([], () => ({ ok: false, status: 503, data: { error: 'control agent not reachable (The operation was aborted due to timeout)' } }));
  const r = await runAllowlistOp(add('1.2.3.4'), U, null, t.deps);
  assert.equal(r.status, 504);
  assert.equal(r.json.error, ALLOW_UNCLEAR);
  assert.match(ALLOW_UNCLEAR, /may still be applying/);
  assert.equal(t.audits[0][4], false);
  const t2 = mk([], () => ({ ok: false, status: 503, data: { error: 'control agent not reachable (fetch failed)' } }));
  assert.equal((await runAllowlistOp(add('1.2.3.4'), U, null, t2.deps)).status, 502);
});

test('other agent errors keep message and status; 401/403 become a neutral 502', async () => {
  const t = mk([], () => ({ ok: false, status: 500, data: { error: 'Configuration test failed, nothing changed' } }));
  const r = await runAllowlistOp(add('1.2.3.4'), U, null, t.deps);
  assert.deepEqual([r.status, r.json.error], [500, 'Configuration test failed, nothing changed']);
  const t2 = mk([], () => ({ ok: false, status: 422, data: { error: 'Invalid entry' } }));
  assert.equal((await runAllowlistOp(add('1.2.3.4'), U, null, t2.deps)).status, 422);
  for (const s of [401, 403]) {
    const t3 = mk([], () => ({ ok: false, status: s, data: { error: 'not authorized' } }));
    const x = await runAllowlistOp(add('1.2.3.4'), U, null, t3.deps);
    assert.equal(x.status, 502);
    assert.doesNotMatch(JSON.stringify(x.json), /authorized/);
  }
});

test('concurrent ops are serialised: the second POST contains the first result', async () => {
  let release!: () => void;
  const gate = new Promise<void>((r) => { release = r; });
  const t = mk([], async (n) => { if (n === 1) await gate; return { ok: true, status: 200, data: { ok: true } }; });
  const p1 = runAllowlistOp(add('1.2.3.4'), U, null, t.deps);
  const p2 = runAllowlistOp(add('5.6.7.10'), U, null, t.deps);
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(t.posts.length, 1, 'second op must wait for the first');
  release();
  await Promise.all([p1, p2]);
  assert.equal(t.posts.length, 2);
  assert.deepEqual(t.posts[1].body.entries.map((e: AllowEntry) => e.cidr), ['1.2.3.4/32', '5.6.7.10/32']);
});

test('a failing op does not block the next one', async () => {
  const t = mk([], (n) => (n === 1 ? { ok: false, status: 500, data: { error: 'x' } } : { ok: true, status: 200, data: { ok: true } }));
  await runAllowlistOp(add('1.2.3.4'), U, null, t.deps);
  assert.equal((await runAllowlistOp(add('5.6.7.10'), U, null, t.deps)).status, 200);
});

test('rights removed while the change waits in the queue: refused before the agent write, logged', async () => {
  let release!: () => void;
  const hold = new Promise<void>((r) => { release = r; });
  let allowed = true;
  const asked: number[] = [];
  const t = mk([], async (n) => { if (n === 1) await hold; return { ok: true, status: 200, data: { ok: true } }; },
    (id) => { asked.push(id); return allowed; });
  const p1 = runAllowlistOp(add('1.2.3.4'), U, null, t.deps);
  const p2 = runAllowlistOp(add('5.6.7.10'), U, 'second', t.deps);
  await new Promise((r) => setTimeout(r, 20));
  // an admin locks the person (or takes "allowlist" away) while the second change is queued
  allowed = false;
  release();
  const [r1, r2] = await Promise.all([p1, p2]);
  assert.equal(r1.status, 200);
  assert.equal(r2.status, 403);
  assert.equal(t.posts.length, 1, 'the queued change must not reach the agent');
  assert.deepEqual(asked, [U.id, U.id]);
  const last = t.audits.at(-1)!;
  assert.equal(last[0], U.email);
  assert.equal(last[4], false);
  assert.equal(last[5], 'not_allowed');
});
