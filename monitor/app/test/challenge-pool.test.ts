// Anonymous passkey sign-in challenges share one pool of 500. It used to refuse every new sign-in once full, so about
// 26 addresses (20 each) switched passkey sign-in off for everybody. Now a full pool makes room by dropping the oldest
// challenge of the address that holds the most: an address can only push out its own challenges or those of one
// holding as many.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { SCHEMA } from '../lib/db.ts';
import { AUTH_POOL_MAX, AuthChallengePool } from '../lib/challenge-pool.ts';

const T0 = 1_000_000;
function setup() {
  const d = new DatabaseSync(':memory:');
  d.exec(SCHEMA);
  const pool = new AuthChallengePool();
  let n = 0;
  /** what saveChallenge does for an anonymous sign-in challenge */
  const add = (ip: string, now: number, kind = 'auth') => {
    const id = `c${++n}`;
    if (kind === 'auth') pool.makeRoom(d);
    d.prepare('INSERT INTO webauthn_challenges(id, kind, user_id, challenge, expires_at) VALUES (?,?,?,?,?)').run(id, kind, null, 'x', now + 300_000);
    if (kind === 'auth') pool.add(id, ip);
    return id;
  };
  const has = (id: string) => !!d.prepare('SELECT 1 FROM webauthn_challenges WHERE id = ?').get(id);
  const open = (kind = 'auth') => (d.prepare('SELECT COUNT(*) AS n FROM webauthn_challenges WHERE kind = ?').get(kind) as { n: number }).n;
  return { d, pool, add, has, open };
}

test('full pool: the user\'s challenge survives 26+ attacking addresses, new sign-ins are never refused', () => {
  const { add, has, open } = setup();
  const mine = add('198.51.100.7', T0); // the user's sign-in, oldest row in the pool
  let t = T0 + 1;
  for (let a = 1; a <= 40; a++) for (let i = 0; i < 20; i++) add(`192.0.2.${a}`, t++);
  assert.equal(open(), AUTH_POOL_MAX);
  assert.ok(has(mine), 'the user\'s challenge was pushed out');
  // another user still gets a challenge, and so does the attacker – the pool never grows past the cap
  const other = add('203.0.113.9', t++);
  assert.ok(has(other));
  for (let i = 0; i < 50; i++) add('192.0.2.41', t++);
  assert.ok(has(mine) && has(other));
  assert.equal(open(), AUTH_POOL_MAX);
});

test('full pool: the largest holder loses its oldest challenge; ties go to the oldest challenge', () => {
  const { add, has, open } = setup();
  const big: string[] = [];
  for (let i = 0; i < 20; i++) big.push(add('192.0.2.1', T0 + i));
  const singles: string[] = [];
  for (let i = 0; i < AUTH_POOL_MAX - 20; i++) singles.push(add(`10.${i >> 8}.${i & 255}.1`, T0 + 100 + i));
  assert.equal(open(), AUTH_POOL_MAX);
  add('203.0.113.1', T0 + 10_000);
  assert.ok(!has(big[0]) && has(big[1]), 'oldest challenge of the largest holder goes first');
  assert.ok(singles.every(has));
  // only addresses with one challenge each: the oldest goes
  const { add: add2, has: has2 } = setup();
  const ones: string[] = [];
  for (let i = 0; i < AUTH_POOL_MAX; i++) ones.push(add2(`10.0.${i >> 8}.${i & 255}`, T0 + i));
  add2('203.0.113.2', T0 + 10_000);
  assert.ok(!has2(ones[0]) && has2(ones[1]));
});

test('challenges of unknown owner (from before a restart) count as one holder', () => {
  const { d, pool, add, has, open } = setup();
  const ins = d.prepare('INSERT INTO webauthn_challenges(id, kind, user_id, challenge, expires_at) VALUES (?,?,?,?,?)');
  for (let i = 0; i < 300; i++) ins.run(`old${i}`, 'auth', null, 'x', T0 + 300_000);
  const mine = add('198.51.100.7', T0 + 1);
  for (let a = 1; a <= 10; a++) for (let i = 0; i < 20; i++) add(`192.0.2.${a}`, T0 + 2 + a * 20 + i);
  assert.equal(open(), AUTH_POOL_MAX);
  assert.ok(!has('old0') && has(mine));
  assert.ok(pool.size() <= AUTH_POOL_MAX);
});

test('taken or expired challenges are forgotten; registration challenges are not touched', () => {
  const { d, pool, add, has, open } = setup();
  const reg: string[] = [];
  for (let i = 0; i < 5; i++) reg.push(add('192.0.2.1', T0, 'reg'));
  const a = add('192.0.2.1', T0);
  d.prepare('DELETE FROM webauthn_challenges WHERE id = ?').run(a); // taken by verify
  for (let i = 0; i < AUTH_POOL_MAX + 30; i++) add(`192.0.2.${(i % 200) + 2}`, T0 + i);
  assert.equal(open(), AUTH_POOL_MAX);
  assert.equal(open('reg'), 5);
  assert.ok(reg.every(has));
  assert.ok(pool.size() <= AUTH_POOL_MAX);
});
