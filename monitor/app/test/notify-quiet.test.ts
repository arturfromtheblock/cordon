// Quiet hours (lib/notify/quiet.ts) and their effect on the queue. Local wall clock of the host: dates are built with local constructors.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { SCHEMA } from '../lib/db.ts';
import type { Channel, Finding } from '../lib/notify/config.ts';
import { inQuiet, quietEnded, flushQuiet } from '../lib/notify/quiet.ts';
import { applyFindings, dueDeliveries, enqueue } from '../lib/notify/state.ts';

const at = (h: number, m = 0, day = 12) => new Date(2026, 10, day, h, m, 0);
const Q = { from: '22:00', to: '07:00' };
function freshDb(): DatabaseSync { const d = new DatabaseSync(':memory:'); d.exec(SCHEMA); return d; }

test('window 22:00-07:00 contains 23:30, 00:00 and 06:59, not 07:00, 21:59 or noon', () => {
  assert.equal(inQuiet(Q, at(23, 30)), true);
  assert.equal(inQuiet(Q, at(22, 0)), true);
  assert.equal(inQuiet(Q, at(0, 0, 13)), true);
  assert.equal(inQuiet(Q, at(6, 59)), true);
  assert.equal(inQuiet(Q, at(7, 0)), false);
  assert.equal(inQuiet(Q, at(21, 59)), false);
  assert.equal(inQuiet(Q, at(12, 0)), false);
});

test('a same-day window, a missing window and equal ends', () => {
  const day = { from: '09:00', to: '17:00' };
  assert.equal(inQuiet(day, at(9, 0)), true);
  assert.equal(inQuiet(day, at(16, 59)), true);
  assert.equal(inQuiet(day, at(17, 0)), false);
  assert.equal(inQuiet(day, at(8, 59)), false);
  assert.equal(inQuiet(null, at(3, 0)), false);
  const same = { from: '10:00', to: '10:00' };
  for (const h of [0, 9, 10, 11, 23]) assert.equal(inQuiet(same, at(h, 0)), false);
  assert.equal(quietEnded(same, at(9, 0), at(11, 0)), false);
});

test('quietEnded is true exactly once when the clock passes the end, also for a late tick', () => {
  assert.equal(quietEnded(Q, at(6, 59), at(7, 0)), true);
  assert.equal(quietEnded(Q, at(6, 59, 12), at(7, 1)), true);
  assert.equal(quietEnded(Q, at(6, 58), at(7, 1)), true, 'the tick is 3 minutes late');
  assert.equal(quietEnded(Q, at(7, 1), at(7, 2)), false, 'next tick');
  assert.equal(quietEnded(Q, at(6, 30), at(6, 59)), false, 'still inside');
  assert.equal(quietEnded(Q, at(12, 0), at(12, 1)), false);
  assert.equal(quietEnded(Q, at(21, 59), at(22, 1)), false, 'start of the window');
  assert.equal(quietEnded(null, at(6, 59), at(7, 1)), false);
});

const f = (event: Finding['event'], subject: string | null, data: Finding['data'] = {}): Finding => ({ event, subject, active: true, data });
const ch = (over: Partial<Channel> = {}): Channel => ({ id: 'c1', kind: 'email', name: 'Mail', enabled: true, lang: 'en', email: { to: ['a@example.com'] },
  events: ['target_down', 'attack_spike', 'login_failures', 'mode_changed'], quiet: Q, ...over });
const rows = (d: DatabaseSync) => d.prepare('SELECT id, event, channel_id, result, error, attempts, payload FROM notifications ORDER BY id').all() as
  { id: number; event: string; channel_id: string; result: string; error: string | null; attempts: number; payload: string }[];

test('inside the window urgent events are pending and the others held; outside everything is pending', () => {
  const d = freshDb();
  const night = at(23, 30).getTime();
  enqueue(d, applyFindings(d, [f('target_down', 'app', { name: 'a.example.com' }), f('attack_spike', 'waf_blocks', { count: 80, minutes: 10 })], night), [ch()], night);
  assert.deepEqual(rows(d).map((r) => [r.event, r.result]), [['target_down', 'pending'], ['attack_spike', 'held']]);
  assert.equal(dueDeliveries(d, night).length, 1);
  const noon = at(12).getTime();
  enqueue(d, applyFindings(d, [f('login_failures', null, { count: 11, minutes: 15 })], noon), [ch()], noon);
  assert.equal(rows(d).at(-1)!.result, 'pending');
});

test('the digest at the end replaces the held rows of that channel by one pending message, in the channel language', () => {
  const d = freshDb();
  const night = at(23, 30).getTime();
  const chans = [ch({ lang: 'de' }), ch({ id: 'c2', name: 'Other', lang: 'en' })];
  enqueue(d, applyFindings(d, [f('attack_spike', 'waf_blocks', { count: 80, minutes: 10 }), f('login_failures', null, { count: 11, minutes: 15 })], night), chans, night);
  assert.equal(rows(d).filter((r) => r.result === 'held').length, 4);
  assert.equal(flushQuiet(d, chans, at(6, 58, 13), at(7, 1, 13)), 2, 'one digest per channel');
  const all = rows(d);
  assert.equal(all.filter((r) => r.result === 'held').length, 0);
  const digests = all.filter((r) => r.event === 'digest');
  assert.deepEqual(digests.map((r) => [r.channel_id, r.result]), [['c1', 'pending'], ['c2', 'pending']]);
  const de = JSON.parse(digests[0].payload), en = JSON.parse(digests[1].payload);
  assert.match(de.text, /Angriffsspitze/);
  assert.match(en.text, /Attack spike/);
  assert.match(en.text, /sign-ins/);
  assert.notEqual(de.subject, en.subject);
  const old = all.filter((r) => r.event !== 'digest');
  assert.ok(old.every((r) => r.result === 'sent' && r.error === 'digest' && r.attempts === 0), 'kept for the list, never sent on their own');
  assert.equal(dueDeliveries(d, at(7, 1, 13).getTime()).length, 2);
  assert.equal(flushQuiet(d, chans, at(7, 1, 13), at(7, 2, 13)), 0, 'nothing more to flush');
  assert.equal(rows(d).filter((r) => r.event === 'digest').length, 2);
});

test('nothing held gives no digest; held rows are not flushed while the window is still on', () => {
  const d = freshDb();
  assert.equal(flushQuiet(d, [ch()], at(6, 58, 13), at(7, 1, 13)), 0);
  const night = at(23, 30).getTime();
  enqueue(d, applyFindings(d, [f('attack_spike', 'waf_blocks', { count: 80, minutes: 10 })], night), [ch()], night);
  assert.equal(flushQuiet(d, [ch()], at(1, 0, 13), at(1, 1, 13)), 0);
  assert.equal(rows(d)[0].result, 'held');
});

test('a restart that misses the end of the window still flushes at the next tick', () => {
  const d = freshDb();
  const night = at(23, 30).getTime();
  enqueue(d, applyFindings(d, [f('attack_spike', 'waf_blocks', { count: 80, minutes: 10 })], night), [ch()], night);
  assert.equal(flushQuiet(d, [ch()], at(6, 0, 13), at(9, 0, 13)), 1);
});
