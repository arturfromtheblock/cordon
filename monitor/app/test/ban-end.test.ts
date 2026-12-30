import { test } from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { SCHEMA } from '../lib/db.ts';
import { migrate } from '../lib/schema.ts';
import { banEnds } from '../lib/ban-end.ts';

const IP = '203.0.113.7', T = Date.UTC(2026, 11, 27, 19, 36, 2), MIN = 60000, STAGES = [15, 120, 1440];
function make() {
  const d = new DatabaseSync(':memory:');
  d.exec(SCHEMA); migrate(d);
  const f = d.prepare('INSERT INTO f2b_events(id, ts, jail, action, ip) VALUES (?,?,?,?,?)');
  const a = d.prepare('INSERT INTO audit(ts, actor, action, target, ok) VALUES (?,?,?,?,?)');
  return {
    ev: (id: number, ts: number, action: string, jail = 'cordon-trap', ip = IP) => f.run(id, ts, jail, action, ip),
    log: (ts: number, action = 'IP unbanned', target = IP, ok = 1) => a.run(ts, 'admin@example.com', action, target, ok),
    ends: (from = 0) => Object.fromEntries(banEnds(d, IP, from, STAGES)),
  };
}

test('expired: a ban that lasted a stage – also one that was noticed late, and the one minute of older versions', () => {
  const x = make();
  x.ev(1, T, 'ban'); x.ev(2, T + 45000, 'unban');
  x.ev(3, T + 100 * MIN, 'ban'); x.ev(4, T + 115 * MIN - 10000, 'unban');
  x.ev(5, T + 200 * MIN, 'ban'); x.ev(6, T + 320 * MIN + 1000, 'unban');
  assert.deepEqual(x.ends(), { f2: { why: 'expired', minutes: 1 }, f4: { why: 'expired', minutes: 15 }, f6: { why: 'expired', minutes: 120 } });
  assert.deepEqual(Object.keys(x.ends(T + 150 * MIN)), ['f6']);
});

test('lifted by hand: the action log has it – not for another address, another action or a failed try', () => {
  const x = make();
  x.ev(1, T, 'ban'); x.ev(2, T + 5 * MIN, 'unban');
  x.log(T + 5 * MIN, 'IP unbanned', '203.0.113.70'); x.log(T + 5 * MIN, 'IP banned permanently'); x.log(T + 5 * MIN, 'IP unbanned', IP, 0);
  assert.deepEqual(x.ends(), { f2: { why: 'other' } });
  x.log(T + 5 * MIN + 3000);
  assert.deepEqual(x.ends(), { f2: { why: 'hand' } });
});

test('restart of Fail2Ban: the end before it has no reason, the length counts from the ban and not from "Restore Ban"', () => {
  const x = make();
  x.ev(1, T, 'ban'); x.ev(2, T + 4 * MIN, 'unban'); x.ev(3, T + 5 * MIN, 'restore'); x.ev(4, T + 15 * MIN, 'unban');
  assert.deepEqual(x.ends(), { f2: { why: 'other' }, f4: { why: 'expired', minutes: 15 } });
});

test('several jails at once: each end is measured from the ban of its own jail; without a stored ban no reason', () => {
  const x = make();
  x.ev(1, T, 'ban'); x.ev(2, T + 30000, 'ban', 'cordon-probe'); x.ev(3, T + 15 * MIN, 'unban'); x.ev(4, T + 120 * MIN + 30000, 'unban', 'cordon-probe');
  x.ev(5, T + 15 * MIN, 'unban', 'cordon-limit'); x.ev(6, T, 'ban', 'cordon-limit', '203.0.113.70');
  assert.deepEqual(x.ends(), { f3: { why: 'expired', minutes: 15 }, f4: { why: 'expired', minutes: 120 }, f5: { why: 'other' } });
});
