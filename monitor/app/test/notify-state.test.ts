// State machine of the notification engine (lib/notify/state.ts): which findings become transitions, reminders, pauses, retries.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { SCHEMA } from '../lib/db.ts';
import type { Channel, Finding } from '../lib/notify/config.ts';
import { applyFindings, dueDeliveries, enqueue, recordResult } from '../lib/notify/state.ts';
import { deliveryFailing } from '../lib/notify/recent.ts';

const NOW = Date.UTC(2026, 10, 12, 12, 0, 0);
const MIN = 60000, HOUR = 3600000, DAY = 86400000;
function freshDb(): DatabaseSync { const d = new DatabaseSync(':memory:'); d.exec(SCHEMA); return d; }
const f = (event: Finding['event'], subject: string | null, active: boolean, data: Finding['data'] = {}): Finding => ({ event, subject, active, data });
const kinds = (r: { kind: string }[]) => r.map((t) => t.kind);
const stateOf = (d: DatabaseSync, key: string) => d.prepare('SELECT * FROM alert_state WHERE key = ?').get(key) as { active: number; since: number; last_sent: number | null } | undefined;

test('the same active finding twice gives one raised', () => {
  const d = freshDb();
  const down = f('target_down', 'app', true, { name: 'app.example.com', fails: 3 });
  assert.deepEqual(kinds(applyFindings(d, [down], NOW)), ['raised']);
  assert.deepEqual(applyFindings(d, [down], NOW + MIN), []);
  assert.equal(stateOf(d, 'target_down|app')?.active, 1);
});

test('active then explicit inactive gives recovered for target, service and certificate; the recovery keeps the data of the outage', () => {
  const d = freshDb();
  for (const [ev, subj] of [['target_down', 'app'], ['service_down', 'cordon-nginx'], ['cert_expiring', 'main']] as const) {
    applyFindings(d, [f(ev, subj, true, { name: 'app.example.com', since: NOW - MIN })], NOW);
    const r = applyFindings(d, [f(ev, subj, false, {})], NOW + 5 * MIN);
    assert.deepEqual(kinds(r), ['recovered'], ev);
    assert.equal(r[0].finding.active, false);
    assert.equal(r[0].finding.subject, subj);
    if (ev === 'target_down') assert.equal(r[0].finding.data.name, 'app.example.com');
    assert.deepEqual(applyFindings(d, [f(ev, subj, false, {})], NOW + 6 * MIN), [], 'recovered only once');
  }
});

test('active then missing gives nothing and the state stays active (no finding is never a recovery)', () => {
  const d = freshDb();
  applyFindings(d, [f('target_down', 'app', true)], NOW);
  assert.deepEqual(applyFindings(d, [], NOW + MIN), []);
  assert.deepEqual(applyFindings(d, [f('target_down', 'shop', false)], NOW + 2 * MIN), [], 'another subject does not recover this one');
  assert.equal(stateOf(d, 'target_down|app')?.active, 1);
  assert.deepEqual(applyFindings(d, [f('target_down', 'app', true)], NOW + 3 * MIN), [], 'and it is not raised again');
});

test('a known-fine subject that was never active gives nothing', () => {
  const d = freshDb();
  assert.deepEqual(applyFindings(d, [f('target_down', 'app', false)], NOW), []);
  assert.equal(stateOf(d, 'target_down|app'), undefined);
});

test('a second outage after recovery is raised again', () => {
  const d = freshDb();
  applyFindings(d, [f('target_down', 'app', true)], NOW);
  applyFindings(d, [f('target_down', 'app', false)], NOW + MIN);
  assert.deepEqual(kinds(applyFindings(d, [f('target_down', 'app', true)], NOW + 2 * MIN)), ['raised']);
});

test('cert_expiring gives a reminder after 24 hours and not before; recovery restarts the cycle', () => {
  const d = freshDb();
  const c = f('cert_expiring', 'main', true, { days: 10, expired: 0 });
  assert.deepEqual(kinds(applyFindings(d, [c], NOW)), ['raised']);
  assert.deepEqual(applyFindings(d, [c], NOW + DAY - MIN), []);
  assert.deepEqual(kinds(applyFindings(d, [c], NOW + DAY)), ['reminder']);
  assert.deepEqual(applyFindings(d, [c], NOW + DAY + HOUR), [], 'the 24 hours count from the last reminder');
  assert.deepEqual(kinds(applyFindings(d, [c], NOW + 2 * DAY)), ['reminder']);
});

test('other stateful events send no reminder', () => {
  const d = freshDb();
  applyFindings(d, [f('target_down', 'app', true), f('service_down', 'cordon-nginx', true)], NOW);
  assert.deepEqual(applyFindings(d, [f('target_down', 'app', true), f('service_down', 'cordon-nginx', true)], NOW + 3 * DAY), []);
});

test('cert_renew_failed and update_available: raised once, no recovery message, state clears so a later one raises again', () => {
  const d = freshDb();
  assert.deepEqual(kinds(applyFindings(d, [f('cert_renew_failed', 'app', true, { site: 'app' })], NOW)), ['raised']);
  assert.deepEqual(applyFindings(d, [f('cert_renew_failed', 'app', false)], NOW + MIN), []);
  assert.equal(stateOf(d, 'cert_renew_failed|app')?.active, 0);
  assert.deepEqual(kinds(applyFindings(d, [f('cert_renew_failed', 'app', true)], NOW + 2 * MIN)), ['raised']);
  assert.deepEqual(kinds(applyFindings(d, [f('update_available', 'v0.14.0', true, { version: 'v0.14.0' })], NOW)), ['raised']);
  assert.deepEqual(applyFindings(d, [f('update_available', 'v0.14.0', true)], NOW + DAY), []);
});

test('update_available: the inactive finding without subject clears every version key; a new version raises on its own', () => {
  const d = freshDb();
  applyFindings(d, [f('update_available', 'v0.14.0', true), f('update_available', 'images:nginx', true)], NOW);
  assert.deepEqual(kinds(applyFindings(d, [f('update_available', 'v0.15.0', true)], NOW + MIN)), ['raised']);
  assert.deepEqual(applyFindings(d, [f('update_available', null, false)], NOW + 2 * MIN), []);
  assert.equal(d.prepare("SELECT COUNT(*) AS n FROM alert_state WHERE event = 'update_available' AND active = 1").get()!.n, 0);
  assert.deepEqual(kinds(applyFindings(d, [f('update_available', 'v0.15.0', true)], NOW + 3 * MIN)), ['raised']);
});

test('attack_spike is not raised again within 1 hour, even when it clears and recurs; the two subjects are independent', () => {
  const d = freshDb();
  const spike = (s: string, a: boolean) => f('attack_spike', s, a, { count: 60, minutes: 10 });
  assert.deepEqual(kinds(applyFindings(d, [spike('waf_blocks', true), spike('new_bans', false)], NOW)), ['raised']);
  assert.deepEqual(applyFindings(d, [spike('waf_blocks', true)], NOW + 10 * MIN), [], 'still active');
  assert.deepEqual(applyFindings(d, [spike('waf_blocks', false)], NOW + 20 * MIN), [], 'cleared: no message');
  assert.deepEqual(applyFindings(d, [spike('waf_blocks', true)], NOW + 40 * MIN), [], 'recurs inside the pause');
  assert.deepEqual(applyFindings(d, [spike('waf_blocks', true)], NOW + HOUR - 1), []);
  assert.deepEqual(kinds(applyFindings(d, [spike('waf_blocks', true)], NOW + HOUR)), ['raised'], 'after the pause');
  assert.deepEqual(kinds(applyFindings(d, [spike('new_bans', true)], NOW + HOUR + MIN)), ['raised'], 'bans have their own pause');
});

test('login_failures has the same 1 hour pause', () => {
  const d = freshDb();
  const lf = (a: boolean) => f('login_failures', null, a, { count: 12, minutes: 15 });
  assert.deepEqual(kinds(applyFindings(d, [lf(true)], NOW)), ['raised']);
  applyFindings(d, [lf(false)], NOW + 5 * MIN);
  assert.deepEqual(applyFindings(d, [lf(true)], NOW + 30 * MIN), []);
  assert.deepEqual(kinds(applyFindings(d, [lf(true)], NOW + HOUR)), ['raised']);
});

test('mode_changed: every distinct change (audit id) raises once, the same one never again', () => {
  const d = freshDb();
  const m = (id: string) => f('mode_changed', id, true, { mode: 'protect', actor: 'ana', reason: '' });
  assert.deepEqual(kinds(applyFindings(d, [m('7'), m('8')], NOW)), ['raised', 'raised']);
  assert.deepEqual(applyFindings(d, [m('7'), m('8')], NOW + MIN), []);
  assert.deepEqual(applyFindings(d, [m('8')], NOW + DAY), []);
  assert.deepEqual(kinds(applyFindings(d, [m('9')], NOW + DAY)), ['raised']);
});

test('after reopening the database the state is kept and nothing is raised again', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'notify-state-'));
  const file = path.join(dir, 'x.db');
  try {
    let d = new DatabaseSync(file); d.exec(SCHEMA);
    const all = [f('target_down', 'app', true), f('attack_spike', 'waf_blocks', true), f('mode_changed', '3', true), f('cert_expiring', 'main', true)];
    assert.equal(applyFindings(d, all, NOW).length, 4);
    d.close();
    d = new DatabaseSync(file); d.exec(SCHEMA);
    assert.deepEqual(applyFindings(d, all, NOW + MIN), []);
    assert.deepEqual(kinds(applyFindings(d, [f('target_down', 'app', false)], NOW + 2 * MIN)), ['recovered']);
    d.close();
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

// ── queue ───────────────────────────────────────────────
const ch = (over: Partial<Channel> = {}): Channel => ({ id: 'c1', kind: 'webhook', name: 'Hook', enabled: true, lang: 'en',
  events: ['target_down', 'attack_spike'], quiet: null, webhook: { url: 'https://example.com/h', headerName: null, hasSecret: false }, ...over });

test('enqueue: one row per transition and per enabled channel whose events include the event, in the channel language', () => {
  const d = freshDb();
  const tr = applyFindings(d, [f('target_down', 'app', true, { name: 'app.example.com', fails: 3 }), f('cert_expiring', 'main', true, { days: 5, expired: 0 })], NOW);
  enqueue(d, tr, [ch(), ch({ id: 'c2', name: 'Mail', kind: 'email', lang: 'de', email: { to: ['a@example.com'] } }),
    ch({ id: 'c3', enabled: false }), ch({ id: 'c4', events: ['login_failures'] })], NOW);
  const rows = d.prepare('SELECT * FROM notifications ORDER BY id').all() as { channel_id: string; event: string; result: string; kind: string; payload: string; recovered: number; attempts: number }[];
  assert.deepEqual(rows.map((r) => [r.channel_id, r.event, r.result]), [['c1', 'target_down', 'pending'], ['c2', 'target_down', 'pending']]);
  assert.equal(rows[1].kind, 'email');
  assert.equal(rows[0].recovered, 0);
  const en = JSON.parse(rows[0].payload), de = JSON.parse(rows[1].payload);
  assert.match(en.subject, /app\.example\.com/);
  assert.notEqual(en.subject, de.subject);
  assert.deepEqual(Object.keys(en).sort(), ['json', 'priority', 'subject', 'text']);
  assert.equal(en.priority, 'high');
});

test('recoveries are stored with recovered = 1', () => {
  const d = freshDb();
  applyFindings(d, [f('target_down', 'app', true, { name: 'a.example.com' })], NOW);
  enqueue(d, applyFindings(d, [f('target_down', 'app', false)], NOW + MIN), [ch()], NOW + MIN);
  assert.equal((d.prepare('SELECT recovered FROM notifications').get() as { recovered: number }).recovered, 1);
});

test('delivery: due rows only; a failed delivery waits 1, 5 and 15 minutes and then is failed; success ends it', () => {
  const d = freshDb();
  enqueue(d, applyFindings(d, [f('target_down', 'app', true, { name: 'a.example.com' })], NOW), [ch()], NOW);
  const row = () => d.prepare('SELECT * FROM notifications').get() as { id: number; attempts: number; next_try: number | null; result: string; error: string | null };
  let due = dueDeliveries(d, NOW);
  assert.equal(due.length, 1);
  const id = due[0].id;
  recordResult(d, id, { ok: false, category: 'connection' }, NOW);
  assert.deepEqual([row().attempts, row().next_try, row().result, row().error], [1, NOW + MIN, 'pending', 'connection']);
  assert.equal(dueDeliveries(d, NOW + MIN - 1).length, 0);
  assert.equal(dueDeliveries(d, NOW + MIN).length, 1);
  recordResult(d, id, { ok: false, category: 'timeout' }, NOW + MIN);
  assert.deepEqual([row().attempts, row().next_try, row().result], [2, NOW + 6 * MIN, 'pending']);
  recordResult(d, id, { ok: false, category: 'timeout' }, NOW + 6 * MIN);
  assert.deepEqual([row().attempts, row().next_try, row().result], [3, NOW + 21 * MIN, 'pending']);
  recordResult(d, id, { ok: false, category: 'rejected' }, NOW + 21 * MIN);
  assert.deepEqual([row().attempts, row().next_try, row().result, row().error], [4, null, 'failed', 'rejected']);
  assert.equal(dueDeliveries(d, NOW + 99 * DAY).length, 0);
  recordResult(d, id, { ok: true }, NOW + 22 * MIN);
  assert.equal(row().result, 'failed', 'a finished row is not changed again');

  enqueue(d, applyFindings(d, [f('target_down', 'shop', true, { name: 's.example.com' })], NOW), [ch()], NOW);
  const second = dueDeliveries(d, NOW)[0].id;
  recordResult(d, second, { ok: true }, NOW);
  const r2 = d.prepare('SELECT * FROM notifications WHERE id = ?').get(second) as { result: string; next_try: number | null; attempts: number; error: string | null };
  assert.deepEqual([r2.result, r2.next_try, r2.attempts, r2.error], ['sent', null, 1, null]);
});

test('dueDeliveries returns oldest first and never held rows', () => {
  const d = freshDb();
  d.prepare("INSERT INTO notifications(ts,event,subject,channel_id,channel_name,kind,recovered,attempts,next_try,result,error,payload) VALUES (1,'attack_spike',NULL,'c','C','email',0,0,NULL,'held',NULL,'{}')").run();
  enqueue(d, applyFindings(d, [f('target_down', 'a', true, { name: 'a' }), f('target_down', 'b', true, { name: 'b' })], NOW), [ch()], NOW);
  const due = dueDeliveries(d, NOW);
  assert.equal(due.length, 2);
  assert.ok(due[0].id < due[1].id);
});

test('recordResult: blocked and not_configured are permanent and end as failed at once; other failures are retried', () => {
  const d = freshDb();
  const tr = applyFindings(d, [f('target_down', 'app', true, { name: 'app.example.com', fails: 3 })], NOW);
  enqueue(d, tr, [ch(), ch({ id: 'c2' }), ch({ id: 'c3' })], NOW);
  const [a, b, c] = dueDeliveries(d, NOW);
  recordResult(d, a.id, { ok: false, category: 'blocked' }, NOW);
  recordResult(d, b.id, { ok: false, category: 'not_configured' }, NOW);
  recordResult(d, c.id, { ok: false, category: 'connection' }, NOW);
  const r = d.prepare('SELECT result, attempts, error FROM notifications ORDER BY id').all();
  assert.deepEqual(r.map((x) => [x.result, x.error]), [['failed', 'blocked'], ['failed', 'not_configured'], ['pending', 'connection']]);
});

test('dueDeliveries: urgent events first (target_down, service_down, cert_renew_failed), then by id', () => {
  const d = freshDb();
  const ins = d.prepare("INSERT INTO notifications(ts,event,subject,channel_id,channel_name,kind,recovered,attempts,next_try,result,error,payload) VALUES (1,?,NULL,'c','C','email',0,0,NULL,'pending',NULL,'{}')");
  for (const ev of ['mode_changed', 'attack_spike', 'service_down', 'update_available', 'target_down', 'login_failures', 'cert_renew_failed', 'cert_expiring']) ins.run(ev);
  assert.deepEqual(dueDeliveries(d, NOW).map((r) => r.event), ['service_down', 'target_down', 'cert_renew_failed',
    'mode_changed', 'attack_spike', 'update_available', 'login_failures', 'cert_expiring']);
});

test('the queue has an index on (result, next_try)', () => {
  const d = freshDb();
  const ix = d.prepare("SELECT name FROM pragma_index_list('notifications')").all() as { name: string }[];
  const cols = ix.map((i) => (d.prepare('SELECT name FROM pragma_index_info(?) ORDER BY seqno').all(i.name) as { name: string }[]).map((c) => c.name).join(','));
  assert.ok(cols.includes('result,next_try'), cols.join(' | '));
  const plan = JSON.stringify(d.prepare("EXPLAIN QUERY PLAN SELECT id FROM notifications WHERE result = 'pending' AND (next_try IS NULL OR next_try <= ?)").all(NOW));
  assert.match(plan, /idx_notifications_due/);
});

test('deliveryFailing: true when the newest delivery of a listed channel failed or waits for a retry', () => {
  const d = freshDb();
  const ins = d.prepare("INSERT INTO notifications(ts,event,subject,channel_id,channel_name,kind,recovered,attempts,next_try,result,error,payload) VALUES (?,'target_down',NULL,?,'C','webhook',0,1,?,?,?,'{}')");
  assert.equal(deliveryFailing(d, ['a']), false, 'no delivery yet');
  ins.run(1, 'a', null, 'failed', 'timeout');
  ins.run(2, 'a', null, 'sent', null);
  assert.equal(deliveryFailing(d, ['a']), false, 'the newest one went out');
  ins.run(3, 'b', NOW, 'pending', 'connection');
  assert.equal(deliveryFailing(d, ['a', 'b']), true, 'waiting for a retry');
  assert.equal(deliveryFailing(d, ['a']), false, 'channel b is not listed (deleted or disabled)');
  ins.run(4, 'a', null, 'failed', 'blocked');
  assert.equal(deliveryFailing(d, ['a']), true);
  ins.run(5, 'a', null, 'pending', null);
  assert.equal(deliveryFailing(d, ['a']), false, 'a first attempt not made yet is not a failure');
  ins.run(6, 'c', null, 'held', null);
  assert.equal(deliveryFailing(d, ['c']), false);
});
