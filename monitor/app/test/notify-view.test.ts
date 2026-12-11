// Settings › Notifications as the server prepares it (lib/notify/view.ts, lib/notify/recent.ts lastDeliveries/modeChanges):
// results, last delivery per channel, the detail column. In-memory database, dummy data only.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { SCHEMA } from '../lib/db.ts';
import { migrate } from '../lib/schema.ts';
import { makeT } from '../lib/i18n/index.ts';
import { lastDeliveries, modeChanges, recentNotifications } from '../lib/notify/recent.ts';
import { detailText, eventLabel, lastView, recentView, resultView } from '../lib/notify/view.ts';

const NOW = Date.now();
const en = makeT('en');
const de = makeT('de');

function freshDb(): DatabaseSync {
  const d = new DatabaseSync(':memory:');
  d.exec(SCHEMA);
  migrate(d, NOW);
  return d;
}
function add(d: DatabaseSync, p: { ts: number; event?: string; subject?: string | null; ch?: string; result?: string; error?: string | null; next?: number | null }) {
  d.prepare(`INSERT INTO notifications(ts, event, subject, channel_id, channel_name, kind, recovered, attempts, next_try, result, error, payload)
    VALUES (?, ?, ?, ?, ?, 'webhook', 0, 1, ?, ?, ?, '{}')`).run(p.ts, p.event ?? 'target_down', p.subject ?? null, p.ch ?? 'c1', `name-${p.ch ?? 'c1'}`, p.next ?? null, p.result ?? 'sent', p.error ?? null);
}
const ctx = { site: (id: string) => (id === 'shop' ? 'shop.example.com' : null), mode: () => null };

test('resultView: sent, failed with its kind, retry, waiting, held and digested are different states', () => {
  assert.deepEqual(resultView({ status: 'sent', error: null, next_try: null }, en), { tone: 'ok', text: 'sent' });
  assert.deepEqual(resultView({ status: 'failed', error: 'connection', next_try: null }, en), { tone: 'bad', text: 'failed: connection' });
  assert.deepEqual(resultView({ status: 'failed', error: 'not_configured', next_try: null }, en), { tone: 'bad', text: 'failed: not set up' });
  assert.deepEqual(resultView({ status: 'failed', error: 'something odd', next_try: null }, en), { tone: 'bad', text: 'failed: error' });
  assert.deepEqual(resultView({ status: 'pending', error: 'timeout', next_try: NOW + 5 * 60000 }, en), { tone: 'warn', text: 'retry in 5 min' });
  assert.deepEqual(resultView({ status: 'pending', error: null, next_try: NOW }, en), { tone: 'info', text: 'waiting' });
  assert.deepEqual(resultView({ status: 'held', error: null, next_try: null }, en), { tone: 'neutral', text: 'held for digest' });
  const dig = resultView({ status: 'digested', error: null, next_try: null }, en);
  assert.equal(dig.tone, 'neutral');
  assert.notEqual(dig.text, 'sent');
  assert.equal(resultView({ status: 'failed', error: 'tls', next_try: null }, de).text, 'fehlgeschlagen: TLS');
});

test('eventLabel: the eight events, test and digest translated; an unknown event as it is', () => {
  assert.equal(eventLabel('target_down', en.t), 'Target not reachable');
  assert.equal(eventLabel('login_failures', de.t), 'Fehlgeschlagene Anmeldungen am Dashboard');
  assert.equal(eventLabel('digest', en.t), 'Quiet hours summary');
  assert.equal(eventLabel('test', en.t), 'Test message');
  assert.equal(eventLabel('other', en.t), 'other');
});

test('detailText: site domain, certificates, spike kind, mode with or without the person, version', () => {
  assert.equal(detailText({ event: 'target_down', subject: 'shop' }, en.t, ctx), 'shop.example.com');
  assert.equal(detailText({ event: 'target_down', subject: 'gone' }, en.t, ctx), 'gone');
  assert.equal(detailText({ event: 'cert_expiring', subject: '_main' }, en.t, ctx), 'main certificate');
  assert.equal(detailText({ event: 'cert_expiring', subject: '_dashboard' }, en.t, ctx), 'dashboard certificate');
  assert.equal(detailText({ event: 'cert_expiring', subject: 'main' }, en.t, ctx), 'main', 'a site with the id "main"');
  assert.equal(detailText({ event: 'service_down', subject: 'cordon-nginx' }, en.t, ctx), 'cordon-nginx');
  assert.equal(detailText({ event: 'attack_spike', subject: 'waf_blocks' }, en.t, ctx), 'WAF blocks');
  assert.equal(detailText({ event: 'update_available', subject: 'v0.13.0' }, en.t, ctx), 'Version 0.13.0');
  assert.equal(detailText({ event: 'update_available', subject: 'images:nginx' }, en.t, ctx), 'newer base images');
  const withMode = { ...ctx, mode: (id: string) => (id === '7' ? { mode: 'lockdown', actor: 'admin@example.com' } : { mode: 'bogus', actor: null }) };
  assert.equal(detailText({ event: 'mode_changed', subject: '7' }, en.t, withMode), 'Lockdown, by admin@example.com');
  assert.equal(detailText({ event: 'mode_changed', subject: '8' }, en.t, withMode), '–');
  assert.equal(detailText({ event: 'digest', subject: null }, en.t, ctx), '–');
});

test('lastDeliveries: newest delivered row per channel; held rows and rows folded into a digest do not count', () => {
  const d = freshDb();
  add(d, { ts: NOW - 5000, ch: 'c1', result: 'sent' });
  add(d, { ts: NOW - 4000, ch: 'c1', result: 'failed', error: 'timeout' });
  add(d, { ts: NOW - 3000, ch: 'c1', result: 'held' });
  add(d, { ts: NOW - 2000, ch: 'c1', result: 'sent', error: 'digest' });
  add(d, { ts: NOW - 1000, ch: 'c2', result: 'pending', error: 'connection', next: NOW + 60000 });
  const m = lastDeliveries(d);
  assert.deepEqual(m.get('c1'), { channelId: 'c1', ts: NOW - 4000, status: 'failed', error: 'timeout', nextTry: null });
  assert.equal(m.get('c2')?.status, 'pending');
  assert.equal(m.has('c3'), false);
});

test('lastView: none, sent, failed, failing with next try, waiting; failing marks the channel for the hint', () => {
  assert.deepEqual(lastView(undefined, en), { tone: 'unknown', text: 'Nothing sent yet', when: '', failing: false });
  assert.deepEqual(lastView({ channelId: 'c', ts: NOW - 3 * 60000, status: 'sent', error: null, nextTry: null }, en), { tone: 'ok', text: 'Sent', when: '3 min ago', failing: false });
  assert.deepEqual(lastView({ channelId: 'c', ts: NOW - 3 * 60000, status: 'failed', error: 'rejected', nextTry: null }, en), { tone: 'bad', text: 'Failed: rejected', when: '3 min ago', failing: true });
  assert.deepEqual(lastView({ channelId: 'c', ts: NOW - 3 * 60000, status: 'pending', error: 'connection', nextTry: NOW + 5 * 60000 }, en),
    { tone: 'bad', text: 'Failed: connection', when: '3 min ago · next try in 5 min', failing: true });
  assert.equal(lastView({ channelId: 'c', ts: NOW, status: 'pending', error: null, nextTry: NOW }, en).failing, false);
});

test('modeChanges: mode and person from the action log, only numeric ids', () => {
  const d = freshDb();
  const id = Number(d.prepare("INSERT INTO audit(ts, actor, action, target, reason, ok, detail) VALUES (?, 'admin@example.com', 'Mode: Lockdown', 'lockdown', NULL, 1, NULL)").run(NOW).lastInsertRowid);
  const m = modeChanges(d, [String(id), 'x; DROP', '']);
  assert.deepEqual(m.get(String(id)), { mode: 'lockdown', actor: 'admin@example.com' });
  assert.equal(m.size, 1);
  assert.equal(modeChanges(d, []).size, 0);
});

test('recentView: one row per delivery, time and texts ready to show', () => {
  const d = freshDb();
  add(d, { ts: NOW - 1000, subject: 'shop', ch: 'c1', result: 'sent' });
  const v = recentView(recentNotifications(d), en, ctx);
  assert.equal(v.length, 1);
  assert.equal(v[0].event, 'Target not reachable');
  assert.equal(v[0].detail, 'shop.example.com');
  assert.equal(v[0].channel, 'name-c1');
  assert.equal(v[0].result, 'sent');
  assert.match(v[0].time, /^\d\d:\d\d(:\d\d)?$|,/);
});
