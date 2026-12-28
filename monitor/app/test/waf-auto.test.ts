// Nightly firewall update, dashboard side: the agent's report, the view, the notification.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { makeT } from '../lib/i18n/index.ts';
import { parseWafAuto, wafAutoView, wafFailKey, wafVersion, wafVersionStep } from '../lib/waf-auto.ts';
import { imageVersionView } from '../lib/updates.ts';
import { wafFinding } from '../lib/notify/rules.ts';
import { applyFindings } from '../lib/notify/state.ts';
import { SCHEMA } from '../lib/db.ts';
import { migrate, SCHEMA_VERSION } from '../lib/schema.ts';

const NOW = Date.parse('2026-12-28T08:00:00Z'), MIN = 60000;
const waf = (code: string | null, ago = 4 * 60 * MIN) => ({ enabled: true, hour: 4, log: '== Trial\nrefused\n',
  result: code ? { at: new Date(NOW - ago).toISOString(), code, from: '1.30.9+crs4.31.0', to: '1.30.9+crs4.32.0' } : null });
const st = (w: unknown) => ({ running: false, job: null, last: null, versions: null, log: '', waf: w }) as never;
const active = (w: unknown) => wafFinding(st(w), NOW).map((f) => f.active);

test('parseWafAuto: an agent without it or odd values give nothing', () => {
  for (const bad of [undefined, null, [], {}, { enabled: 'yes', hour: 4 }, { enabled: true, hour: 24 }, { enabled: true, hour: 1.5 }]) assert.equal(parseWafAuto(bad), null);
  assert.equal(parseWafAuto({ enabled: true, hour: 4, result: { at: 'x', code: 'ok' } })!.result, null);
  const odd = parseWafAuto({ enabled: true, hour: 4, result: { at: '2026-12-28T04:00:00Z', code: 'constructor', from: '<b>', to: 5 } })!;
  assert.deepEqual([odd.result!.code, odd.result!.from, odd.result!.to, odd.log], ['other', null, null, '']);
});

test('versions are readable: nginx and rule set', () => {
  assert.equal(wafVersion('1.30.9+crs4.32.0'), '1.30.9 · CRS 4.32.0');
  assert.equal(wafVersion('22.24.0'), '22.24.0');
  assert.equal(wafVersionStep('1.30.9+crs4.31.0', '1.30.9+crs4.32.0'), '1.30.9 · CRS 4.31.0 → 4.32.0');
  assert.equal(wafVersionStep('1.30.7+crs4.31.0', '1.30.9+crs4.31.0'), '1.30.7 · CRS 4.31.0 → 1.30.9 · CRS 4.31.0');
  assert.deepEqual(imageVersionView('new', { running: '1.30.9+crs4.31.0', latest: '1.30.9+crs4.32.0' }), { text: '1.30.9 · CRS 4.31.0 → 4.32.0', rebuild: false });
  assert.deepEqual(imageVersionView('current', { running: '1.30.9+crs4.32.0', latest: '1.30.9+crs4.32.0' }), { text: '1.30.9 · CRS 4.32.0', rebuild: false });
});

test('the view: last result with its reason in both languages, the log only for a failure', () => {
  for (const lang of ['en', 'de'] as const) {
    const T = makeT(lang);
    const ok = wafAutoView(parseWafAuto(waf('ok'))!, T);
    assert.match(ok.last!, /CRS 4\.31\.0 → 4\.32\.0/); assert.equal(ok.log, null); assert.equal(ok.failed, false); assert.match(ok.state, /04:00/);
    const texts = ['signature', 'unchecked', 'older', 'settings', 'changes', 'build', 'notrial', 'trial', 'switch', 'down', 'other'].map((c) => wafAutoView(parseWafAuto(waf(c))!, T).last!);
    assert.equal(new Set(texts).size, 11);
    for (const x of texts) assert.ok(!/waf\.|\{/.test(x), x);
    assert.equal(wafAutoView(parseWafAuto(waf('trial'))!, T).log, '== Trial\nrefused');
    assert.equal(wafAutoView(parseWafAuto(waf(null))!, T).last, null);
    // no promise that the proxy runs when nobody can know it
    for (const c of ['down', 'other']) assert.ok(!wafAutoView(parseWafAuto(waf(c))!, T).last!.includes(T.t('waf.keeps')), c);
    assert.ok(wafAutoView(parseWafAuto(waf('trial'))!, T).last!.endsWith(T.t('waf.keeps')));
  }
  assert.equal(wafFailKey('toString'), 'waf.fail.other');
});

test('waf_update_failed: refused = active, installed = fine, what may pass only when the second try failed too', () => {
  assert.deepEqual(active(undefined), []); assert.deepEqual(active(waf(null)), []);
  assert.deepEqual(active(waf('ok')), [false]);
  for (const c of ['older', 'settings', 'changes', 'trial', 'switch', 'down', 'other']) assert.deepEqual(active(waf(c, MIN)), [true], c);
  for (const c of ['unchecked', 'signature', 'build', 'notrial']) { assert.deepEqual(active(waf(c, 30 * MIN)), [], c); assert.deepEqual(active(waf(c, 91 * MIN)), [true], c); }
  const d = new DatabaseSync(':memory:'); d.exec(SCHEMA); migrate(d);
  const run = (w: unknown, at: number) => applyFindings(d, wafFinding(st(w), NOW), at).map((x) => x.kind);
  assert.deepEqual(run(waf('trial'), NOW), ['raised']);
  assert.deepEqual(run(waf('trial'), NOW + MIN), []);
  assert.deepEqual(run(waf('ok'), NOW + 2 * MIN), ['recovered']);
});

test('step 13: channels that hear about stopped services also hear about a refused firewall update', () => {
  const d = new DatabaseSync(':memory:'); d.exec(SCHEMA); migrate(d);
  d.prepare("INSERT INTO settings(key, value) VALUES ('notify_channels', ?)").run(JSON.stringify([{ id: 'a', events: ['service_down', 'backup_overdue'] }, { id: 'b', events: ['attack_spike'] }]));
  d.exec('PRAGMA user_version = 12');
  assert.equal(migrate(d), SCHEMA_VERSION);
  const out = JSON.parse((d.prepare("SELECT value FROM settings WHERE key = 'notify_channels'").get() as { value: string }).value);
  // later steps add their own events
  assert.deepEqual(out[0].events.filter((e: string) => !['login_new_country', 'forward_failed'].includes(e)), ['service_down', 'backup_overdue', 'waf_update_failed', 'app_vulnerability', 'tripwire_hit']);
  assert.deepEqual(out[1].events, ['attack_spike']);
});
