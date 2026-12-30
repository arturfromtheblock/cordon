// Message texts (lib/notify/message.ts): content rules, both languages, whitelisted fields only.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { en } from '../lib/i18n/en.ts';
import { makeT, placeholders } from '../lib/i18n/index.ts';
import { EVENTS, URGENT, type EventKey, type Finding } from '../lib/notify/config.ts';
import { buildMessage, digestMessage, testMessage } from '../lib/notify/message.ts';
import type { Transition } from '../lib/notify/state.ts';

const NOW = Date.UTC(2026, 10, 12, 12, 0, 0);
const MIN = 60000;
const tEn = makeT('en').t, tDe = makeT('de').t;

const SAMPLE: Record<EventKey, { subject: string | null; data: Finding['data'] }> = {
  target_down: { subject: 'app', data: { name: 'app.example.com', fails: 3, since: NOW - 5 * MIN, status: 503 } },
  cert_expiring: { subject: '_main', data: { days: 5, expired: 0 } },
  cert_renew_failed: { subject: 'shop', data: { site: 'shop', at: NOW - MIN } },
  service_down: { subject: 'cordon-nginx', data: { seconds: 150, unhealthy: 1 } },
  attack_spike: { subject: 'waf_blocks', data: { count: 80, minutes: 10 } },
  mode_changed: { subject: '12', data: { mode: 'protect', actor: 'ana', reason: 'maintenance' } },
  update_available: { subject: 'v0.14.0', data: { version: 'v0.14.0' } },
  login_failures: { subject: null, data: { count: 12, minutes: 15 } },
  dns_failover: { subject: null, data: {} },
  attack_mode: { subject: null, data: { auto: 1 } },
  secrets_exported: { subject: '13', data: { actor: 'ana', at: NOW } },
  backup_overdue: { subject: null, data: {} },
  waf_update_failed: { subject: null, data: { code: 'trial' } },
  tripwire_hit: { subject: 'svc-4f9a2c7e', data: { name: 'svc-4f9a2c7e', note: 'team wiki', site: 'app', count: 1 } },
  app_vulnerability: { subject: 'app', data: { name: 'app.example.com', count: 2, exploited: 0, packages: '[{"p":"next","v":"15.2.2","f":"15.2.6","n":2,"c":2,"x":0}]' } },
  login_new_country: { subject: 'app|BR|1', data: { site: 'app.example.com', id: 'app', cc: 'BR', ip: '203.0.113.9', at: NOW } },
  forward_failed: { subject: null, data: {} },
  hook_new_sender: { subject: 'app', data: { site: 'app.example.com', count: 1, known: '198.51.100.8', list: JSON.stringify([{ ip: '203.0.113.8', cc: 'DE', path: '/api/hooks/*', at: NOW }]) } },
  hook_refused: { subject: 'app', data: { site: 'app.example.com', count: 3, why: 'country', path: '/api/hooks/*', ip: '203.0.113.8', at: NOW } },
};
/** the events whose message names an address */
const WITH_ADDRESS: readonly EventKey[] = ['login_new_country', 'hook_new_sender', 'hook_refused'];
const RECOVERY: EventKey[] = ['target_down', 'service_down', 'cert_expiring', 'dns_failover', 'backup_overdue', 'waf_update_failed', 'forward_failed', 'attack_mode'];
const tr = (event: EventKey, kind: Transition['kind'], extra: Finding['data'] = {}, over: Partial<Finding> = {}): Transition =>
  ({ kind, finding: { event, subject: SAMPLE[event].subject, active: kind !== 'recovered', data: { ...SAMPLE[event].data, ...extra }, ...over } });

test('every event has a subject and text in English and German for raised, and for recovered where it applies', () => {
  for (const t of [tEn, tDe]) {
    for (const ev of EVENTS) {
      for (const kind of ['raised', ...(RECOVERY.includes(ev) ? ['recovered'] : [])] as const) {
        const m = buildMessage(t, tr(ev, kind), NOW);
        assert.ok(m.subject.length > 3 && m.text.length > 10, `${t === tEn ? 'en' : 'de'} ${ev} ${kind}`);
        assert.ok(!/\{\w+\}/.test(m.subject + m.text), `open placeholder in ${ev} ${kind}: ${m.subject} / ${m.text}`);
        assert.ok(!/notify\./.test(m.subject + m.text), `missing key in ${ev} ${kind}`);
      }
    }
  }
  assert.notEqual(buildMessage(tEn, tr('target_down', 'raised'), NOW).subject, buildMessage(tDe, tr('target_down', 'raised'), NOW).subject);
  assert.notEqual(buildMessage(tEn, tr('target_down', 'raised'), NOW).subject, buildMessage(tEn, tr('target_down', 'recovered'), NOW).subject);
});

test('cert_expiring reminder, one day left and expired have their own wording', () => {
  const rem = buildMessage(tEn, tr('cert_expiring', 'reminder'), NOW);
  assert.match(rem.subject, /Reminder/);
  assert.equal(rem.json.state, 'reminder');
  assert.match(buildMessage(tEn, tr('cert_expiring', 'raised', { days: 1 }), NOW).text, /1 day\b/);
  assert.match(buildMessage(tEn, tr('cert_expiring', 'raised', { days: 5 }), NOW).text, /5 days/);
  assert.match(buildMessage(tEn, tr('cert_expiring', 'raised', { days: 0, expired: 1 }), NOW).text, /expired/);
  assert.match(buildMessage(tDe, tr('cert_expiring', 'raised', { days: 1 }), NOW).text, /1 Tag\b/);
});

test('texts carry the whitelisted facts', () => {
  const m = buildMessage(tEn, tr('target_down', 'raised'), NOW);
  assert.match(m.subject, /app\.example\.com/);
  assert.match(m.text, /3 /);
  assert.match(m.text, /503/);
  assert.match(m.text, /2026-11-12T11:55:00Z/);
  const mode = buildMessage(tEn, tr('mode_changed', 'raised'), NOW);
  assert.match(mode.text, /protect/);
  assert.match(mode.text, /ana/);
  assert.match(mode.text, /maintenance/);
  assert.match(buildMessage(tEn, tr('service_down', 'raised'), NOW).text, /cordon-nginx/);
  assert.match(buildMessage(tEn, tr('update_available', 'raised', { version: 'v0.14.0' }), NOW).text, /v0\.14\.0/);
  assert.match(buildMessage(tEn, tr('update_available', 'raised', { images: 'nginx,node', version: '' }, { subject: 'images:nginx,node' }), NOW).text, /nginx, ?node/);
  assert.match(buildMessage(tEn, tr('attack_spike', 'raised', {}, { subject: 'new_bans' }), NOW).text, /banned/);
});

test('only whitelisted fields get in: addresses, query strings and token-like values never appear in text or json', () => {
  const evil = { ip: '203.0.113.9', client: '198.51.100.7', url: 'https://x.example/path?token=abcdef0123456789abcdef', query: 'a=1&password=hunter2hunter2',
    token: 'sk_live_abcdef0123456789abcdef', secret: 'topsecretvalue', header: 'Bearer abcdef0123456789', uri: '/login?session=deadbeefdeadbeef', ua: 'curl/8' };
  for (const t of [tEn, tDe]) for (const ev of EVENTS.filter((e) => !WITH_ADDRESS.includes(e))) for (const kind of ['raised', 'recovered', 'reminder'] as const) {
    const m = buildMessage(t, tr(ev, kind, evil), NOW);
    const blob = JSON.stringify(m);
    for (const needle of ['203.0.113.9', '198.51.100.7', 'token=', 'password', 'hunter2', 'sk_live', 'topsecret', 'Bearer', 'deadbeef', 'curl/8', '?']) {
      assert.ok(!blob.includes(needle), `${ev} ${kind} leaked ${needle}`);
    }
    assert.ok(!/\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/.test(blob.replace(/\d{4}-\d\d-\d\dT[\d:]+Z/g, '').replace(/v\d+\.\d+\.\d+/g, '')), 'no address');
  }
  // the webhook events name the sender and the path as entered; a forged list, path or reason gets nothing else in
  const forged = { ...evil, ip: 'x" y', path: '/a?token=abcdef', why: 'sk_live', known: '198.51.100.8,topsecret', list: JSON.stringify([{ ip: 'topsecret' }, { ip: '203.0.113.8', path: '/a?token=x', cc: 'sk_live', at: 'deadbeef' }]) };
  for (const ev of ['hook_new_sender', 'hook_refused'] as const) for (const x of [evil, forged]) {
    const m = JSON.stringify(buildMessage(tEn, tr(ev, 'raised', x), NOW));
    for (const needle of ['198.51.100.7', 'token=', 'hunter2', 'sk_live', 'topsecret', 'Bearer', 'deadbeef', 'curl/8', '?']) assert.ok(!m.includes(needle), `${ev} ${needle}`);
  }
  // the sign-in event: the person must be able to tell whether it was them – and nothing else
  const own = JSON.stringify(buildMessage(tEn, tr('login_new_country', 'raised', { ...evil, ip: '203.0.113.9' }), NOW));
  assert.match(own, /203\.0\.113\.9/);
  for (const needle of ['198.51.100.7', 'token=', 'hunter2', 'sk_live', 'topsecret', 'Bearer', 'deadbeef', 'curl/8', '?']) assert.ok(!own.includes(needle), needle);
  assert.doesNotMatch(JSON.stringify(buildMessage(tEn, tr('login_new_country', 'raised', { ip: 'x\" y' }), NOW)), /x\\\\?" y/);
});

test('json for webhooks is exactly { event, state, site, title, text, time, version }', () => {
  const prev = process.env.APP_VERSION;
  process.env.APP_VERSION = 'v0.13.0';
  try {
    const m = buildMessage(tEn, tr('target_down', 'raised'), NOW);
    assert.deepEqual(Object.keys(m.json).sort(), ['event', 'site', 'state', 'text', 'time', 'title', 'version']);
    assert.deepEqual(m.json, { event: 'target_down', state: 'raised', site: 'app', title: m.subject, text: m.text, time: '2026-11-12T12:00:00.000Z', version: 'v0.13.0' });
    assert.equal(buildMessage(tEn, tr('target_down', 'recovered'), NOW).json.state, 'recovered');
    assert.equal(buildMessage(tEn, tr('login_failures', 'raised'), NOW).json.site, null);
    assert.equal(buildMessage(tEn, tr('service_down', 'raised'), NOW).json.site, null);
    assert.equal(buildMessage(tEn, tr('cert_expiring', 'raised'), NOW).json.site, null, 'the main certificate is not a site');
    assert.equal(buildMessage(tEn, tr('cert_renew_failed', 'raised'), NOW).json.site, 'shop');
    const dash = buildMessage(tEn, tr('cert_expiring', 'raised', {}, { subject: '_dashboard' }), NOW);
    assert.equal(dash.json.site, null, 'the dashboard certificate is not a site');
    assert.match(dash.subject, /dashboard certificate/);
    const siteMain = buildMessage(tEn, tr('cert_expiring', 'raised', {}, { subject: 'main' }), NOW);
    assert.equal(siteMain.json.site, 'main', 'a site with the id "main" is a site, not the main certificate');
    assert.ok(!/main certificate/.test(siteMain.subject), siteMain.subject);
    delete process.env.APP_VERSION;
    assert.equal(buildMessage(tEn, tr('login_failures', 'raised'), NOW).json.version, 'dev');
  } finally { if (prev === undefined) delete process.env.APP_VERSION; else process.env.APP_VERSION = prev; }
});

test('priority is high for urgent events when raised, otherwise default', () => {
  for (const ev of EVENTS) {
    assert.equal(buildMessage(tEn, tr(ev, 'raised'), NOW).priority, URGENT.has(ev) ? 'high' : 'default', ev);
    if (RECOVERY.includes(ev)) assert.equal(buildMessage(tEn, tr(ev, 'recovered'), NOW).priority, 'default', `${ev} recovered`);
  }
  assert.equal(buildMessage(tEn, tr('cert_expiring', 'reminder'), NOW).priority, 'default');
});

test('the mode-change reason is cut to 200 characters and loses control characters', () => {
  const m = buildMessage(tEn, tr('mode_changed', 'raised', { reason: `line1\nline2\r\u0000\u0007${'x'.repeat(500)}` }), NOW);
  assert.ok(!/[\u0000-\u001f\u007f]/.test(m.text), 'no control characters');
  assert.ok(m.text.includes('line1'));
  assert.ok(!m.text.includes('x'.repeat(201)));
  assert.ok(m.text.includes('x'.repeat(150)));
  assert.ok(!/[\u0000-\u001f\u007f]/.test(m.subject));
  const none = buildMessage(tEn, tr('mode_changed', 'raised', { reason: '' }), NOW);
  assert.ok(!/Reason/.test(none.text));
});

test('testMessage and digestMessage exist in both languages', () => {
  for (const t of [tEn, tDe]) {
    const m = testMessage(t, NOW);
    assert.ok(m.subject.length > 3 && m.text.length > 10 && !/notify\./.test(m.subject + m.text));
    assert.equal(m.json.event, 'test');
    assert.equal(m.priority, 'default');
    const dg = digestMessage(t, [{ title: 'Attack spike detected', time: '2026-11-12T01:00:00.000Z' }, { title: 'Many failed sign-ins', time: '2026-11-12T02:00:00.000Z' }], NOW);
    assert.match(dg.subject, /2/);
    assert.ok(dg.text.includes('Attack spike detected') && dg.text.includes('Many failed sign-ins'));
    assert.equal(dg.json.event, 'digest');
  }
  const many = Array.from({ length: 80 }, (_, i) => ({ title: `Event ${i}`, time: '2026-11-12T01:00:00.000Z' }));
  const dg = digestMessage(tEn, many, NOW);
  assert.match(dg.subject, /80/);
  assert.ok(dg.text.split('\n').length <= 52, 'long digests are cut');
  assert.match(dg.text, /more/);
});

test('notify message keys: same placeholders in both languages', async () => {
  const { de } = await import('../lib/i18n/de.ts');
  const keys = Object.keys(en).filter((k) => k.startsWith('notify.')) as (keyof typeof en)[];
  assert.ok(keys.length >= 30);
  for (const k of keys) assert.deepEqual(placeholders(de[k]), placeholders(en[k]), k);
  for (const k of keys) assert.ok(!/—|–/.test(de[k]), `${k}: no dashes in German`);
});
