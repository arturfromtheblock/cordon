// Notification "tripwire used" (v1.2.0): built from WAF hits of rule 12101, urgent, at most hourly per tripwire, and
// without anything of the request – only the configured name and note and the site.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { SCHEMA } from '../lib/db.ts';
import { migrate } from '../lib/schema.ts';
import { makeT } from '../lib/i18n/index.ts';
import { EVENTS, URGENT } from '../lib/notify/config.ts';
import { tripwireFindings, TRIPWIRE_SLACK_MS } from '../lib/notify/rules.ts';
import { applyFindings } from '../lib/notify/state.ts';
import { buildMessage } from '../lib/notify/message.ts';
import { detailText } from '../lib/notify/view.ts';

const NOW = Date.UTC(2026, 11, 20, 12, 0, 0), MIN = 60000;
const SITES = [{ id: 'app', enabled: true, domains: ['app.example.com'] }];
const WIRES = [{ name: 'svc-4f9a2c7e', note: 'password manager' }, { name: 'ops-11112222', note: '' }];
function fresh() {
  const d = new DatabaseSync(':memory:');
  d.exec(SCHEMA); migrate(d, NOW);
  const hit = (ts: number, rule: string, data: string | null, uri = '/login?token=abc') => {
    d.prepare("INSERT INTO waf(ts, unique_id, ip, method, uri, http_code, rule_id, msg, data) VALUES (?, ?, '203.0.113.9', 'POST', ?, 403, ?, 'x', ?)").run(ts, String(ts), uri, rule, data);
    d.prepare("INSERT INTO requests(ts, ip, method, uri, status, host) VALUES (?, '203.0.113.9', 'POST', ?, 403, 'app.example.com')").run(ts + 300, uri);
  };
  return { d, hit };
}

test('the event exists and is urgent', () => {
  assert.ok((EVENTS as readonly string[]).includes('tripwire_hit'));
  assert.ok(URGENT.has('tripwire_hit'));
});

test('one finding per tripwire with note, site and number of tries; other rules and old hits say nothing', () => {
  const { d, hit } = fresh();
  hit(NOW - MIN, '12101', 'SVC-4F9A2C7E'); hit(NOW - 2 * MIN, '12101', 'svc-4f9a2c7e'); hit(NOW - MIN, '12100', 'admin');
  hit(NOW - 3 * 60 * MIN, '12101', 'ops-11112222');
  assert.deepEqual(tripwireFindings(d, WIRES, SITES, NOW - MIN), [{ event: 'tripwire_hit', subject: 'svc-4f9a2c7e', active: true,
    data: { name: 'svc-4f9a2c7e', note: 'password manager', site: 'app', count: 2 } }]);
  // a hit read from the log a little late is still seen
  assert.ok(TRIPWIRE_SLACK_MS >= MIN);
  // a hit no current tripwire explains (removed since, value hidden) is reported without a name
  hit(NOW, '12101', null);
  const other = tripwireFindings(d, WIRES, SITES, NOW - MIN).find((f) => f.subject === null);
  assert.equal(other?.active, true); assert.equal(other?.data.name, '');
  assert.deepEqual(tripwireFindings(fresh().d, WIRES, SITES, NOW), []);
});

test('announced at once, then at most once an hour for the same tripwire', () => {
  const { d, hit } = fresh();
  hit(NOW, '12101', 'svc-4f9a2c7e');
  const at = (now: number) => applyFindings(d, tripwireFindings(d, WIRES, SITES, now - MIN), now).length;
  assert.equal(at(NOW), 1);
  assert.equal(at(NOW + MIN), 0);
  hit(NOW + 30 * MIN, '12101', 'svc-4f9a2c7e');
  assert.equal(at(NOW + 30 * MIN), 0);
  hit(NOW + 61 * MIN, '12101', 'svc-4f9a2c7e');
  assert.equal(at(NOW + 61 * MIN), 1);
});

test('the message names tripwire, note and site, high priority, nothing of the request', () => {
  const { d, hit } = fresh();
  hit(NOW, '12101', 'svc-4f9a2c7e found within ARGS:email');
  const [finding] = tripwireFindings(d, WIRES, SITES, NOW);
  for (const l of ['en', 'de'] as const) {
    const m = buildMessage(makeT(l).t, { kind: 'raised', finding }, NOW);
    assert.match(m.text, /svc-4f9a2c7e/); assert.match(m.text, /password manager/); assert.match(m.text, /app/);
    assert.equal(m.priority, 'high'); assert.equal(m.json.site, 'app');
    assert.ok(!/203\.0\.113|token|ARGS/.test(JSON.stringify(m)));
    const bare = buildMessage(makeT(l).t, { kind: 'raised', finding: { ...finding, subject: null, data: { name: '', note: '', site: '', count: 1 } } }, NOW);
    assert.ok(!/\{\w+\}|  /.test(bare.text), bare.text); assert.equal(bare.json.site, null);
  }
  const ctx = { site: () => null, mode: () => null };
  assert.equal(detailText({ event: 'tripwire_hit', subject: 'svc-4f9a2c7e' }, makeT('en').t, ctx), 'svc-4f9a2c7e');
  assert.equal(detailText({ event: 'tripwire_hit', subject: null }, makeT('en').t, ctx), '–');
});

test('many tries at one name do not hide a try at another', () => {
  const { d } = fresh(), add = d.prepare('INSERT INTO waf(ts, ip, uri, rule_id, data) VALUES (?,?,?,?,?)');
  add.run(NOW - 2000, '198.51.100.2', '/login', '12101', 'svc-4f9a2c7e');
  for (let i = 0; i < 700; i++) add.run(NOW - 1000, '198.51.100.1', '/login', '12101', 'other-name-1');
  const f = tripwireFindings(d, [{ name: 'svc-4f9a2c7e', note: '' }, { name: 'other-name-1', note: '' }], SITES, NOW - MIN);
  assert.deepEqual(f.map((x) => [x.subject, x.data.count]).sort(), [['other-name-1', 700], ['svc-4f9a2c7e', 1]]);
});
