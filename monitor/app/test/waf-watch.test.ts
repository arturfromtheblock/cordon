// Watch level (lib/waf-watch.ts): which audit log transactions are watch hits, their own table with the retention of the
// WAF hits, and the figures of Firewall › Watch level. Nothing of it may reach the table "waf".
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import { parseModsec } from '../lib/parse.ts';
import { splitWatch, wafRuleText, watchCount, watchIps, watchList, watchRules, watchTotals } from '../lib/waf-watch.ts';
import { wafLevel } from '../lib/waf-level.ts';
import { CAPPED_TABLES } from '../lib/db-cap.ts';
import { SCHEMA } from '../lib/db.ts';
import { migrate } from '../lib/schema.ts';
import { makeT } from '../lib/i18n/index.ts';

// "942130@2" = a rule of level 2
const line = (code: number, rules: string[], id = 'x1') => JSON.stringify({ transaction: { client_ip: '203.0.113.9', time_stamp: 'Sun Dec 20 10:00:00 2026', unique_id: id,
  request: { method: 'GET', uri: '/search?q=1' }, response: { http_code: code }, messages: rules.map((x) => x.split('@')).map(([r, l]) => ({ message: `m${r}`, details: { ruleId: r, severity: '2', data: '', match: '', tags: l ? ['OWASP_CRS', `paranoia-level/${l}`] : [] } })) } });
const split = (code: number, rules: string[], level: number | null = 1) => { const s = splitWatch(parseModsec(line(code, rules)), level); return { waf: s.waf.map((h) => h.ruleId), watch: s.watch.map((h) => h.ruleId) }; };

test('splitWatch: 12110 without a block is a watch hit, everything else stays a WAF hit', () => {
  assert.deepEqual(split(200, ['942130', '942131', '12110']), { waf: [], watch: ['942130', '942131'] });
  assert.deepEqual(split(200, ['942130', '980170', '12110']), { waf: [], watch: ['942130'] }, 'no summary rules');
  assert.deepEqual(split(200, ['12110']), { waf: [], watch: ['12110'] }, 'the marker itself when nothing else is named');
  // a transaction the WAF would block (949110 – also in mode "detect", where the answer is 200)
  assert.deepEqual(split(403, ['942100', '949110', '12110']), { waf: ['942100', '949110'], watch: [] });
  assert.deepEqual(split(200, ['942100', '949110', '12110']), { waf: ['942100', '949110'], watch: [] });
  assert.deepEqual(split(403, ['12101', '12110']), { waf: ['12101'], watch: [] });
  assert.deepEqual(split(460, ['12100', '12110']), { waf: ['12100'], watch: [] });
  assert.equal(parseModsec(line(460, ['12100']))[0].httpCode, 403, 'the client got a 403');
  // the application answers 403 too: no rule of the edge blocked, so it is a watch hit
  assert.deepEqual(split(403, ['942130@2', '942131@2', '12110']), { waf: [], watch: ['942130', '942131'] }, '403 of the application');
  assert.deepEqual(split(403, ['920350@1', '942130@2', '12110']), { waf: ['920350'], watch: ['942130'] });
  for (const own of ['959100', '949111', '200002', '10902', '12100']) assert.deepEqual(split(403, ['942130@2', own, '12110']), { waf: [own], watch: [] }, own);
  assert.deepEqual(split(200, ['920350']), { waf: ['920350'], watch: [] }, 'a hit as before');
  assert.deepEqual(splitWatch([], 1), { waf: [], watch: [] });
});

test('splitWatch: rules above the blocking level never become WAF hits', () => {
  assert.deepEqual(split(403, ['942100@1', '942130@2', '949110']), { waf: ['942100', '949110'], watch: [] }, 'blocked');
  assert.deepEqual(split(200, ['942100@1', '942130@2', '949110', '12110']), { waf: ['942100', '949110'], watch: [] }, 'mode "detect"');
  assert.deepEqual(split(502, ['920350@1', '942130@2']), { waf: ['920350'], watch: [] }, 'below the threshold of the watch level');
  assert.deepEqual(split(400, ['942130@2', '980170']), { waf: [], watch: [] }, 'nothing of its own');
  assert.deepEqual(split(500, ['920350@1', '942130@2', '12110']), { waf: ['920350'], watch: ['942130'] }, 'the own hit counts as before');
  assert.deepEqual(split(200, ['920350@1', '942130@2', '12110']), { waf: [], watch: ['920350', '942130'] });
  assert.deepEqual(split(403, ['942130@2', '949110'], 2), { waf: ['942130', '949110'], watch: [] }, 'blocking at level 2');
  assert.deepEqual(split(502, ['942130@2'], null), { waf: ['942130'], watch: [] }, 'level unknown: as before');
});

test('wafLevel: asked once a minute, the last answer survives a restart and an agent that is away', async () => {
  const d = new DatabaseSync(':memory:');
  d.exec(SCHEMA); migrate(d, 1000);
  let calls = 0, answer: { ok: boolean; data: unknown } = { ok: false, data: {} };
  const ask = async () => { calls++; return answer; };
  const a = wafLevel(d, ask);
  assert.equal(await a(0), null);
  answer = { ok: true, data: { current: { MODSEC_PARANOIA: '2' } } };
  assert.equal(await a(1000), null); assert.equal(calls, 1);
  assert.equal(await a(61000), 2);
  const b = wafLevel(d, async () => { throw new Error('away'); });
  assert.equal(await b(0), 2);
});

test('ingest: watch hits go into their own table and share the limits of the WAF hits', () => {
  assert.ok((CAPPED_TABLES as readonly string[]).includes('waf_watch'), 'byte limit');
  // lib/ingest.ts cannot be loaded here (path alias): row limit and retention are read as text
  const src = readFileSync(new URL('../lib/ingest.ts', import.meta.url), 'utf8');
  assert.equal([...src.matchAll(/for \(const t of (\[[^\]]*\]|\w+)\)/g)].filter((m) => m[1] === 'EVENT_TABLES').length, 2);
  assert.match(src, /EVENT_TABLES = \[[^\]]*'waf_watch'/);
  assert.match(src, /splitWatch\(parseModsec\(l\), blockLevel\)/);
});

test('figures of the watch page: hits by rule, requests and addresses, newest first, filters', () => {
  const d = new DatabaseSync(':memory:');
  d.exec(SCHEMA); migrate(d, 1000);
  const ins = d.prepare("INSERT INTO waf_watch(ts, unique_id, ip, method, uri, http_code, rule_id, msg) VALUES (?, ?, ?, 'GET', '/a', 200, ?, ?)");
  ins.run(100, 'a', '203.0.113.1', '942130', 'one'); ins.run(100, 'a', '203.0.113.1', '942131', 'two');
  ins.run(200, 'b', '203.0.113.2', '942130', 'one'); ins.run(900, 'c', '203.0.113.2', '942130', 'one');
  assert.deepEqual({ ...watchTotals(d, 0, 500) }, { requests: 2, rules: 2, ips: 2 });
  assert.deepEqual(watchRules(d, 0, 500).map((r) => [r.rule_id, r.msg, r.n, r.ips]), [['942130', 'one', 2, 2], ['942131', 'two', 1, 1]]);
  assert.deepEqual(watchIps(d, 0, 1000).map((r) => [r.ip, r.n]), [['203.0.113.2', 2], ['203.0.113.1', 1]]);
  assert.equal(watchCount(d, 0, 500, {}), 3);
  assert.deepEqual(watchList(d, 0, 500, { rule: '942130', limit: 10, offset: 0 }).map((r) => r.ts), [200, 100]);
  assert.deepEqual(watchList(d, 0, 500, { ip: '203.0.113.1', limit: 1, offset: 1 }).length, 1);
  assert.equal((d.prepare('SELECT COUNT(*) AS n FROM waf').get() as { n: number }).n, 0);
});

test('wafRuleText: Cordon\'s own rules have their own text, others keep the message of the rule', () => {
  const en = makeT('en').t, de = makeT('de').t;
  assert.equal(wafRuleText('942100', 'SQL Injection', en), 'SQL Injection');
  assert.equal(wafRuleText('942100', null, en), '');
  assert.equal(wafRuleText('12100', 'x', en), en('evt.decoyName'));
  assert.equal(wafRuleText('12101', 'x', de), de('evt.tripwire'));
  assert.equal(wafRuleText('12110', 'x', en), en('evt.watchOnly'));
});

test('step 14: the table exists on an updated database; channels that hear about stopped services also hear about tripwires', () => {
  const d = new DatabaseSync(':memory:');
  d.exec(SCHEMA); migrate(d);
  d.exec('DROP TABLE waf_watch; PRAGMA user_version = 13');
  d.prepare("INSERT INTO settings(key, value) VALUES ('notify_channels', ?)").run(JSON.stringify([{ id: 'a', events: ['service_down'] }, { id: 'b', events: ['attack_spike'] }, null]));
  migrate(d);
  assert.equal(watchCount(d, 0, 1, {}), 0);
  const out = JSON.parse((d.prepare("SELECT value FROM settings WHERE key = 'notify_channels'").get() as { value: string }).value);
  assert.ok(out[0].events.includes('tripwire_hit')); assert.deepEqual(out[1].events, ['attack_spike']); assert.equal(out[2], null);
  d.exec('PRAGMA user_version = 13'); migrate(d); // safe to run again
});
