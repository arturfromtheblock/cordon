// Preview and hits of the user-agent rules (lib/ua-preview.ts) against an in-memory database.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { SCHEMA } from '../lib/db.ts';
import { migrate } from '../lib/schema.ts';
import { likeContains, UA_PREVIEW_TOP, UA_WINDOW_MS, uaPreview, uaRuleHits } from '../lib/ua-preview.ts';

const NOW = Date.UTC(2026, 10, 16, 12, 0, 0);
const HOUR = 3600000;

function freshDb(): DatabaseSync {
  const d = new DatabaseSync(':memory:');
  d.exec(SCHEMA);
  migrate(d, NOW);
  return d;
}
function add(d: DatabaseSync, ts: number, ua: string | null, n = 1, uar: number | null = null, status = 200) {
  const st = d.prepare('INSERT INTO requests(ts, ip, status, host, ua, uar) VALUES (?, ?, ?, ?, ?, ?)');
  for (let i = 0; i < n; i++) st.run(ts - i, '203.0.113.5', status, 'app.example.com', ua, uar);
}

test('likeContains: % _ and the escape character stand for themselves', () => {
  assert.equal(likeContains('sqlmap'), '%sqlmap%');
  assert.equal(likeContains('100%'), '%100\\%%');
  assert.equal(likeContains('a_b'), '%a\\_b%');
  assert.equal(likeContains('a\\b'), '%a\\\\b%');
  assert.equal(likeContains("x' OR 1=1 --"), "%x' OR 1=1 --%");
});

test('uaPreview: counts requests of the last 24 hours whose User-Agent contains the text, in any case', () => {
  const d = freshDb();
  add(d, NOW - HOUR, 'sqlmap/1.8#stable', 4);
  add(d, NOW - 2 * HOUR, 'SQLMap/1.7', 2);
  add(d, NOW - 3 * HOUR, 'Mozilla/5.0 (compatible; sqlmap)', 1);
  add(d, NOW - HOUR, 'curl/8.11.1', 9);
  add(d, NOW - HOUR, null, 3);
  add(d, NOW - UA_WINDOW_MS - 5000, 'sqlmap/1.8#stable', 7);   // older than 24 hours
  const p = uaPreview(d, 'sqlmap', NOW);
  assert.equal(p.n, 7);
  assert.deepEqual(p.top, [{ ua: 'sqlmap/1.8#stable', n: 4 }, { ua: 'SQLMap/1.7', n: 2 }, { ua: 'Mozilla/5.0 (compatible; sqlmap)', n: 1 }]);
  assert.deepEqual(uaPreview(d, 'SQLMAP', NOW), p);
  assert.deepEqual(uaPreview(d, 'nikto', NOW), { n: 0, top: [] });
});

test('uaPreview: at most the 5 most frequent User-Agents, the count covers all of them', () => {
  const d = freshDb();
  for (let i = 1; i <= 8; i++) add(d, NOW - i * 60000, `bot-${i}/1.0`, i);
  const p = uaPreview(d, 'bot-', NOW);
  assert.equal(p.n, 36);
  assert.equal(p.top.length, UA_PREVIEW_TOP);
  assert.deepEqual(p.top.map((x) => x.n), [8, 7, 6, 5, 4]);
  assert.equal(uaPreview(d, 'bot-', NOW, 2).top.length, 2);
  assert.equal(uaPreview(d, 'bot-', NOW, 1000).top.length, 8);
  assert.equal(uaPreview(d, 'bot-', NOW, NaN).top.length, UA_PREVIEW_TOP);
});

test('uaPreview: LIKE wildcards, the escape character and quotes in the text match only themselves', () => {
  const d = freshDb();
  add(d, NOW - 1000, 'load 100% test', 1);
  add(d, NOW - 2000, 'load 1000 test', 1);
  add(d, NOW - 3000, 'snake_case/1', 1);
  add(d, NOW - 4000, 'snakeXcase/1', 1);
  add(d, NOW - 5000, 'back\\slash', 1);
  add(d, NOW - 6000, "it's", 1);
  assert.deepEqual(uaPreview(d, '100%', NOW).top.map((x) => x.ua), ['load 100% test']);
  assert.deepEqual(uaPreview(d, '%', NOW).top.map((x) => x.ua), ['load 100% test']);
  assert.deepEqual(uaPreview(d, 'snake_case', NOW).top.map((x) => x.ua), ['snake_case/1']);
  assert.deepEqual(uaPreview(d, '_', NOW).top.map((x) => x.ua), ['snake_case/1']);
  assert.deepEqual(uaPreview(d, 'back\\slash', NOW).top.map((x) => x.ua), ['back\\slash']);
  assert.deepEqual(uaPreview(d, '\\', NOW).top.map((x) => x.ua), ['back\\slash']);
  assert.deepEqual(uaPreview(d, "t's", NOW).top.map((x) => x.ua), ["it's"]);
  assert.equal(uaPreview(d, "' OR '1'='1", NOW).n, 0);
  assert.equal((d.prepare('SELECT COUNT(*) AS n FROM requests').get() as { n: number }).n, 6);
});

test('uaPreview: reads through the time index', () => {
  const d = freshDb();
  const plan = d.prepare("EXPLAIN QUERY PLAN SELECT COUNT(*) AS n FROM requests WHERE ts >= ? AND ts <= ? AND ua LIKE ? ESCAPE '\\'").all(0, 1, '%x%') as { detail: string }[];
  assert.match(plan.map((p) => p.detail).join(' '), /USING INDEX requests_ts/);
});

const RULES = [
  { text: 'sqlmap', action: 'block' }, { text: 'curl/', action: 'block' }, { text: 'Curl/8', action: 'block' },
  { text: 'HeadlessChrome', action: 'check' }, { text: 'bot', action: 'check' }, { text: 'never-seen', action: 'block' },
];

test('uaRuleHits: hits of the last 24 hours per rule from one grouped query – the first rule of the request\'s action in list order', () => {
  const d = freshDb();
  add(d, NOW - HOUR, 'sqlmap/1.8#stable', 14, 1, 444);
  add(d, NOW - HOUR, 'SQLMAP/1.7', 2, 1, 444);
  add(d, NOW - HOUR, 'curl/8.11.1', 5, 1, 444);                 // "curl/" stands before "Curl/8": it gets the hits
  add(d, NOW - HOUR, 'Mozilla/5.0 HeadlessChrome/142.0', 3, 2, 403);
  add(d, NOW - HOUR, 'SomeBot/2.0', 4, 2, 403);
  add(d, NOW - HOUR, 'sqlmap-bot/1.0', 6, 2, 403);              // sent to the check: counted for the check rule "bot", not for "sqlmap"
  add(d, NOW - HOUR, 'sqlmap/1.8#stable', 9, 0, 200);           // rule did not apply (allowlisted, LAN, site switch off)
  add(d, NOW - HOUR, 'sqlmap/1.8#stable', 9, null, 444);        // line without the field
  add(d, NOW - HOUR, 'gone/1.0', 8, 1, 444);                    // rule removed since: not counted
  add(d, NOW - HOUR, null, 7, 1, 444);                          // no User-Agent, blocked by the switch
  add(d, NOW - HOUR, null, 2, 0, 200);
  add(d, NOW - UA_WINDOW_MS - 5000, 'sqlmap/1.8#stable', 50, 1, 444); // older than 24 hours
  const h = uaRuleHits(d, RULES, NOW);
  assert.deepEqual([...h.byRule].sort(), [['bot', 10], ['curl/', 5], ['headlesschrome', 3], ['sqlmap', 16]]);
  assert.equal(h.empty, 7);
  assert.deepEqual(uaRuleHits(d, [], NOW), { byRule: new Map(), empty: 7 });
  assert.deepEqual(uaRuleHits(freshDb(), RULES, NOW), { byRule: new Map(), empty: 0 });
});
