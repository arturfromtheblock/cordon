// Demo data of Bans › Detection: a valid setting, a hit for every part, and only addresses of the documentation ranges.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import { SCHEMA } from '../lib/db.ts';
import { migrate } from '../lib/schema.ts';
import { demoAgent } from '../lib/demo-agent.ts';
import { demoCountry, seedDb } from '../lib/demo-data.ts';
import { checkDetect, cleanDetect } from '../lib/detect.ts';
import { BOT_GROUPS } from '../lib/detect-limits.ts';
import { detectStats } from '../lib/detect-stats.ts';

const NOW = Date.UTC(2026, 11, 20, 12);
test('the demo agent answers GET /detect with a valid setting and refuses changes', () => {
  const a = demoAgent('GET', '/detect', NOW);
  assert.equal(a.status, 200);
  assert.doesNotThrow(() => checkDetect(a.data));
  const v = cleanDetect(a.data)!;
  assert.deepEqual(Object.keys(v.paths), ['app', 'shop', 'api']);
  // the figures of the list that ships with the agent
  const list = JSON.parse(readFileSync(new URL('../../control/bot-list.json', import.meta.url), 'utf8')) as Record<string, string[]>;
  assert.deepEqual(v.counts, Object.fromEntries(BOT_GROUPS.map((g) => [g, list[g].length])));
  assert.equal(demoAgent('POST', '/detect', NOW).status, 403);
});

test('every part has hits, seeded the same way each time', () => {
  const seed = () => { const d = new DatabaseSync(':memory:'); d.exec(SCHEMA); migrate(d, NOW); const bans = seedDb(d, { now: NOW, days: 7, scale: 0.02 }); return { d, bans }; };
  const { d, bans } = seed();
  const v = cleanDetect(demoAgent('GET', '/detect', NOW).data)!;
  const s = detectStats(d, { paths: v.paths, names: v.set.decoyNames, wires: v.set.tripwires.map((w) => w.name) }, NOW);
  assert.ok(s.attack > 0 && s.watch > 0 && s.names.size > 0);
  assert.ok(Object.values(s.paths).some((n) => n > 0));
  assert.deepEqual([...s.wires.values()].map((w) => w.n), [1], 'one tripwire was used');
  const jail = d.prepare("SELECT DISTINCT ip FROM f2b_events WHERE jail = 'cordon-decoy'").all() as { ip: string }[];
  assert.ok(jail.length > 0);
  for (const { ip } of jail) { assert.ok(demoCountry(ip)); assert.ok(!bans.permanent.includes(ip)); }
  const sum = (x: DatabaseSync) => x.prepare('SELECT COUNT(*) AS n, SUM(ts % 1000003) AS s FROM waf_watch').get();
  assert.deepEqual({ ...sum(seed().d) }, { ...sum(d) });
});
