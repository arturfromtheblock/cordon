// Bot check and user-agent rules across the pieces: the site rule messages have translations, and the demo data shows
// every new mark (rows the user-agent rules and the bot check of the invented shop would write).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { SCHEMA } from '../lib/db.ts';
import { migrate } from '../lib/schema.ts';
import { demoSites, demoUaRules, seedDb } from '../lib/demo-data.ts';
import { checkSite, BOT_TTL_H } from '../lib/sites.ts';
import { knownSiteMessage, siteMessage } from '../lib/site-messages.ts';
import { makeT } from '../lib/i18n/index.ts';
import { requestMark } from '../lib/request-mark.ts';
import { botStatsBySite } from '../lib/site-stats.ts';
import { uaRuleHits } from '../lib/ua-preview.ts';

const NOW = Date.UTC(2026, 10, 16, 13, 37, 0);
const messageOf = (fn: () => unknown): string => { try { fn(); return ''; } catch (e) { return (e as Error).message; } };

test('every bot check message of the site rules has a translation in both languages', () => {
  const base = demoSites(NOW)[0];
  const messages = [
    messageOf(() => checkSite({ ...base, botCheck: 'on' }, [])),
    messageOf(() => checkSite({ ...base, botCheck: { mode: 'strict', ttlH: 24, skipPaths: [] } }, [])),
    messageOf(() => checkSite({ ...base, botCheck: { mode: 'all', ttlH: 0, skipPaths: [] } }, [])),
    messageOf(() => checkSite({ ...base, botCheck: { mode: 'all', ttlH: 169, skipPaths: [] } }, [])),
    messageOf(() => checkSite({ ...base, uaRules: 'yes' }, [])),
  ];
  assert.deepEqual(messages.slice(0, 3), ['Invalid bot check settings', 'Unknown bot check mode', `Validity: ${BOT_TTL_H.min}–${BOT_TTL_H.max} hours`]);
  for (const m of messages) {
    assert.ok(m, 'the rule refuses the value');
    assert.ok(knownSiteMessage(m), m);
    for (const l of ['en', 'de'] as const) assert.notEqual(siteMessage(m, makeT(l).t), m, `${l}: ${m}`);
  }
  assert.equal(siteMessage('Validity: 1–168 hours', makeT('en').t), 'The validity needs 1–168 hours.');
});

test('demo: the sites pass the rules, one has the bot check on', () => {
  const sites = demoSites(NOW);
  for (const s of sites) assert.doesNotThrow(() => checkSite(s, []), s.id);
  assert.deepEqual(sites.filter((s) => s.botCheck.mode !== 'off').map((s) => s.id), ['shop']);
  assert.ok(sites.every((s) => s.uaRules === true));
});

test('demo: the seeded requests show every mark, and the rules explain them', () => {
  const d = new DatabaseSync(':memory:');
  d.exec(SCHEMA);
  migrate(d, NOW);
  seedDb(d, { now: NOW, days: 2, scale: 1 });
  const rows = d.prepare('SELECT status, uar, bot, COUNT(*) AS n FROM requests GROUP BY status, uar, bot').all() as unknown as { status: number; uar: number | null; bot: string | null; n: number }[];
  const marks = new Map<string, number>();
  for (const r of rows) { const m = requestMark(r.status, r.uar, r.bot); if (m) marks.set(m, (marks.get(m) ?? 0) + r.n); }
  for (const m of ['userAgent', 'checked', 'checkFailed', 'checkPassed']) assert.ok((marks.get(m) ?? 0) > 0, m);
  // marks are rare next to ordinary traffic
  const total = rows.reduce((a, r) => a + r.n, 0);
  assert.ok([...marks.values()].reduce((a, b) => a + b, 0) < total * 0.02);
  // bot check rows belong to the shop only
  const hosts = d.prepare('SELECT DISTINCT host FROM requests WHERE bot IS NOT NULL').all() as unknown as { host: string }[];
  assert.deepEqual(hosts.map((h) => h.host), ['shop.example.com']);
  const stat = botStatsBySite(d, NOW - 2 * 86400000, NOW + 1, demoSites(NOW)).get('shop')!;
  assert.ok(stat.checked > 0 && stat.passed > 0 && stat.notSolved > 0);
  assert.equal(stat.checked, stat.passed + stat.notSolved);
  // every request an own rule applied to in the last 24 hours is explained by one of the demo rules (3: the shipped list)
  const rules = demoUaRules(NOW).rules;
  const hits = uaRuleHits(d, rules, NOW);
  const applied = (d.prepare('SELECT COUNT(*) AS n FROM requests WHERE uar IN (1, 2) AND ts >= ? AND ts <= ?').get(NOW - 86400000, NOW) as { n: number }).n;
  assert.ok(applied > 0);
  assert.equal([...hits.byRule.values()].reduce((a, b) => a + b, 0), applied);
  assert.equal(hits.empty, 0);
});
