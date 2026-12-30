// Webhook paths (lib/hook-senders.ts): a delivery from an address not seen there before, and a delivery the proxy refused.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { SCHEMA } from '../lib/db.ts';
import { migrate, SCHEMA_VERSION } from '../lib/schema.ts';
import { parseAccess } from '../lib/parse.ts';
import { makeT } from '../lib/i18n/index.ts';
import { EVENTS, URGENT } from '../lib/notify/config.ts';
import { hookRefusedFindings, hookSenderFindings, pruneHookSenders, readHookSenders, type HookSite } from '../lib/hook-senders.ts';
import { applyFindings } from '../lib/notify/state.ts';
import { buildMessage } from '../lib/notify/message.ts';
import { detailText } from '../lib/notify/view.ts';

const MIN = 60000, HOUR = 60 * MIN, DAY = 24 * HOUR, NOW = Date.UTC(2026, 11, 30, 12);
const SITES: HookSite[] = [{ id: 'app', domains: ['app.example.com', 'www.example.com'], hooks: ['/api/hooks/*'] }, { id: 'shop', domains: ['shop.example.com'], hooks: [] }];
const A = '203.0.113.10', B = '198.51.100.20', C = '192.0.2.30';
type Row = { ts: number; ip?: string; method?: string; uri?: string; status?: number; host?: string; edge?: number | null; ban?: number; geo?: number; mode?: number; uar?: number; allow?: string };
function fresh() {
  const d = new DatabaseSync(':memory:'); d.exec(SCHEMA); migrate(d, NOW);
  const st = d.prepare('INSERT INTO requests(ts, ip, cc, method, uri, status, host, edge, ban, geo, mode, uar, allow) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)');
  const req = (r: Row) => st.run(r.ts, r.ip ?? A, 'DE', r.method ?? 'POST', r.uri ?? '/api/hooks/orders?key=topsecret', r.status ?? 200, r.host ?? 'app.example.com',
    r.edge ?? 0, r.ban ?? 0, r.geo ?? 1, r.mode ?? 0, r.uar ?? 0, r.allow ?? null);
  const tick = async (now: number) => { await readHookSenders(d, SITES, [], now, 3); return applyFindings(d, hookSenderFindings(d, SITES, now), now); };
  return { d, req, tick };
}

test('both events exist, are not urgent, and no channel gets them by itself', () => {
  for (const e of ['hook_new_sender', 'hook_refused'] as const) { assert.ok(EVENTS.includes(e)); assert.ok(!URGENT.has(e)); }
  const d = new DatabaseSync(':memory:'); d.exec(SCHEMA); migrate(d);
  d.prepare("INSERT INTO settings(key, value) VALUES ('notify_channels', ?)").run(JSON.stringify([{ id: 'a', events: ['service_down'] }]));
  for (let i = 0; i < 2; i++) { d.exec('PRAGMA user_version = 17'); assert.equal(migrate(d), SCHEMA_VERSION); }
  assert.deepEqual(JSON.parse((d.prepare("SELECT value FROM settings WHERE key = 'notify_channels'").get() as { value: string }).value)[0].events, ['service_down']);
  assert.doesNotThrow(() => d.exec('SELECT edge FROM requests; SELECT site, path, ip, cc, first, last, alerted FROM hook_senders'));
});

test('parseAccess: edge = the proxy answered itself', () => {
  const l = (up: string) => `203.0.113.9 - [20/Dec/2026:12:00:00 +0000] "POST /x HTTP/2.0" 503 10 rt=0.010 geo=1 ban=0 mode=0 allow= host="app.example.com" ua="a"${up} uar=0 bot=- xs=0`;
  assert.equal(parseAccess(l(' up="-"'))!.edge, true);
  assert.equal(parseAccess(l(' up="502"'))!.edge, false);
  assert.equal(parseAccess(l(''))!.edge, null);
});

test('what the log already knows is learned silently, then a new address is announced once with the known ones', async () => {
  const { req, tick } = fresh();
  for (const n of [40, 30, 20, 10]) req({ ts: NOW - n * DAY });
  assert.equal((await tick(NOW)).length, 0);
  req({ ts: NOW + MIN, ip: B });
  const out = await tick(NOW + 2 * MIN);
  assert.equal(out.length, 1);
  assert.equal(out[0].finding.subject, 'app');
  assert.equal((await tick(NOW + 3 * MIN)).length, 0, 'once');
  req({ ts: NOW + 4 * MIN, ip: B }); req({ ts: NOW + 4 * MIN });
  assert.equal((await tick(NOW + 2 * HOUR)).length, 0, 'both known now');
  for (const lang of ['en', 'de'] as const) {
    const m = buildMessage(makeT(lang).t, out[0], NOW);
    for (const s of [B, A, 'app.example.com', '/api/hooks/*', '2026-12-30T12:01:00Z']) assert.ok(m.text.includes(s), `${lang}: ${s} in ${m.text}`);
    assert.ok(!/topsecret|key=|orders/.test(JSON.stringify(m)), 'nothing of the request');
    assert.equal(m.json.site, 'app');
  }
  assert.equal(detailText({ event: 'hook_new_sender', subject: 'app' }, makeT('en').t, { site: () => 'app.example.com', mode: () => null }), 'app.example.com');
});

test('a path that has only just been used learns for seven days', async () => {
  const { req, tick } = fresh();
  const run = async (at: number, ip: string) => { req({ ts: at, ip }); return (await tick(at + 1000)).length; };
  assert.equal(await run(NOW, A), 0);
  assert.equal(await run(NOW + HOUR, B), 0);
  for (let h = 12; h < 7 * 24; h += 12) await tick(NOW + h * HOUR);
  assert.equal(await run(NOW + 7 * DAY - MIN, C), 0, 'still learning');
  assert.equal(await run(NOW + 7 * DAY, '192.0.2.31'), 1);
});

test('only an accepted POST on a webhook path from outside counts', async () => {
  const { d, req, tick } = fresh();
  req({ ts: NOW - 30 * DAY });
  await tick(NOW);
  const no: Partial<Row>[] = [{ status: 401 }, { status: 503, edge: 1 }, { method: 'HEAD', edge: 1 }, { uri: '/api/orders' }, { uri: '/api/hooks/a/b' }, { uri: '/API/hooks/a' }, { uri: '/%zz' },
    { host: 'shop.example.com' }, { host: 'other.example.net' }, { ip: '192.168.1.5' }];
  for (const x of no) req({ ts: NOW + MIN, ip: B, ...x });
  assert.equal((await tick(NOW + 2 * MIN)).length, 0);
  assert.equal(d.prepare('SELECT COUNT(*) AS n FROM hook_senders').get()!.n, 1);
  req({ ts: NOW + 3 * MIN, ip: B, uri: '/api/%68ooks/a', host: 'www.example.com' });
  assert.equal((await tick(NOW + 4 * MIN)).length, 1, 'decoded like nginx does');
});

test('several new addresses come in one message, more of them wait an hour and are not lost', async () => {
  const { req, tick } = fresh();
  req({ ts: NOW - 30 * DAY });
  await tick(NOW);
  for (let i = 1; i <= 25; i++) req({ ts: NOW + i * 1000, ip: `198.51.100.${i}` });
  const out = await tick(NOW + MIN);
  assert.equal(out.length, 1);
  assert.equal(out[0].finding.data.count, 25);
  const text = buildMessage(makeT('de').t, out[0], NOW).text;
  assert.equal(text.split('\n').filter((l) => /^198\.51\.100\.\d+/.test(l)).length, 20);
  assert.match(text, /5 weitere/);
  req({ ts: NOW + 10 * MIN, ip: B.replace('20', '99') });
  assert.equal((await tick(NOW + 11 * MIN)).length, 0);
  const later = await tick(NOW + 62 * MIN);
  assert.equal(later.length, 1); assert.equal(later[0].finding.data.count, 1);
});

test('an address not seen for 90 days is new again; after a longer pause of the event the gap is only learned', async () => {
  const { d, req, tick } = fresh();
  req({ ts: NOW - 100 * DAY, ip: B }); req({ ts: NOW - 100 * DAY });
  req({ ts: NOW - DAY });
  await tick(NOW);
  req({ ts: NOW + MIN, ip: B });
  assert.equal((await tick(NOW + 2 * MIN)).length, 1);
  req({ ts: NOW + 5 * DAY, ip: C });
  assert.equal((await tick(NOW + 6 * DAY)).length, 0, 'switched off for days');
  pruneHookSenders(d, NOW + 500 * DAY);
  assert.equal(d.prepare('SELECT COUNT(*) AS n FROM hook_senders').get()!.n, 0);
});

test('a removed site or webhook path is forgotten', async () => {
  const { d, req, tick } = fresh();
  req({ ts: NOW - 30 * DAY });
  await tick(NOW);
  await readHookSenders(d, [{ ...SITES[0], hooks: ['/other'] }], [], NOW + MIN);
  assert.equal(d.prepare('SELECT COUNT(*) AS n FROM hook_senders').get()!.n, 0);
});

test('refused: only what the proxy itself turned away, with the reason', () => {
  const at = (r: Partial<Row>, mode = 'normal') => { const { d, req } = fresh(); req({ ts: NOW - MIN, edge: 1, ...r }); return hookRefusedFindings(d, SITES, NOW - MIN, mode)[0]?.data.why ?? null; };
  assert.equal(at({ status: 444, ban: 1 }), 'ban');
  assert.equal(at({ status: 444, ban: 2 }), 'threat');
  assert.equal(at({ status: 444, geo: 0 }), 'country');
  assert.equal(at({ status: 444, ban: 1, geo: 0, allow: 'b' }), 'country', 'the allowlist lifts the ban only');
  assert.equal(at({ status: 444, mode: 444 }), 'lockdown');
  assert.equal(at({ status: 444, uar: 1 }), 'agent');
  assert.equal(at({ status: 444 }), 'other');
  // nginx logs its error pages as GET
  assert.equal(at({ status: 413, method: 'GET' }), 'size');
  assert.equal(at({ status: 503, method: 'GET' }), 'limit');
  assert.equal(at({ status: 503, method: 'GET' }, 'maintenance'), 'maintenance');
  assert.equal(at({ status: 503, method: 'GET', edge: 0 }), null, 'the application did not answer');
  assert.equal(at({ status: 503, method: 'HEAD' }), null);
  assert.equal(at({ status: 444, method: 'GET', ban: 1 }), null, 'a scan, not a delivery');
  assert.equal(at({ status: 401, edge: 0 }), null, 'wrong key: the application refused');
  assert.equal(at({ status: 444, uri: '/wp-login.php' }), null);
});

test('refused: one message per site and hour, the most frequent case is named', () => {
  const { d, req } = fresh();
  for (let i = 0; i < 3; i++) req({ ts: NOW - MIN + i, status: 444, geo: 0, edge: 1, ip: B });
  req({ ts: NOW - MIN, status: 413, method: 'GET', edge: 1 });
  const run = (now: number) => applyFindings(d, hookRefusedFindings(d, SITES, now - MIN, 'normal'), now);
  const out = run(NOW);
  assert.equal(out.length, 1);
  assert.deepEqual([out[0].finding.data.count, out[0].finding.data.why, out[0].finding.data.ip], [4, 'country', B]);
  assert.equal(run(NOW + MIN).length, 0);
  for (const lang of ['en', 'de'] as const) {
    const m = buildMessage(makeT(lang).t, out[0], NOW);
    assert.ok(m.text.includes(B) && m.text.includes('/api/hooks/*') && m.text.includes('4'), m.text);
    assert.ok(!/topsecret|\{|notify\./.test(m.text), m.text);
  }
  req({ ts: NOW + 61 * MIN, status: 444, geo: 0, edge: 1 });
  assert.equal(run(NOW + 61 * MIN).length, 1);
});
