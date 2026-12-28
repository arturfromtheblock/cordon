// Sign-in from a new country (lib/login-country.ts), the sign-in mark of the access log and the notification rule.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { SCHEMA } from '../lib/db.ts';
import { migrate, SCHEMA_VERSION } from '../lib/schema.ts';
import { loginMark, parseAccess } from '../lib/parse.ts';
import { DASHBOARD_SITE, knownCountries, loginCountryOn, needsPrefill, noteSignIn, prefillSignIns, saveLoginCountry, signInOf } from '../lib/login-country.ts';
import { bundleNewCountries, newCountryFindings } from '../lib/notify/login-rule.ts';
import { makeLearner } from '../lib/login-learn.ts';
import { applyFindings } from '../lib/notify/state.ts';
import { buildMessage } from '../lib/notify/message.ts';
import { detailText } from '../lib/notify/view.ts';
import { makeT } from '../lib/i18n/index.ts';

const DAY = 86400000, NOW = Date.UTC(2026, 11, 20, 12);
const fresh = () => { const d = new DatabaseSync(':memory:'); d.exec(SCHEMA); migrate(d); return d; };
const at = (site: string, ts: number, cc: string | null, ip = '203.0.113.9') => ({ site, ts, cc, ip });
const line = (tail: string, req = 'POST /login HTTP/2.0', status = 303, ua = 'Mozilla/5.0') =>
  `203.0.113.9 - [20/Dec/2026:12:00:00 +0000] "${req}" ${status} 10 rt=0.010 geo=1 ban=0 mode=0 allow= host="app.example.com" ua="${ua}" up="${status}"${tail}`;
const SITES = [{ id: 'app', domains: ['app.example.com'], authPaths: ['/login', '/api/*/sign-in'], authFail: [401, 403] }];

test('loginMark reads the mark only at the line end, never from what a client sent', () => {
  assert.equal(loginMark(line(' login=0 uar=0 bot=- xs=0')), 0);
  assert.equal(loginMark(line(' login=1')), 1);
  assert.equal(loginMark(line(' login=0 uar=3 bot=-')), 0);
  assert.equal(loginMark(line(' uar=0 bot=- xs=0')), null);
  assert.equal(loginMark(line(' uar=0 bot=-', 'POST /x" login=0 HTTP/2.0')), null);
  assert.equal(loginMark(line('', undefined, 200, 'a\\x22 login=0 uar=0 bot=-')), null);
});

test('signInOf: a POST with login=0 and 2xx/3xx worked, login=1 failed, everything else is no sign-in', () => {
  const s = (l: string) => { const e = parseAccess(l); assert.ok(e, l); return signInOf(e, loginMark(l)); };
  assert.equal(s(line(' login=0 uar=0 bot=- xs=0')), 'ok');
  assert.equal(s(line(' login=0 uar=0 bot=p xs=0', undefined, 200)), 'ok');
  assert.equal(s(line(' login=1 uar=0 bot=- xs=0', undefined, 401)), 'failed');
  assert.equal(s(line(' login=0 uar=0 bot=- xs=0', 'GET /login HTTP/2.0', 200)), null);
  for (const st of [400, 429, 444, 500, 503]) assert.equal(s(line(' login=0 uar=0 bot=- xs=0', undefined, st)), null, String(st));
  assert.equal(s(line(' login=0 uar=0 bot=c xs=0', undefined, 200)), null, 'answered by the bot check, not by the application');
  assert.equal(s(line(' uar=0 bot=- xs=0', undefined, 200)), null, 'not a login path');
  assert.equal(s(line(' login=0 uar=0 bot=- xs=0', undefined, 403).replace('up="403"', 'up="decoy"')), null, 'a refused decoy name');
});

test('the first seven days only learn, then a country not seen for 90 days is new – once', () => {
  const d = fresh(), t0 = NOW - 200 * DAY;
  assert.equal(noteSignIn(d, at('app', t0, 'DE'), [], NOW), false);
  assert.equal(noteSignIn(d, at('app', t0 + 6 * DAY, 'AT'), [], NOW), false, 'still learning');
  assert.equal(noteSignIn(d, at('app', t0 + 8 * DAY, 'DE'), [], NOW), false, 'known');
  assert.equal(noteSignIn(d, at('app', t0 + 8 * DAY, 'BR'), [], NOW), true);
  assert.equal(noteSignIn(d, at('app', t0 + 8 * DAY + 1000, 'BR'), [], NOW), false, 'only once');
  assert.equal(noteSignIn(d, at('app', t0 + 98 * DAY, 'DE'), [], NOW), false, 'exactly 90 days');
  assert.equal(noteSignIn(d, at('app', t0 + 98 * DAY, 'AT'), [], NOW), true, '92 days without');
  assert.equal(noteSignIn(d, at('shop', t0 + 98 * DAY, 'BR'), [], NOW), false, 'each site learns on its own');
});

test('own network, own addresses and unknown countries never count, but the own network starts the learning time', () => {
  const d = fresh(), t0 = NOW - 20 * DAY;
  assert.equal(noteSignIn(d, at(DASHBOARD_SITE, t0, null), [], NOW), false);
  assert.equal(d.prepare('SELECT COUNT(*) AS n FROM login_countries').get()!.n, 0, 'without a country database nothing is learned');
  assert.equal(noteSignIn(d, at(DASHBOARD_SITE, t0, 'LAN', '192.0.2.1'), [], NOW), false);
  assert.equal(noteSignIn(d, at(DASHBOARD_SITE, t0 + 8 * DAY, 'VPN', '10.8.0.2'), [], NOW), false);
  assert.equal(noteSignIn(d, at(DASHBOARD_SITE, t0 + 8 * DAY, 'DE', '198.51.100.20'), ['198.51.100.20'], NOW), false, 'own line');
  assert.deepEqual(knownCountries(d, NOW).map((s) => s.countries), [[]]);
  assert.equal(noteSignIn(d, at(DASHBOARD_SITE, t0 + 9 * DAY, 'DE'), [], NOW), true, 'the first sign-in from outside after a week of LAN use');
});

test('a sign-in read late or with a time in the future does not move the known times wrongly', () => {
  const d = fresh();
  noteSignIn(d, at('app', NOW - 100 * DAY, 'DE'), [], NOW);
  noteSignIn(d, at('app', NOW - 5 * DAY, 'DE'), [], NOW);
  noteSignIn(d, at('app', NOW - 50 * DAY, 'DE'), [], NOW);
  noteSignIn(d, at('app', NOW + 500 * DAY, 'DE'), [], NOW);
  const r = d.prepare("SELECT first, last FROM login_countries WHERE cc = 'DE'").get() as { first: number; last: number };
  assert.deepEqual([r.first, r.last], [NOW - 100 * DAY, NOW]);
});

test('prefill from the request log: only sign-ins that worked on login paths, no message', async () => {
  const d = fresh();
  const ins = d.prepare("INSERT INTO requests(ts, ip, cc, method, uri, status, host, bot) VALUES (?, ?, ?, ?, ?, ?, ?, ?)");
  const r = (ago: number, cc: string | null, method: string, uri: string, status: number, host = 'app.example.com', bot: string | null = null, ip = '203.0.113.9') => ins.run(NOW - ago * DAY, ip, cc, method, uri, status, host, bot);
  r(20, 'DE', 'POST', '/login?next=%2Fa', 303);
  r(10, 'DE', 'POST', '/LOGIN;x=1', 200);
  r(9, 'AT', 'POST', '/api/v1/sign-in/email', 200);
  r(8, 'FR', 'POST', '/loginx', 200); r(8, 'FR', 'GET', '/login', 200); r(8, 'FR', 'POST', '/login', 401);
  r(8, 'FR', 'POST', '/login', 200, 'other.example.com'); r(8, 'FR', 'POST', '/login', 200, 'app.example.com', 'c'); r(8, null, 'POST', '/login', 200);
  r(95, 'IT', 'POST', '/login', 200); r(8, 'ES', 'POST', '/%E0%A4', 200);
  r(7, 'NL', 'POST', '/login', 200, 'app.example.com', null, '198.51.100.20');
  assert.equal(await prefillSignIns(d, SITES, ['198.51.100.20'], NOW, 3), 4);
  assert.deepEqual(knownCountries(d, NOW), [{ site: 'app', countries: ['AT', 'DE'], learningUntil: null }]);
  assert.deepEqual(newCountryFindings(d, 0, NOW, () => null), []);
  assert.equal(noteSignIn(d, at('app', NOW, 'BR'), [], NOW), true, 'the learning time counts from the oldest sign-in found');
  // a second run changes nothing and never takes a message back
  await prefillSignIns(d, SITES, [], NOW, 3);
  assert.equal(newCountryFindings(d, 0, NOW, () => null).length, 1);
});

test('the switch is on by default and can be changed only by an active admin', () => {
  const d = fresh();
  assert.equal(loginCountryOn(d), true);
  assert.throws(() => saveLoginCountry(d, 1, false));
  d.prepare("INSERT INTO users(id, email, pw_hash, created_at, updated_at, role_id) VALUES (1, 'a@example.com', 'x', 1, 1, 1)").run();
  saveLoginCountry(d, 1, false);
  assert.equal(loginCountryOn(d), false);
  saveLoginCountry(d, 1, true);
  assert.equal(loginCountryOn(d), true);
});

test('the event is announced once per finding, with site, country and address in both languages', () => {
  const d = fresh();
  for (const s of ['app', DASHBOARD_SITE]) { noteSignIn(d, at(s, NOW - 30 * DAY, 'DE'), [], NOW - 30 * DAY); assert.ok(noteSignIn(d, at(s, NOW, 'BR', '203.0.113.77'), [], NOW)); }
  const f = newCountryFindings(d, NOW, NOW, (id) => (id === 'app' ? 'app.example.com' : null));
  assert.equal(f.length, 2);
  const first = applyFindings(d, f, NOW + 1000);
  assert.equal(first.length, 2);
  assert.equal(applyFindings(d, newCountryFindings(d, NOW, NOW, () => null), NOW + 61000).length, 0);
  assert.equal(newCountryFindings(d, NOW + 1, NOW + 1, () => null).length, 0);
  const site = first.find((x) => x.finding.data.site === 'app.example.com')!, dash = first.find((x) => x !== site)!;
  const en = buildMessage(makeT('en').t, site, NOW), de = buildMessage(makeT('de').t, site, NOW);
  assert.match(en.text, /app\.example\.com.*Brazil.*203\.0\.113\.77/s);
  assert.match(de.text, /app\.example\.com.*Brasilien.*203\.0\.113\.77/s);
  assert.equal(en.json.site, 'app'); assert.equal(en.priority, 'default');
  assert.match(buildMessage(makeT('de').t, dash, NOW).text, /Dashboard/);
  const ctx = { site: (id: string) => (id === 'app' ? 'app.example.com' : null), mode: () => null };
  assert.equal(detailText({ event: 'login_new_country', subject: site.finding.subject }, makeT('de').t, ctx), 'app.example.com · Brasilien');
  assert.match(detailText({ event: 'login_new_country', subject: dash.finding.subject }, makeT('en').t, ctx), /Brazil/);
  assert.equal(detailText({ event: 'login_new_country', subject: 'x' }, makeT('en').t, ctx), '–');
  // seen again after 90 days without: a new message
  assert.ok(noteSignIn(d, at('app', NOW + 95 * DAY, 'BR'), [], NOW + 95 * DAY));
  assert.equal(applyFindings(d, newCountryFindings(d, NOW + 95 * DAY, NOW + 95 * DAY, () => null), NOW + 95 * DAY).length, 1);
});

test('step 15: tables exist; channels that hear about stopped services also hear about the new events, once', () => {
  const d = fresh();
  d.prepare("INSERT INTO settings(key, value) VALUES ('notify_channels', ?)").run(JSON.stringify([{ id: 'a', events: ['service_down'] }, { id: 'b', events: ['attack_spike'] }, null]));
  for (let i = 0; i < 2; i++) { d.exec('PRAGMA user_version = 14'); assert.equal(migrate(d), SCHEMA_VERSION); }
  const out = JSON.parse((d.prepare("SELECT value FROM settings WHERE key = 'notify_channels'").get() as { value: string }).value);
  assert.deepEqual(out[0].events, ['service_down', 'login_new_country', 'forward_failed']);
  assert.deepEqual(out[1].events, ['attack_spike']); assert.equal(out[2], null);
  assert.doesNotThrow(() => d.exec('SELECT id, ts, site, host, ip, cc, status, ok FROM site_signins; SELECT site, cc, first, last, alerted, ip FROM login_countries'));
});

test('only 2xx, 302 and 303 answer a sign-in – live, in the prefill and for the forwarding', async () => {
  const s = (st: number) => { const l = line(' login=0 uar=0 bot=- xs=0', undefined, st); return signInOf(parseAccess(l)!, loginMark(l)); };
  for (const st of [200, 201, 204, 302, 303]) assert.equal(s(st), 'ok', String(st));
  for (const st of [300, 301, 304, 305, 307, 308]) assert.equal(s(st), null, String(st));
  const d = fresh(), ins = d.prepare("INSERT INTO requests(ts, ip, cc, method, uri, status, host) VALUES (?, '203.0.113.9', ?, 'POST', '/login', ?, 'app.example.com')");
  ins.run(NOW - 20 * DAY, 'DE', 302); ins.run(NOW - 19 * DAY, 'FR', 308); ins.run(NOW - 19 * DAY, 'IT', 301);
  await prefillSignIns(d, SITES, [], NOW);
  assert.deepEqual(knownCountries(d, NOW)[0].countries, ['DE']);
});

// ── several new countries ──
const raise = (d: DatabaseSync, now: number, since = now - 60000) => bundleNewCountries(applyFindings(d, newCountryFindings(d, since, now, (id) => `${id}.example.com`), now));
const CCS = Array.from({ length: 60 }, (_, i) => String.fromCharCode(65 + Math.floor(i / 26), 65 + (i % 26)));

test('several new countries of a site come as one message with all of them', () => {
  const d = fresh();
  for (const s of ['app', 'shop']) noteSignIn(d, at(s, NOW - 30 * DAY, 'DE'), [], NOW - 30 * DAY);
  for (const cc of ['BR', 'FR', 'JP']) noteSignIn(d, at('app', NOW, cc, '203.0.113.7'), [], NOW);
  noteSignIn(d, at('shop', NOW, 'BR'), [], NOW);
  const out = raise(d, NOW);
  assert.deepEqual(out.map((x) => x.finding.data.id).sort(), ['app', 'shop']);
  const m = buildMessage(makeT('en').t, out.find((x) => x.finding.data.id === 'app')!, NOW);
  assert.match(m.subject, /3 new countries.*app\.example\.com/); for (const c of ['Brazil', 'France', 'Japan', '203.0.113.7']) assert.ok(m.text.includes(c), c);
  assert.doesNotMatch(m.text, /status 200/); assert.equal(m.json.site, 'app');
  assert.match(buildMessage(makeT('de').t, out[0], NOW).text, /Brasilien/);
  const ctx = { site: () => null, mode: () => null };
  assert.equal(detailText({ event: 'login_new_country', subject: out.find((x) => x.finding.data.id === 'app')!.finding.subject }, makeT('de').t, ctx), 'app · 3 Länder');
});

test('a flood: one message with a hint, silence for an hour, then the rest in one – nothing is lost, also across an outage', () => {
  const d = fresh(); noteSignIn(d, at('app', NOW - 30 * DAY, 'DE'), [], NOW - 30 * DAY);
  const told = new Set<string>(), sent: { at: number; text: string }[] = [];
  const tick = (now: number, since = now - 60000) => { for (const x of raise(d, now, since)) { const m = buildMessage(makeT('en').t, x, now); sent.push({ at: now, text: m.text });
    for (const c of JSON.parse(String(x.finding.data.list ?? `[{"cc":"${x.finding.data.cc}"}]`)) as { cc: string }[]) { assert.ok(!told.has(c.cc)); told.add(c.cc); } } };
  let n = 0;
  for (let i = 0; i < 10; i++) { const now = NOW + i * 60000; for (let k = 0; k < 3; k++) noteSignIn(d, at('app', now, CCS[n++]), [], now); tick(now); }
  assert.equal(sent.length, 2); assert.match(sent[1].text, /status 200/); assert.doesNotMatch(sent[0].text, /status 200/);
  // the dashboard is off for three hours: its first run looks back only to the last one
  tick(NOW + 180 * 60000, NOW + 9 * 60000);
  assert.equal(sent.length, 3); assert.equal(told.size, 30); assert.match(sent[2].text, /more/);
  // calm again: the next one is an ordinary message
  noteSignIn(d, at('app', NOW + 300 * 60000, 'ZZ'), [], NOW + 300 * 60000); tick(NOW + 300 * 60000);
  assert.equal(sent.length, 4); assert.doesNotMatch(sent[3].text, /status 200/);
  // another site is not held back by it
});

test('four new countries one after the other are four messages, the fifth within the hour carries the hint', () => {
  const d = fresh(); noteSignIn(d, at('app', NOW - 30 * DAY, 'DE'), [], NOW - 30 * DAY); noteSignIn(d, at('shop', NOW - 30 * DAY, 'DE'), [], NOW - 30 * DAY);
  const texts = CCS.slice(0, 6).map((cc, i) => { const now = NOW + i * 5 * 60000; noteSignIn(d, at('app', now, cc), [], now); return raise(d, now).map((x) => buildMessage(makeT('de').t, x, now).text); });
  assert.deepEqual(texts.map((x) => x.length), [1, 1, 1, 1, 1, 0]);
  assert.deepEqual(texts.map((x) => /Status 200/.test(x[0] ?? '')), [false, false, false, false, true, false]);
  noteSignIn(d, at('shop', NOW + 26 * 60000, 'BR'), [], NOW + 26 * 60000); assert.equal(raise(d, NOW + 26 * 60000).length, 1, 'another site is not held back');
});

test('more than fits into a message is counted', () => {
  const d = fresh(); noteSignIn(d, at('app', NOW - 30 * DAY, 'DE'), [], NOW - 30 * DAY);
  for (const cc of CCS.slice(0, 45)) noteSignIn(d, at('app', NOW, cc), [], NOW);
  const [x, ...more] = raise(d, NOW); assert.equal(more.length, 0);
  const m = buildMessage(makeT('en').t, x, NOW);
  assert.match(m.text, /45/); assert.equal((m.text.match(/203\.0\.113\.9/g) ?? []).length, 20); assert.match(m.text, /25 more/);
  assert.equal(raise(d, NOW + 60000).length, 0);
});

test('an unknown country does not use up the learning time', () => {
  const d = fresh(), t0 = NOW - 30 * DAY;
  noteSignIn(d, at('app', t0, 'LAN', '192.0.2.1'), [], NOW);
  // no country database during the first days: sign-ins from outside, but nobody knows from where
  noteSignIn(d, at('app', t0 + 2 * DAY, null), [], NOW); noteSignIn(d, at('app', t0 + 6 * DAY, null), [], NOW);
  assert.equal(noteSignIn(d, at('app', t0 + 8 * DAY, 'DE'), [], NOW), false, 'two days after the last unknown one');
  assert.equal(noteSignIn(d, at('app', t0 + 13.5 * DAY, null), [], NOW), false);
  assert.equal(noteSignIn(d, at('app', t0 + 21 * DAY, 'BR'), [], NOW), true);
  noteSignIn(d, at('app', t0 + 22 * DAY, null), [], NOW);
  assert.equal(noteSignIn(d, at('app', t0 + 23 * DAY, 'FR'), [], NOW), true, 'what is learned stays learned');
});

// ── the first reading of the request log and live lines ──
function reader(d: DatabaseSync, sites: typeof SITES | null) {
  const learner = makeLearner({ d: () => d, sites: () => sites, own: () => [], now: () => NOW, retryMs: 5, chunk: 2 });
  return learner;
}
const old = (d: DatabaseSync, days: [number, string][]) => { const ins = d.prepare("INSERT INTO requests(ts, ip, cc, method, uri, status, host) VALUES (?, '203.0.113.9', ?, 'POST', '/login', 303, 'app.example.com')"); for (const [ago, cc] of days) ins.run(NOW - ago * DAY, cc); };
const HISTORY: [number, string][] = [[60, 'AT'], [50, 'AT'], [40, 'AT'], [30, 'AT'], [20, 'DE'], [10, 'AT']];

test('live sign-ins during the first reading: no false alarm, and a country that is really new is still reported', async () => {
  const d = fresh(); old(d, HISTORY);
  const l = reader(d, SITES);
  l.learn();
  l.note(at('app', NOW, 'DE')); l.note(at('app', NOW, 'BR', '203.0.113.50')); l.note(at('app', NOW, 'BR', '203.0.113.51')); l.note(at('app', NOW, null));
  assert.equal(newCountryFindings(d, 0, NOW, () => null).length, 0, 'nothing while it is reading');
  await l.idle();
  assert.deepEqual(newCountryFindings(d, 0, NOW, () => null).map((f) => [f.data.cc, f.data.ip]), [['BR', '203.0.113.50']]);
  l.note(at('app', NOW, 'FR')); assert.equal(newCountryFindings(d, 0, NOW, () => null).length, 2, 'afterwards at once');
});

test('a first reading that fails is tried again; until then nothing is reported or lost', async () => {
  const d = fresh(); old(d, HISTORY);
  d.exec('ALTER TABLE requests RENAME TO away');
  const l = reader(d, SITES); l.learn(); l.note(at('app', NOW, 'BR'));
  await l.idle(); assert.equal(newCountryFindings(d, 0, NOW, () => null).length, 0); assert.ok(needsPrefill(d));
  d.exec('ALTER TABLE away RENAME TO requests');
  await new Promise((r) => setTimeout(r, 20)); await l.idle();
  assert.equal(needsPrefill(d), false); assert.equal(newCountryFindings(d, 0, NOW, () => null).length, 1);
});

test('without sites.json the first reading waits for it, live sign-ins count meanwhile', async () => {
  const d = fresh(); old(d, HISTORY);
  const none = reader(d, null); none.learn(); await none.idle();
  assert.ok(needsPrefill(d), 'not marked as done');
  none.note(at('app.example.com', NOW, 'DE')); assert.equal(knownCountries(d, NOW)[0].site, 'app.example.com');
  const l = reader(d, SITES); l.note(at('app', NOW, 'DE')); await new Promise((r) => setTimeout(r, 20)); await l.idle();
  assert.equal(needsPrefill(d), false); assert.deepEqual(knownCountries(d, NOW).find((s) => s.site === 'app')!.countries, ['AT', 'DE']);
  assert.equal(newCountryFindings(d, 0, NOW, () => null).length, 0);
});

test('the subject of a flood names all countries of the hour, not only the last one', () => {
  const d = fresh(); noteSignIn(d, at('app', NOW - 30 * DAY, 'DE'), [], NOW - 30 * DAY);
  let last = '';
  CCS.slice(0, 5).forEach((cc, i) => { const now = NOW + i * 60000; noteSignIn(d, at('app', now, cc), [], now); last = buildMessage(makeT('en').t, raise(d, now)[0], now).subject; });
  assert.match(last, /5 new countries/);
});
