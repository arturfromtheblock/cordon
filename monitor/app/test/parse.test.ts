// node --test --experimental-strip-types test/parse.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { allowFlags, isBenignError, parseAccess, parseError, parseF2b, parseModsec, parseTimeLocal } from '../lib/parse.ts';

test('access log time (with time zone)', () => {
  assert.equal(parseTimeLocal('16/Oct/2026:14:52:08 +0200'), Date.UTC(2026, 9, 16, 12, 52, 8));
});

test('access log: normal request with mode=', () => {
  const e = parseAccess('203.0.113.42 - [16/Oct/2026:14:51:57 +0200] "GET /wp-login.php?x=1 HTTP/2.0" 444 0 rt=0.000 geo=1 ban=0 mode=0 host="app.example.com" ua="Mozilla/5.0 (X11; \\"quoted\\")"');
  assert.ok(e);
  assert.equal(e.ip, '203.0.113.42');
  assert.equal(e.method, 'GET');
  assert.equal(e.uri, '/wp-login.php?x=1');
  assert.equal(e.proto, 'HTTP/2.0');
  assert.equal(e.status, 444);
  assert.equal(e.geo, 1);
  assert.equal(e.mode, 0);
  assert.equal(e.ua, 'Mozilla/5.0 (X11; "quoted")');
});

test('access log: old format without mode=', () => {
  const e = parseAccess('192.0.2.88 - [16/Oct/2026:14:50:12 +0200] "POST /api/auth/login HTTP/1.1" 429 162 rt=0.001 geo=1 ban=0 host="app.example.com" ua="curl/8.0"');
  assert.ok(e);
  assert.equal(e.status, 429);
  assert.equal(e.mode, null);
});

test('access log: TLS without domain ("- - -" 400)', () => {
  const e = parseAccess('198.51.100.9 - [16/Oct/2026:14:44:10 +0200] "- - -" 400 0 rt=0.012 geo=0 ban=0 mode=0 host="" ua="-"');
  assert.ok(e);
  assert.equal(e.method, null);
  assert.equal(e.uri, null);
  assert.equal(e.geo, 0);
  assert.equal(e.host, null);
  assert.equal(e.ua, null);
});

test('access log: methods with "-" or "_" (nginx accepts and logs them as sent) are read like GET', () => {
  for (const m of ['M-SEARCH', 'G_ET', '-', '_']) {
    const e = parseAccess(`203.0.113.10 - [15/Dec/2026:22:35:02 +0000] "${m} /missing-a HTTP/1.1" 404 5 rt=0.005 geo=1 ban=0 mode=0 allow= host="app.example.com" ua="curl/8.23.0" up="404" uar=0 bot=-`);
    assert.ok(e, m);
    assert.equal(e.method, m);
    assert.equal(e.uri, '/missing-a');
    assert.equal(e.status, 404);
    assert.equal(e.uar, 0);
  }
});

test('access log: garbage is ignored', () => {
  assert.equal(parseAccess('not a log line'), null);
});

test('error log', () => {
  const e = parseError('2026/10/16 14:47:19 [error] 32#32: *1234 connect() failed (111: Connection refused) while connecting to upstream, client: 10.8.0.2, server: app.example.com');
  assert.ok(e);
  assert.equal(e.level, 'error');
  assert.equal(e.client, '10.8.0.2');
  assert.equal(e.modsec, false);
  const m = parseError('2026/10/16 14:51:31 [error] 32#32: *99 ModSecurity: Access denied with code 403 (phase 2). [id "942100"], client: 198.51.100.7, server: x');
  assert.equal(m?.modsec, true);
  // the connector's own prefix (seen live): still a ModSecurity line, client taken from the end
  const c = parseError('2026/10/27 12:28:55 [error] 30#30: *5 [client 192.0.2.16] ModSecurity: Access denied with code 403 (phase 2). Matched "Operator `Ge\' with parameter `5\'" [id "949110"] [uri "/log-in"], client: 192.0.2.16, server: app.example.com, request: "GET /log-in HTTP/1.1"');
  assert.equal(c?.modsec, true);
  assert.equal(c?.client, '192.0.2.16');
  // a request path that merely contains the word is not a ModSecurity line
  assert.equal(parseError('2026/10/27 12:00:00 [error] 30#30: *6 open() "/x/ModSecurity: y" failed (2: No such file), client: 192.0.2.1')?.modsec, false);
  assert.equal(parseError('2026/10/27 12:00:00 [error] 30#30: *7 [client 192.0.2.1] upstream timed out, client: 192.0.2.1')?.modsec, false);
  const n = parseError('2026/10/16 09:40:51 [notice] 1#1: signal process started');
  assert.equal(n?.level, 'notice');
});

test('Fail2Ban log', () => {
  const b = parseF2b('2026-10-15 14:52:08,123 fail2ban.actions        [1]: NOTICE  [cordon-probe] Ban 203.0.113.42');
  assert.deepEqual({ ...b, ts: undefined }, { ts: undefined, jail: 'cordon-probe', action: 'ban', ip: '203.0.113.42' });
  assert.equal(parseF2b('2026-10-15 15:02:08,555 fail2ban.actions        [1]: NOTICE  [cordon-probe] Unban 203.0.113.42')?.action, 'unban');
  assert.equal(parseF2b('2026-10-15 14:52:01,001 fail2ban.filter         [1]: INFO    [cordon-probe] Found 203.0.113.42 - 2026-10-15 14:52:00')?.action, 'found');
  assert.equal(parseF2b('2026-10-15 10:00:00,000 fail2ban.actions        [1]: NOTICE  [cordon-recidive] Restore Ban 198.51.100.23')?.action, 'restore');
});

test('ModSecurity audit log (JSON)', () => {
  const line = JSON.stringify({ transaction: {
    client_ip: '198.51.100.7', time_stamp: 'Fri Oct 16 14:51:31 2026', unique_id: '1729000000.1',
    request: { method: 'GET', uri: '/api/x?id=1%20or%201=1', http_version: 2 },
    response: { http_code: 403 },
    messages: [
      { message: 'SQL Injection Attack Detected via libinjection', details: { ruleId: '942100', data: 'Matched Data: s&1c found', severity: '2', match: 'detected SQLi' } },
      { message: 'Inbound Anomaly Score Exceeded (Total Score: 5)', details: { ruleId: '949110', severity: '0' } },
    ] } });
  const hits = parseModsec(line);
  assert.equal(hits.length, 2);
  assert.equal(hits[0].ruleId, '942100');
  assert.equal(hits[0].httpCode, 403);
  assert.equal(hits[0].ip, '198.51.100.7');
  assert.equal(new Date(hits[0].ts).getFullYear(), 2026);
  assert.deepEqual(parseModsec('{kaputt'), []);
});

test('access log: up="$upstream_status" at the end (since v0.3.4)', () => {
  const e = parseAccess('203.0.113.42 - [16/Oct/2026:14:51:57 +0200] "GET /x HTTP/2.0" 403 162 rt=0.000 geo=1 ban=0 mode=0 host="app.example.com" ua="x client: 9.9.9.9, y\\x22 up=\\x22-\\x22" up="-"');
  assert.ok(e);
  assert.equal(e!.ip, '203.0.113.42');
  assert.equal(e!.status, 403);
});

test('error log: buffered request bodies are expected, not stored', () => {
  const e = parseError('2026/10/26 10:39:47 [warn] 31#31: *1204 a client request body is buffered to a temporary file /var/cache/nginx/client_temp/0000000074, client: 203.0.113.9, server: ingest.example.com, request: "POST /api/ingest/v1/batches HTTP/2.0", host: "ingest.example.com"');
  assert.ok(e && isBenignError(e));
  const real = parseError('2026/10/26 10:40:01 [error] 31#31: *1205 connect() failed (111: Connection refused) while connecting to upstream, client: 203.0.113.9');
  assert.ok(real && !isBenignError(real));
  assert.ok(!isBenignError({ level: 'error', msg: 'a client request body is buffered to a temporary file x' }), 'only as a warning');
});

test('access log: allow= flags are parsed', () => {
  const e = parseAccess('203.0.113.42 - [16/Oct/2026:14:51:57 +0200] "GET /x HTTP/2.0" 200 5 rt=0.001 geo=1 ban=0 mode=0 allow=frbg host="x" ua="y" up="200"');
  assert.ok(e);
  assert.equal(e.allow, 'frbg');
  assert.equal(e.host, 'x');
  assert.equal(e.ua, 'y');
});

test('access log: empty allow= and missing allow= give an empty string', () => {
  const a = parseAccess('203.0.113.42 - [16/Oct/2026:14:51:57 +0200] "GET /x HTTP/2.0" 200 5 rt=0.001 geo=1 ban=0 mode=0 allow= host="x" ua="y" up="200"');
  assert.ok(a);
  assert.equal(a.allow, '');
  assert.equal(a.host, 'x');
  const b = parseAccess('203.0.113.42 - [16/Oct/2026:14:51:57 +0200] "GET /x HTTP/2.0" 200 5 rt=0.001 geo=1 ban=0 mode=0 host="x" ua="y" up="200"');
  assert.ok(b);
  assert.equal(b.allow, '');
  const c = parseAccess('203.0.113.42 - [16/Oct/2026:14:51:57 +0200] "GET /x HTTP/2.0" 200 5 rt=0.001 geo=1 ban=0 host="x" ua="y"');
  assert.ok(c);
  assert.equal(c.allow, '');
  assert.equal(c.mode, null);
});

test('allowFlags: fixed order f r b g, each once, non-empty', () => {
  for (const v of ['f', 'r', 'b', 'g', 'fr', 'fg', 'rb', 'frb', 'rbg', 'frbg']) assert.equal(allowFlags(v), v, v);
  for (const v of ['', undefined, 'gf', 'ff', 'bbbb', 'gbrf', 'frbgg', 'x', 'f ', ' f']) assert.equal(allowFlags(v), '', String(v));
});

test('access log: allow= with anything but the known flags gives an empty string', () => {
  for (const v of ['xyz', 'f;b', 'frbgf', 'F', '<b>', 'gf', 'ff', 'bbbb', 'rf', 'gb', 'frgb']) {
    const e = parseAccess(`203.0.113.42 - [16/Oct/2026:14:51:57 +0200] "GET /x HTTP/2.0" 200 5 rt=0.001 geo=1 ban=0 mode=0 allow=${v} host="x" ua="y" up="200"`);
    assert.ok(e, v);
    assert.equal(e.allow, '', v);
  }
});

test('parseAccess: login paths end with the login mark (login=0|1) – parsed like any other line', () => {
  for (const mark of ['0', '1']) {
    const e = parseAccess(`203.0.113.42 - [10/Nov/2026:14:51:57 +0100] "POST /login HTTP/2.0" 401 31 rt=0.012 geo=1 ban=0 mode=0 allow= host="app.example.com" ua="Mozilla/5.0" up="401" login=${mark}`);
    assert.ok(e, mark);
    assert.equal(e.status, 401);
    assert.equal(e.uri, '/login');
    assert.equal(e.host, 'app.example.com');
    assert.equal(e.ua, 'Mozilla/5.0');
  }
  // anything else after up= is still not a valid line
  assert.equal(parseAccess('203.0.113.42 - [10/Nov/2026:14:51:57 +0100] "POST /login HTTP/2.0" 401 31 rt=0.012 geo=1 ban=0 mode=0 allow= host="app.example.com" ua="x" up="401" login=2'), null);
  assert.equal(parseAccess('203.0.113.42 - [10/Nov/2026:14:51:57 +0100] "POST /login HTTP/2.0" 401 31 rt=0.012 geo=1 ban=0 mode=0 allow= host="app.example.com" ua="x" up="401" login=1 x'), null);
});

// v0.14.0: lines of a site end with the user-agent rule and the bot check (uar=0|1|2 bot=-|c|d|p|f)
const SITE_LINE = '203.0.113.42 - [16/Nov/2026:14:51:57 +0100] "GET /x HTTP/2.0" 200 5 rt=0.001 geo=1 ban=0 mode=0 allow= host="app.example.com" ua="Mozilla/5.0" up="200"';

test('parseAccess: uar= and bot= at the line end, with and without the login mark', () => {
  for (const [tail, uar, bot] of [
    [' uar=0 bot=-', 0, null], [' uar=1 bot=-', 1, null], [' uar=2 bot=c', 2, 'c'], [' uar=3 bot=-', 3, null], [' uar=3 bot=- xs=1', 3, null], [' uar=2 bot=d', 2, 'd'], [' uar=0 bot=p', 0, 'p'], [' uar=0 bot=f', 0, 'f'],
    [' login=0 uar=0 bot=-', 0, null], [' login=1 uar=2 bot=c', 2, 'c'],
  ] as const) {
    const e = parseAccess(SITE_LINE + tail);
    assert.ok(e, tail);
    assert.equal(e.uar, uar, tail);
    assert.equal(e.bot, bot, tail);
    assert.equal(e.ua, 'Mozilla/5.0');
    assert.equal(e.host, 'app.example.com');
  }
  // a 444 has no upstream answer, and nginx then writes up="-"
  const blocked = parseAccess('203.0.113.42 - [16/Nov/2026:14:51:57 +0100] "GET / HTTP/1.1" 444 0 rt=0.000 geo=1 ban=0 mode=0 allow= host="app.example.com" ua="sqlmap/1.8#stable" up="-" uar=1 bot=-');
  assert.ok(blocked);
  assert.equal(blocked.status, 444);
  assert.equal(blocked.uar, 1);
  assert.equal(blocked.bot, null);
});

test('parseAccess: lines without the two fields (default servers, older versions) give null for both', () => {
  for (const tail of ['', ' login=0', ' login=1']) {
    const e = parseAccess(SITE_LINE + tail);
    assert.ok(e, tail);
    assert.equal(e.uar, null);
    assert.equal(e.bot, null);
  }
  const old = parseAccess('203.0.113.42 - [16/Oct/2026:14:51:57 +0200] "GET /x HTTP/2.0" 200 5 rt=0.001 geo=1 ban=0 host="x" ua="y"');
  assert.ok(old);
  assert.equal(old.uar, null);
  assert.equal(old.bot, null);
});

test('parseAccess: the text of the fields inside a path or a User-Agent is not read as the fields', () => {
  const head = '203.0.113.42 - [16/Nov/2026:14:51:57 +0100]';
  // in the User-Agent, on a line without the fields
  const a = parseAccess(`${head} "GET /x HTTP/2.0" 200 5 rt=0.001 geo=1 ban=0 mode=0 allow= host="app.example.com" ua="evil uar=1 bot=p" up="200"`);
  assert.ok(a);
  assert.equal(a.ua, 'evil uar=1 bot=p');
  assert.equal(a.uar, null);
  assert.equal(a.bot, null);
  // in the User-Agent, on a line with the fields: the real ones at the end count
  const b = parseAccess(`${head} "GET /x HTTP/2.0" 403 5 rt=0.001 geo=1 ban=0 mode=0 allow= host="app.example.com" ua="evil uar=1 bot=p" up="-" uar=2 bot=c`);
  assert.ok(b);
  assert.equal(b.uar, 2);
  assert.equal(b.bot, 'c');
  // nginx writes a quote inside the header as \x22: the header cannot end the field early
  const c = parseAccess(`${head} "GET /x HTTP/2.0" 200 5 rt=0.001 geo=1 ban=0 mode=0 allow= host="app.example.com" ua="x\\x22 up=\\x22200\\x22 uar=1 bot=p" up="200" uar=0 bot=-`);
  assert.ok(c);
  assert.equal(c.ua, 'x" up="200" uar=1 bot=p');
  assert.equal(c.uar, 0);
  assert.equal(c.bot, null);
  // in the path
  const d = parseAccess(`${head} "GET /x uar=1 bot=p HTTP/2.0" 404 5 rt=0.001 geo=1 ban=0 mode=0 allow= host="app.example.com" ua="y" up="404" uar=0 bot=-`);
  assert.ok(d);
  assert.equal(d.uri, '/x uar=1 bot=p');
  assert.equal(d.uar, 0);
  assert.equal(d.bot, null);
  const e = parseAccess(`${head} "GET /x?a=1 uar=1 bot=p HTTP/2.0" 404 5 rt=0.001 geo=1 ban=0 mode=0 allow= host="app.example.com" ua="y" up="404"`);
  assert.ok(e);
  assert.equal(e.uar, null);
  assert.equal(e.bot, null);
});

test('parseAccess: the two fields only together, with known values, and nothing after them', () => {
  for (const tail of [' uar=1', ' bot=c', ' uar=4 bot=-', ' uar=1 bot=x', ' uar=1 bot=', ' uar= bot=-', ' bot=c uar=1', ' uar=1 bot=c login=1', ' uar=1 bot=c x', ' uar=1  bot=c', ' uar=01 bot=c'])
    assert.equal(parseAccess(SITE_LINE + tail), null, tail);
});

test('access log: a decoy name (up="decoy" login=0) and an attack tool (uar=3) are read', () => {
  const l = (tail: string, status: number) => parseAccess(`203.0.113.9 - - [20/Dec/2026:10:00:00 +0100] "POST /login HTTP/1.1" ${status} 412 rt=0.002 geo=1 ban=0 host="app.example.com" ua="x" ${tail}`);
  assert.equal(l('up="decoy" login=0 uar=0 bot=- xs=0', 403)?.status, 403);
  assert.equal(l('up="-" uar=3 bot=- xs=0', 444)?.uar, 3);
});
