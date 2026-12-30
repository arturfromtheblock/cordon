import { test } from 'node:test';
import assert from 'node:assert/strict';
import { abuseSubject, abuseText, attackFamilies, attackKinds, clean, EVIDENCE_HEAD, evidenceRows, maskSecrets, requestText, utc, type AbuseData } from '../lib/abuse-text.ts';
import { parseRdapAbuse } from '../lib/rdap.ts';

const base: AbuseData = {
  ip: '203.0.113.42', country: 'Netherlands (NL)', hosts: ['app.example.org'],
  first: Date.UTC(2026, 9, 9, 17, 16, 31), last: Date.UTC(2026, 9, 21, 8, 51, 4),
  total: 3, rejected: 3, statuses: [{ status: 444, n: 3 }],
  paths: [{ uri: '/wp-config.php', n: 2 }, { uri: '/.git/config', n: 1 }],
  uas: ['Mozilla/5.0\r\nX-Injected: 1'],
  waf: [
    { ts: Date.UTC(2026, 9, 21, 8, 51, 4), unique_id: 'u1', method: 'POST', uri: '/', http_code: 403, rule_id: '932235', msg: 'Remote Command Execution', data: 'Matched Data: ;cat found within ARGS:x: ;cat /etc/passwd', matched: null },
    { ts: Date.UTC(2026, 9, 21, 8, 51, 4), unique_id: 'u1', method: 'POST', uri: '/', http_code: 403, rule_id: '930120', msg: 'OS File Access Attempt', data: null, matched: 'Matched "Operator `PmFromFile\' against variable `ARGS:x\'' },
    { ts: Date.UTC(2026, 9, 20, 7, 0, 0), unique_id: 'u2', method: 'GET', uri: '/.git/config', http_code: 403, rule_id: '930130', msg: 'Restricted File Access Attempt', data: 'Matched Data: .git/ found within REQUEST_FILENAME', matched: null },
  ],
  wafTotal: 3, bans: [{ ts: Date.UTC(2026, 9, 12), jail: 'cordon-probe' }], manualBan: true,
  requests: [{ ts: Date.UTC(2026, 9, 9, 17, 16, 31), method: 'GET', uri: '/wp-config.php', status: 444, ua: 'curl/8' }],
  contact: { emails: ['abuse@example.net'], network: 'EXAMPLE-NET', org: 'Example Hosting', source: 'rdap.db.ripe.net' },
};

test('UTC timestamps', () => {
  assert.equal(utc(Date.UTC(2026, 9, 21, 8, 51, 4)), '2026-10-21 08:51:04');
});

test('report contains the essentials', () => {
  const t = abuseText(base);
  assert.match(t, /Source IP:\s+203\.0\.113\.42/);
  assert.match(t, /Period \(UTC\):\s+2026-10-09 17:16:31 – 2026-10-21 08:51:04/);
  assert.match(t, /\/wp-config\.php/);
  assert.match(t, /rule 932235: Remote Command Execution/);
  assert.match(t, /all 2 requests/);
  assert.match(t, /2026-10-21 08:51:04  POST \/  → 403 blocked\n      rule 932235: Remote Command Execution\n        Matched Data: ;cat found within ARGS:x/);
  assert.match(t, /rule 930120: OS File Access Attempt\n        Matched "Operator/);
  assert.match(t, /3 detections by our web application firewall in 2 requests \(2 blocked\)/);
  assert.match(t, /cordon-probe/);
  assert.match(t, /blocked permanently/);
  assert.match(t, /Network:\s+EXAMPLE-NET – Example Hosting/);
});

test('no line breaks or control characters from logged data get into the e-mail', () => {
  const t = abuseText(base);
  assert.ok(!t.includes('\r'));
  assert.ok(!/\nX-Injected/.test(t));
  assert.equal(clean('a\u0000b\n\tc'), 'a b c');
});

test('subject', () => {
  assert.equal(abuseSubject(base), 'Abuse report: malicious requests from 203.0.113.42 to app.example.org');
});

test('RDAP: abuse e-mail from nested entities, invalid addresses dropped', () => {
  const c = parseRdapAbuse({
    name: 'EXAMPLE-NET', handle: '203.0.113.0 - 203.0.113.255',
    entities: [
      { roles: ['registrant'], vcardArray: ['vcard', [['fn', {}, 'text', 'Example Hosting']]] },
      { roles: ['technical'], entities: [{ roles: ['abuse'], vcardArray: ['vcard', [['email', {}, 'text', 'Abuse@Example.net'], ['email', {}, 'text', 'not an address']]] }] },
    ],
  }, 'rdap.db.ripe.net');
  assert.deepEqual(c.emails, ['abuse@example.net']);
  assert.equal(c.org, 'Example Hosting');
  assert.equal(c.network, 'EXAMPLE-NET / 203.0.113.0 - 203.0.113.255');
});

test('RDAP names lose control and bidi characters', () => {
  const c = parseRdapAbuse({
    name: 'EXAMPLE‮-NET', handle: 'NET\n-1',
    entities: [{ roles: ['registrant'], vcardArray: ['vcard', [['fn', {}, 'text', 'Evil‏ Hosting\u0007 Ltd']]] }],
  });
  assert.equal(c.network, 'EXAMPLE -NET / NET -1');
  assert.equal(c.org, 'Evil Hosting Ltd');
});

test('RDAP lookup: one request per address at a time, oversized answers cut off while streaming, failures cached briefly', async () => {
  const { abuseContact } = await import('../lib/rdap.ts');
  const real = globalThis.fetch;
  let calls = 0;
  const body = (chunks: number) => new ReadableStream({
    pull(c) { if (chunks-- > 0) c.enqueue(new Uint8Array(1_000_000).fill(32)); else c.close(); },
  });
  try {
    let agent = '';
    globalThis.fetch = (async (_: unknown, o: RequestInit) => { calls++; agent = new Headers(o.headers).get('user-agent') ?? ''; return new Response(body(5), { status: 200 }); }) as typeof fetch;
    const [a, b] = await Promise.all([abuseContact('198.51.100.20', () => false), abuseContact('198.51.100.20', () => false)]);
    assert.equal(calls, 1);
    assert.match(agent, /^cordon-monitor/); // rdap.org answers 403 to the default name of the runtime
    assert.equal(a, null); assert.equal(b, null);
    globalThis.fetch = (async () => { calls++; throw new Error('down'); }) as typeof fetch;
    await abuseContact('198.51.100.21', () => false);
    const g = globalThis as { __cordonRdap?: Map<string, { ttl: number }> };
    assert.equal(g.__cordonRdap?.get('198.51.100.21')?.ttl, 10 * 60000);
    assert.equal(g.__cordonRdap?.get('198.51.100.20')?.ttl, 86400000);
    assert.equal(await abuseContact('10.0.0.1', () => true), null);
    assert.equal(calls, 2);
  } finally { globalThis.fetch = real; }
});

test('extended report: details, kinds of attack, days, paths, block lists, log lines with host', () => {
  const t = abuseText({ ...base, created: Date.UTC(2026, 9, 22), rdns: 'vm7.example.net', limited: 4, hosts: ['app.example.org', 'www.example.org'],
    methods: [{ method: 'GET', n: 2 }, { method: 'POST', n: 1 }], lists: ['Example list'],
    days: [{ day: '2026-10-21', n: 1200, stopped: 1100 }, { day: '2026-10-09', n: 1, stopped: 1 }],
    rules: [{ rule_id: '932235', n: 3 }, { rule_id: '930120', n: 1 }, { rule_id: '930130', n: 4 }, { rule_id: '10123', n: 9 }],
    requests: [{ ts: base.first!, method: 'GET', uri: '/wp-config.php', status: 444, ua: null, host: 'www.example.org' }] });
  for (const x of ['  Reverse DNS:   vm7.example.net', '  Target:        app.example.org, www.example.org', '  Report made:   2026-10-22 00:00:00',
    '  - types of attack: access to protected files / path traversal (5), remote command execution (3)', '  - 4 requests above our rate limit (429)',
    '  - the address is on a public block list: Example list', '  - HTTP methods: GET × 2, POST × 1', '  2026-10-21  1,200 requests, 1,100 rejected or blocked',
    '       2 ×  /wp-config.php', '  2026-10-09 17:16:31  GET www.example.org/wp-config.php  444']) assert.ok(t.split('\n').includes(x), x);
  assert.deepEqual(attackKinds([]), []);
  assert.deepEqual(attackFamilies([{ rule_id: '942100', n: 2 }, { rule_id: '930120', n: 5 }, { rule_id: '942190', n: 1 }, { rule_id: '1000', n: 9 }]), [{ family: 930, n: 5 }, { family: 942, n: 3 }]);
});

test('secrets in logged addresses are masked in the text and in the evidence file', () => {
  assert.equal(maskSecrets('/reset?token=abc&lang=de&api_key=xyz&page=2'), '/reset?token=***&lang=de&api_key=***&page=2');
  assert.equal(maskSecrets('/cb?code=1&state=2#x'), '/cb?code=***&state=***#x');
  assert.equal(maskSecrets('/shop?monkey=1&barcode=2&id=1 OR 1=1'), '/shop?monkey=1&barcode=2&id=1 OR 1=1');
  for (const [name, hidden] of [['pass', 'h'], ['pw', 'h'], ['passwort', 'h'], ['otp', 'h'], ['ticket', 'h'], ['access_key', 'h'], ['X-Amz-Credential', 'h'], ['X-Amz-Signature', 'h'], ['SAMLResponse', 'h'],
    ['authorization', 'Bearer%20h'], ['user[password]', 'h'], ['user%5Bpassword%5D', 'h'], ['token[]', 'h'], ['%74oken', 'h'], ['token', 'ab"h'], ['next', '/x%3Ftoken%3Dh']] as const) assert.equal(maskSecrets(`/a?b=1&${name}=${hidden}`), `/a?b=1&${name}=***`, name);
  assert.equal(maskSecrets('/reset/3f9c1b2a4d5e6f708192a3b4c5d6e7f8?x=1'), '/reset/***?x=1');
  for (const same of ['/wp-content/plugins/wp-file-manager-2024/readme.txt', '/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php', '/index.php?s=/Index/%5Cthink%5Capp/invokefunction&vars[0]=md5', '/x?keyword=a&decode=b&a==']) assert.equal(maskSecrets(same), same);
  const uri = '/api/auth/verify?token=s3cret', r = { ts: 1, method: 'GET', uri, status: 403, ua: 'x' };
  assert.ok(!abuseText({ ...base, paths: [{ uri, n: 1 }, { uri: '/', n: 1 }], requests: [r], waf: [{ ...base.waf[0], uri }] }).includes('s3cret'));
  const rows = evidenceRows('203.0.113.42', [r], [{ ...base.waf[0], uri, host: 'app.example.org' }]);
  assert.equal(rows[0], EVIDENCE_HEAD);
  assert.ok(rows.every((x) => x.length === EVIDENCE_HEAD.length) && !JSON.stringify(rows).includes('s3cret'));
  assert.deepEqual(rows.map((x) => x[2]), ['type', 'firewall', 'request']); // newest first
});

test('masking hostile addresses takes time in proportion to their length', () => {
  const t0 = Date.now();
  for (const w of ['token', 'pwd', 'a.', '/', '=', '%3d', '?a=%3D']) for (let i = 0; i < 300; i++) maskSecrets(`/x?${w.repeat(2000 / w.length)}`);
  assert.ok(Date.now() - t0 < 2000, `${Date.now() - t0} ms`);
});

test('the summary and the days count rejected requests alike', () => {
  const t = abuseText({ ...base, total: 10, rejected: 0, stopped: 10, waf: [], days: [{ day: '2026-10-21', n: 5, stopped: 5 }, { day: '2026-10-20', n: 5, stopped: 5 }] });
  assert.match(t, /10 requests in total, all rejected or blocked/);
});

test('log lines without a host name or without a request', () => {
  const r = { method: 'GET', uri: '/get', host: 'elsewhere.example' };
  assert.equal(requestText(r, 100, true), 'GET elsewhere.example/get');
  assert.equal(requestText(r, 100, false), 'GET /get');
  assert.equal(requestText({ ...r, host: '_' }, 100, true), 'GET /get');
  assert.equal(requestText({ method: null, uri: null, host: '_' }, 100, true), 'no valid HTTP request');
  // a foreign host name is shown in the line even when all requests to our names went to one
  const t = abuseText({ ...base, requests: [{ ...base.requests[0], host: 'elsewhere.example' }, { ts: base.first!, method: null, uri: null, status: 400, ua: null, host: '_' }] });
  assert.match(t, /GET elsewhere\.example\/wp-config\.php  444/);
  assert.match(t, /  no valid HTTP request  400/);
  assert.match(t, /Target:        app\.example\.org\n/);
});
