import { test } from 'node:test';
import assert from 'node:assert/strict';
import { abuseSubject, abuseText, clean, utc, type AbuseData } from '../lib/abuse-text.ts';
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
    globalThis.fetch = (async () => { calls++; return new Response(body(5), { status: 200 }); }) as typeof fetch;
    const [a, b] = await Promise.all([abuseContact('198.51.100.20', () => false), abuseContact('198.51.100.20', () => false)]);
    assert.equal(calls, 1);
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
