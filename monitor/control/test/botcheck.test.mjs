// Pure helpers of the edge's bot check (nginx/botcheck/botcheck.js, run by nginx's script module): what counts as
// suspicious, how a cookie is read and checked, the proof of work. The whole flow runs against a real nginx outside
// this suite. Run: node --test 'monitor/control/test/*.test.mjs'
import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { readFileSync } from 'node:fs';
import bot from '../../../nginx/botcheck/botcheck.js';

const CHROME = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36';
const SRC = readFileSync(new URL('../../../nginx/botcheck/botcheck.js', import.meta.url), 'utf8');

test('suspicious: ordinary browsers are not, tools, automation and missing browser headers are', async () => {
  const { BROWSER_UAS } = await import('../ua-rules.mjs');
  for (const ua of BROWSER_UAS) assert.equal(bot.suspicious(ua, 'en-US,en;q=0.9', 'gzip, br', '0'), false, ua);
  for (const ua of ['', undefined, 'curl/8.5.0', 'python-requests/2.32', 'Go-http-client/2.0', 'Mozilla/5.0', 'Mozilla/4.0 (compatible; MSIE 6.0)',
    'Mozilla/5.0 (compatible; ExampleBot/1.0; +https://example.com/bot)', CHROME.replace('Chrome/', 'HeadlessChrome/'), `${CHROME} Playwright`,
    'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/538.1 (KHTML, like Gecko) PhantomJS/2.1.1 Safari/538.1', `x ${CHROME}`])
    assert.equal(bot.suspicious(ua, 'en', 'gzip', '0'), true, String(ua));
  assert.equal(bot.suspicious(CHROME, '', 'gzip', '0'), true, 'no Accept-Language');
  assert.equal(bot.suspicious(CHROME, undefined, 'gzip', '0'), true);
  assert.equal(bot.suspicious(CHROME, 'en', undefined, '0'), true, 'no Accept-Encoding');
  assert.equal(bot.suspicious(CHROME, 'en', 'gzip', '2'), true, 'a user-agent rule asks for the check');
  assert.equal(bot.suspicious(CHROME, 'en', 'gzip', '1'), false);
});

test('cookie: only the exact name and shape is read', () => {
  const mac = 'a'.repeat(64);
  assert.deepEqual(bot.cookieValue(`__Host-cordon_ok=1794800000.${mac}`), { exp: '1794800000', mac });
  assert.deepEqual(bot.cookieValue(`a=1; __Host-cordon_ok=1794800000.${mac}; b=2`), { exp: '1794800000', mac });
  for (const bad of [undefined, '', `cordon_ok=1794800000.${mac}`, `x__Host-cordon_ok=1794800000.${mac}`, `__Host-cordon_ok=179480000.${mac}`, `__Host-cordon_ok=1794800000.${mac}0`,
    `__Host-cordon_ok=1794800000.${'A'.repeat(64)}`, `__Host-cordon_ok=1794800000.${mac.slice(1)}`, `__Host-cordon_ok=1794800000${mac}`, '__Host-cordon_ok=' + 'x'.repeat(100000)])
    assert.equal(bot.cookieValue(bad), null, String(bad).slice(0, 60));
});

test('cookie: bound to key, site, address, User-Agent and expiry; expired or too far in the future is refused', () => {
  const key = 'k'.repeat(64), t = 1794800000, exp = String(t + 3600);
  const good = `__Host-cordon_ok=${exp}.${bot.mac(key, ['ok', 'shop', '203.0.113.7', CHROME, exp])}`;
  assert.equal(bot.cookieOk(key, 'shop', '203.0.113.7', CHROME, good, t), true);
  assert.equal(bot.cookieOk('j'.repeat(64), 'shop', '203.0.113.7', CHROME, good, t), false, 'other key');
  assert.equal(bot.cookieOk(key, 'blog', '203.0.113.7', CHROME, good, t), false, 'other site');
  assert.equal(bot.cookieOk(key, 'shop', '203.0.113.8', CHROME, good, t), false, 'other address');
  assert.equal(bot.cookieOk(key, 'shop', '203.0.113.7', `${CHROME} x`, good, t), false, 'other browser');
  assert.equal(bot.cookieOk(key, 'shop', '203.0.113.7', CHROME, good, t + 3600), false, 'expired at its second');
  assert.equal(bot.cookieOk(key, 'shop', '203.0.113.7', CHROME, good, t + 3599), true);
  // a signed value with an expiry beyond the longest validity cannot come from this edge's settings
  const far = String(t + 604801);
  assert.equal(bot.cookieOk(key, 'shop', '203.0.113.7', CHROME, `__Host-cordon_ok=${far}.${bot.mac(key, ['ok', 'shop', '203.0.113.7', CHROME, far])}`, t), false);
  // the parts cannot be shifted into each other: site "a" + address "b\nc" is not site "a\nb" + address "c" – a site id
  // never holds a line break (checked before use) and the address comes from the connection
  assert.notEqual(bot.mac(key, ['ok', 'ab', 'c']), bot.mac(key, ['ok', 'a', 'bc']));
});

test('proof of work: counts leading zero bits; the value the page computes is the one the edge checks', () => {
  for (const [hex, n] of [['ffff', 0], ['7fff', 1], ['3fff', 2], ['1fff', 3], ['0fff', 4], ['00ff', 8], ['0007', 13], ['0000', 16], ['00008', 16], ['00007', 17]])
    assert.equal(bot.zeroBits(hex), n, hex);
  const ts = '1794800000', sig = 'b'.repeat(64);
  let n = 0;
  while (crypto.createHash('sha256').update(`${ts}.${sig}.${n}`).digest().readUInt16BE(0) !== 0) n++;
  assert.equal(bot.workOk(ts, sig, String(n)), true);
  assert.equal(bot.workOk(ts, sig, String(n + 1)), crypto.createHash('sha256').update(`${ts}.${sig}.${n + 1}`).digest().readUInt16BE(0) === 0);
  assert.equal(bot.same('abc', 'abc'), true);
  for (const [a, b] of [['abc', 'abd'], ['abc', 'ab'], ['', 'a'], [undefined, undefined], ['a', 1]]) assert.equal(bot.same(a, b), false);
});

test('the page\'s own SHA-256 agrees with the real one', () => {
  // the script of the check page, cut out and run here: its first 32 bits must be those of SHA-256
  const a = SRC.indexOf('  var K = [], H0 = []'), b = SRC.indexOf("  var msg = document.getElementById('msg')");
  assert.ok(a > 0 && b > a);
  const head = new Function(`${SRC.slice(a, b)}; return head;`)();
  for (const s of ['', 'abc', '1794800000.' + 'b'.repeat(64) + '.0', '1794800000.' + 'f'.repeat(64) + '.999999999999', 'x'.repeat(55), 'x'.repeat(56), 'x'.repeat(64), 'x'.repeat(119)])
    assert.equal(head(s), crypto.createHash('sha256').update(s).digest().readUInt32BE(0), `length ${s.length}`);
});

test('the script reads the key file on every request and never logs or returns it', () => {
  assert.ok(!/r\.(log|warn|error)\(/.test(SRC), 'nothing is written to the nginx log');
  assert.ok(!/headersOut[^\n]*key\b/.test(SRC.replace(/mac\(key/g, 'mac(')), 'the key is in no header');
  assert.match(SRC, /const KEY_FILE = '\/etc\/nginx\/control\/botcheck\.key';/);
});

test('probe paths: the same expressions as includes/block-probes.conf – they keep their 444 and are never checked', () => {
  const conf = readFileSync(new URL('../../../nginx/includes/block-probes.conf', import.meta.url), 'utf8');
  const fromConf = [...conf.matchAll(/^location ~\* (\S+) \{ return 444; \}$/gm)].map((m) => m[1]);
  assert.equal(fromConf.length, 3);
  assert.deepEqual(bot.PROBE_RES.map((re) => [re.source.replace(/\\\//g, '/'), re.flags]), fromConf.map((s) => [s, 'i']));
  for (const p of ['/.env', '/a/.git/config', '/wp-login.php', '/WP-ADMIN/x', '/x/y.PHP', '/backup.sql', '/vendor/phpunit/x', '/actuator/health'])
    assert.equal(bot.probe(p), true, p);
  for (const p of ['/', '/shop', '/api/items', '/env', '/php', '/a.phpx/b', '/blog/wp', '/static/app.js'])
    assert.equal(bot.probe(p), false, p);
});

test('site icons and manifests: never checked – browsers fetch them in a context of their own, without the cookie and with another User-Agent', () => {
  // what Next.js, Safari (com.apple.WebKit.Networking, iOS NetworkingExtension) and other browsers ask for
  for (const uri of ['/favicon.ico', '/favicon.svg', '/favicon.png', '/icon.svg', '/icon.png', '/icon0.svg', '/icon1.png', '/apple-icon.png',
    '/apple-icon1.png', '/apple-touch-icon.png', '/apple-touch-icon-precomposed.png', '/apple-touch-icon-120x120.png',
    '/apple-touch-icon-180x180-precomposed.png', '/manifest.webmanifest', '/site.webmanifest'])
    for (const m of ['GET', 'HEAD']) assert.equal(bot.icon(m, uri), true, `${m} ${uri}`);
  // only these names at the root, only GET and HEAD
  for (const uri of ['/', '/favicon', '/favicon.ico/', '/favicon.ico/x', '/x/favicon.ico', '/favicon.icox', '/favicon.ico;x', '/FAVICON.ICO',
    '/icon.svg.html', '/icon.js', '/icons/icon.png', '/apple-touch-icon.png.php', '/apple-touch-icon-1200x1200.png', '/apple-touch-icon-x.png',
    '/favicon.ico%00', '//favicon.ico', '/api/favicon.ico', '/app.webmanifest', '/manifest.json'])
    assert.equal(bot.icon('GET', uri), false, uri);
  for (const m of ['POST', 'PUT', 'DELETE', 'OPTIONS', '']) assert.equal(bot.icon(m, '/favicon.ico'), false, m);
  // decide() lets them through before anything else is read (key, cookie, headers)
  assert.ok(/if \(icon\(r\.method, r\.uri\)\) return '';\n[\s\S]*const key = readKey\(\);/.test(SRC.slice(SRC.indexOf('function decide'))));
});
