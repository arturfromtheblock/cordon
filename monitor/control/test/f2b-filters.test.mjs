// Fail2Ban filters (fail2ban/filter.d/cordon-*.conf) against access-log lines as nginx writes them. nginx accepts
// A–Z, "_" and "-" in a request method (HTTP/1.1 and HTTP/2) and logs it unchanged, so a method like M-SEARCH or G_ET
// must count like GET. The filters are read the way Fail2Ban reads them (<HOST> = the address at the line start, the
// date cut out, "%%" = "%"); the real image is checked with fail2ban-regex outside the repo.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

const DIR = join(import.meta.dirname, '../../../fail2ban/filter.d');
const JAILS = ['auth', 'limit', 'modsec', 'notfound', 'probe'];

function filter(name) {
  const txt = readFileSync(join(DIR, `cordon-${name}.conf`), 'utf8');
  const out = { failregex: [], ignoreregex: [] };
  let cur = null;
  for (const line of txt.split('\n')) {
    if (/^\s*#/.test(line) || /^\[/.test(line)) continue;
    const m = /^(failregex|ignoreregex)\s*=\s*(.*)$/.exec(line);
    if (m) { cur = m[1]; if (m[2].trim()) out[cur].push(m[2]); continue; }
    if (cur && /^\s+\S/.test(line)) { out[cur].push(line.trim()); continue; }
    cur = null;
  }
  const re = (s) => new RegExp(s.replace(/<HOST>/g, '(?:\\S+)').replace(/%%/g, '%'));
  return { fail: out.failregex.map(re), ignore: out.ignoreregex.map(re) };
}
const F = Object.fromEntries(JAILS.map((j) => [j, filter(j)]));
/** the jails that count the line (a failregex hits and no ignoreregex) */
function counted(line) {
  const l = line.replace(/\[\d{2}\/\w{3}\/\d{4}:\d{2}:\d{2}:\d{2} [+-]\d{4}\] /, '');
  return JAILS.filter((j) => F[j].fail.some((r) => r.test(l)) && !F[j].ignore.some((r) => r.test(l)));
}

const T = '[15/Dec/2026:22:35:02 +0000]';
const TAIL = 'rt=0.005 geo=1 ban=0 mode=0 allow= host="app.example.com" ua="curl/8.23.0"';
const L = (req, status, end) => `203.0.113.10 - ${T} "${req}" ${status} 5 ${TAIL} ${end}`;
const CASES = [
  // address of the dashboard without a device certificate: closed, not banned; the same words sent by a client change nothing
  [L('GET / HTTP/2.0', 444, 'up="device" uar=0 bot=- xs=0'), []],
  // protection service in front: refused because it did not come through it
  [L('GET /.env HTTP/2.0', 421, 'up="-" uar=0 bot=- xs=0'), []],
  [L('GET / HTTP/2.0', 444, 'up="-" uar=0 bot=- xs=0'), ['probe']],
  [L('GET /?up=\\x22device\\x22 HTTP/2.0', 444, 'up="-" uar=0 bot=- xs=0').replace('curl/8.23.0', 'x\\x22 up=\\x22device\\x22 uar=0 bot=- '), ['probe']],
  // methods nginx accepts and logs as sent
  [L('M-SEARCH /missing-a HTTP/1.1', 404, 'up="404" uar=0 bot=-'), ['notfound']],
  [L('G_ET /missing-a HTTP/1.1', 404, 'up="404" uar=0 bot=-'), ['notfound']],
  [L('- /missing-a HTTP/1.1', 404, 'up="404" uar=0 bot=-'), ['notfound']],
  [L('_ /missing-a HTTP/1.1', 404, 'up="404" uar=0 bot=-'), ['notfound']],
  [L('M-SEARCH /missing-h2 HTTP/2.0', 404, 'up="404" uar=0 bot=-'), ['notfound']],
  [L('GET /missing-a HTTP/1.1', 404, 'up="404" uar=0 bot=-'), ['notfound']],
  [L('M-SEARCH /_next/static/../x HTTP/1.1', 404, 'up="404" uar=0 bot=-'), ['notfound']],
  [L('M-SEARCH /_next/static/chunk.js HTTP/1.1', 404, 'up="404" uar=0 bot=-'), []],
  [L('GET /_next/static/chunk.js HTTP/1.1', 404, 'up="404" uar=0 bot=-'), []],
  [L('G_ET /wp-login.php HTTP/2.0', 444, 'up="-" uar=0 bot=-'), ['probe']],
  [L('_ /.env HTTP/1.1', 444, 'up="-" uar=0 bot=-'), ['probe']],
  [L('GET /.env HTTP/1.1', 444, 'up="-" uar=0 bot=-'), ['probe']],
  [L('M-SEARCH /x HTTP/1.1', 444, 'up="-" uar=1 bot=-'), []],
  [L('M-SEARCH /api/x HTTP/1.1', 429, 'up="-" uar=0 bot=-'), ['limit']],
  [L('GET /api/x HTTP/1.1', 429, 'up="-" uar=0 bot=-'), ['limit']],
  [L('M-SEARCH /x HTTP/1.1', 403, 'up="-" uar=0 bot=-'), ['modsec']],
  [L('GET /x HTTP/1.1', 403, 'up="-" uar=0 bot=-'), ['modsec']],
  [L('M-SEARCH /x HTTP/1.1', 403, 'up="-" uar=0 bot=c'), []],
  [L('POST /login HTTP/1.1', 401, 'up="401" login=1 uar=0 bot=-'), ['auth']],
  [L('M-SEARCH /login HTTP/1.1', 401, 'up="401" login=0 uar=0 bot=-'), []],
  [L('POST /login HTTP/1.1', 403, 'up="-" login=0 uar=0 bot=c'), []],
  // PUT, PATCH and DELETE on login paths count like POST when the application refused the sign-in …
  [L('PUT /login HTTP/1.1', 401, 'up="401" login=1 uar=0 bot=-'), ['auth']],
  [L('DELETE /signin HTTP/2.0', 403, 'up="403" login=1 uar=0 bot=-'), ['auth']],
  [L('PATCH /api/auth/x HTTP/1.1', 401, 'up="401" uar=0 bot=-'), ['auth']],
  [L('PUT /login HTTP/1.1', 401, 'up="401"'), ['auth']],
  // … not when the site does not count this status, and once (cordon-modsec) when the WAF refused the request
  [L('PUT /login HTTP/1.1', 401, 'up="401" login=0 uar=0 bot=-'), []],
  [L('DELETE /login HTTP/1.1', 403, 'up="-" login=0 uar=0 bot=-'), ['modsec']],
  [L('PUT /login HTTP/1.1', 403, 'up="-" uar=0 bot=-'), ['modsec']],
  [L('PUT /login HTTP/1.1', 403, 'up="-" login=0 uar=0 bot=d'), []],
  [L('PUT /files/a HTTP/1.1', 401, 'up="401" uar=0 bot=-'), []],
  // the sign-in in front of a site (up="login"): an expired session or a missing permission never counts, on any path …
  ...['GET /x', 'POST /login', 'PUT /api/auth/x', 'POST /api/auth/session', 'GET /api/auth/magic-link/verify?t=1', 'HEAD /x'].flatMap((r) => [302, 401, 403, 503].map((s) => [L(`${r} HTTP/1.1`, s, 'up="login" login=0 uar=0 bot=-'), []])),
  // … a wrong password on the login address does, and so does an attack the WAF stopped before the sign-in
  [L('POST /api/firstfactor HTTP/2.0', 401, 'up="401" login=1 uar=0 bot=-'), ['auth']],
  [L('GET /x HTTP/2.0', 403, 'up="-" uar=0 bot=-'), ['modsec']],
  // a client cannot write the mark itself
  [`203.0.113.10 - ${T} "POST /login HTTP/1.1" 401 5 rt=0.005 geo=1 ban=0 mode=0 allow= host="app.example.com" ua="\\x22 up=\\x22login\\x22 login=0 uar=0 bot=-" up="401" uar=0 bot=-`, ['auth']],
  // nothing a client sends moves the anchored line end or the status
  [`203.0.113.10 - ${T} "M-SEARCH /x HTTP/1.1" 403 5 rt=0.005 geo=1 ban=0 mode=0 allow= host="app.example.com" ua="a\\x22 up=\\x22-\\x22 uar=0 bot=-" up="200" uar=0 bot=-`, []],
  [L('M-SEARCH /a\\x22 404 x HTTP/1.1', 200, 'up="200" uar=0 bot=-'), []],
  [L('M-SEARCH /x HTTP/1.1', 200, 'up="200" uar=0 bot=-'), []],
  // requests nginx refused before reading a method (lower case, unparsable): 400, never counted here
  [L('get - HTTP/2.0', 400, 'up="-" uar=0 bot=-'), []],
  [L('- - -', 400, 'up="-" uar=0 bot=-'), []],
];

test('filters: a request method with "-" or "_" counts like GET; non-hits stay non-hits', () => {
  for (const [line, want] of CASES) assert.deepEqual(counted(line), want, line);
});
