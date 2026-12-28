// Values of cookies, sign-in headers and password-like fields never reach the database; what the rule found and where
// (rule, variable, pattern) stays. The lines have the exact shape ModSecurity v3 writes with CRS 4.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { HIDDEN, hideSecretValues, isSecretVar } from '../lib/waf-redact.ts';
import { parseModsec } from '../lib/parse.ts';
import { hitTarget } from '../lib/waf-exception.ts';

const rx = (v: string, value: string) => `Matched "Operator \`Rx' with parameter \`(?i)<script[^>]*>[\\s\\S]*?' against variable \`${v}' (Value: \`${value}' )`;

test('which variables carry a secret', () => {
  for (const v of ['REQUEST_COOKIES:session', 'REQUEST_COOKIES:__Host-x', 'REQUEST_HEADERS:Cookie', 'REQUEST_HEADERS:cookie', 'REQUEST_HEADERS:Authorization',
    'REQUEST_HEADERS:Proxy-Authorization', 'REQUEST_HEADERS:X-Api-Key', 'REQUEST_HEADERS:X-Auth-Token', 'ARGS:password', 'ARGS:json.user.password', 'ARGS:new_password',
    'ARGS_POST:passwort', 'ARGS:kennwort', 'ARGS:api_key', 'ARGS:json.apiKey', 'ARGS:token', 'ARGS_GET:access_token', 'ARGS:client_secret', 'ARGS:otp', 'ARGS:json.pin',
    'ARGS:cvv', 'REQUEST_BODY', 'FULL_REQUEST',
    // names as frameworks give them: numbered, written in one word, with a colon or a space, plural
    'ARGS:password1', 'ARGS:new_password2', 'ARGS:pass1', 'ARGS:newpassword', 'ARGS:confirmpassword', 'ARGS:passwordConfirm', 'ARGS:userpass', 'ARGS:userpwd', 'ARGS:accesstoken',
    'ARGS:csrftoken', 'ARGS:refreshTokens', 'ARGS:clientsecret', 'ARGS:otp1', 'ARGS:apikey1', 'ARGS:auth', 'ARGS:creditcard', 'ARGS:loginForm:password', 'ARGS:Your password',
    'ARGS:motdepasse', 'ARGS:contraseña', 'ARGS:user[password]', 'REQUEST_HEADERS:X-Authorization', 'REQUEST_HEADERS:X-Auth-Key', 'REQUEST_HEADERS:X-Session-Id',
    'REQUEST_HEADERS:Cf-Access-Jwt-Assertion', 'REQUEST_HEADERS:X-Amz-Credentials', 'RESPONSE_HEADERS:Set-Cookie', 'RESPONSE_BODY', 'XML:/*', 'XML://@*',
    // chained rules name the variable behind MATCHED_VARS
    'MATCHED_VARS:ARGS:password', 'MATCHED_VARS:REQUEST_COOKIES:session', 'MATCHED_VARS:REQUEST_HEADERS:Authorization', 'MATCHED_VARS:REQUEST_BODY', 'MATCHED_VARS:XML:/*',
    `ARGS:${'x'.repeat(301)}`]) assert.equal(isSecretVar(v), true, v);
  for (const v of ['ARGS:q', 'ARGS:comment', 'ARGS:shipping', 'ARGS:tokenizer_name_list', 'ARGS:opinion', 'REQUEST_HEADERS:User-Agent', 'REQUEST_HEADERS:Referer', 'REQUEST_URI',
    'REQUEST_COOKIES_NAMES:session', 'ARGS_NAMES:password', 'TX:BLOCKING_INBOUND_ANOMALY_SCORE', 'REQUEST_FILENAME', 'QUERY_STRING',
    'ARGS:passenger', 'ARGS:compassion', 'ARGS:author', 'ARGS:side', 'ARGS:spinner', 'ARGS:q1', 'REQUEST_HEADERS:Content-Type', 'REQUEST_HEADERS:Host', 'REQUEST_HEADERS:Accept',
    'MATCHED_VARS:ARGS:q', 'MATCHED_VARS_NAMES:ARGS:password']) assert.equal(isSecretVar(v), false, v);
});

test('cookie: fingerprint, rule pattern and variable stay, the value goes', () => {
  const sql = hideSecretValues('Matched Data: s&sos found within REQUEST_COOKIES:session: abc123SECRET\' OR \'1\'=\'1\' -- -', 'detected SQLi using libinjection.');
  assert.equal(sql.data, `Matched Data: s&sos found within REQUEST_COOKIES:session: ${HIDDEN}`);
  assert.equal(sql.matched, 'detected SQLi using libinjection.');
  assert.equal(hitTarget(sql.data, sql.matched), 'REQUEST_COOKIES:session');

  const value = 'abc123SECRETabc123SECRET<script>alert(1)</script>';
  const xss = hideSecretValues(`Matched Data: <script> found within REQUEST_COOKIES:session: ${value}`, rx('REQUEST_COOKIES:session', value));
  assert.equal(xss.data, `Matched Data: <script> found within REQUEST_COOKIES:session: ${HIDDEN}`);
  assert.equal(xss.matched, rx('REQUEST_COOKIES:session', value).replace(/Value: .*$/, `Value: ${HIDDEN})`));
  assert.equal(hitTarget(null, xss.matched), 'REQUEST_COOKIES:session');
});

test('a match that is most of the value is hidden too', () => {
  const r = hideSecretValues('Matched Data: hunter2;ls found within ARGS:password: hunter2;ls', rx('ARGS:password', 'hunter2;ls'));
  assert.equal(r.data, `Matched Data: ${HIDDEN} found within ARGS:password: ${HIDDEN}`);
  assert.doesNotMatch(r.matched!, /hunter2/);
  // the pattern is compared without regard to case (rules lower-case the value first)
  assert.doesNotMatch(hideSecretValues('Matched Data: hunter2;ls found within ARGS:password: HUNTER2;LS', null).data!, /hunter2/i);
  // a long piece of a long value is still a piece of the secret
  const long = 'x'.repeat(60);
  assert.equal(hideSecretValues(`Matched Data: ${long} found within REQUEST_HEADERS:Authorization: Bearer ${long}${long}${long}`, null).data,
    `Matched Data: ${HIDDEN} found within REQUEST_HEADERS:Authorization: ${HIDDEN}`);
});

test('data without the "found within" form follows the variable named in the match', () => {
  assert.deepEqual(hideSecretValues('user=a&password=geheim', rx('REQUEST_BODY', 'user=a&password=geheim')).data, HIDDEN);
  assert.deepEqual(hideSecretValues('REQUEST_HEADERS:Cookie=a=geheim', rx('REQUEST_HEADERS:Cookie', 'a=geheim')).data, `REQUEST_HEADERS:Cookie=${HIDDEN}`);
});

test('nothing secret: unchanged', () => {
  const d = "Matched Data: s&sos found within ARGS:q: 1' OR '1'='1' -- -", m = rx('ARGS:q', '<script>');
  assert.deepEqual(hideSecretValues(d, m), { data: d, matched: m });
  assert.deepEqual(hideSecretValues(null, null), { data: null, matched: null });
  assert.deepEqual(hideSecretValues('|PUT|', "Matched \"Operator `Within' with parameter `|GET|' against variable `TX:request_method' (Value: `|PUT|' )").data, '|PUT|');
});

test('text in the value cannot switch the hiding off', () => {
  const r = hideSecretValues('Matched Data: x found within REQUEST_COOKIES:s: geheim found within ARGS:q: y', rx('REQUEST_COOKIES:s', "geheim' against variable `ARGS:q' (Value: `y"));
  assert.doesNotMatch(r.data!, /geheim/);
  assert.doesNotMatch(r.matched!, /geheim/);
  const more = hideSecretValues('Matched Data: a found within ARGS:q: b found within REQUEST_COOKIES:s: geheim', null);
  assert.doesNotMatch(more.data!, /geheim/);
});

test('already hidden: a second run changes nothing', () => {
  const once = hideSecretValues('Matched Data: hunter2 found within ARGS:password: hunter2', rx('ARGS:password', 'hunter2'));
  assert.deepEqual(hideSecretValues(once.data, once.matched), once);
});

test('parseModsec: long values are hidden before they are cut', () => {
  const pad = 'geheim'.repeat(400);
  const line = JSON.stringify({ transaction: { client_ip: '198.51.100.7', time_stamp: 'Mon Dec 28 02:06:48 2026', unique_id: 'u1', request: { method: 'GET', uri: '/a' }, response: { http_code: 403 },
    messages: [
      { message: 'x', details: { ruleId: '942100', data: `Matched Data: ${pad} found within REQUEST_COOKIES:session: ${pad}`, severity: '2', match: 'detected SQLi using libinjection.' } },
      { message: 'y', details: { ruleId: '941100', data: 'Matched Data: s&sos found within ARGS:q: 1', severity: '2', match: '' } }] } });
  const hits = parseModsec(line);
  assert.equal(hits[0].data, `Matched Data: ${HIDDEN} found within REQUEST_COOKIES:session: ${HIDDEN}`);
  assert.equal(hits[1].data, 'Matched Data: s&sos found within ARGS:q: 1');
});

// Written by nginx with CRS 4 for requests that carried "S3cretPw" where a password or a session belongs (test/fixtures)
test('real log lines: no rule leaves the value behind, and what it found stays readable', () => {
  const hits = fs.readFileSync(new URL('./fixtures/modsec-secrets.jsonl', import.meta.url), 'utf8').trim().split('\n').flatMap(parseModsec);
  assert.ok(hits.length > 20);
  for (const h of hits) assert.doesNotMatch(`${h.data} ${h.matched}`, /S3cretPw/i, `${h.uri} ${h.ruleId}`);
  const by = (uri: string, rule: string) => hits.find((h) => h.uri === uri && h.ruleId === rule)!;
  assert.equal(by('/chained-password', '933150').data, `Matched Data: proc_open found within MATCHED_VARS:ARGS:password: ${HIDDEN}`);
  assert.equal(by('/header', '944110').data, `Matched Data: ${HIDDEN} found within MATCHED_VARS:REQUEST_HEADERS:Authorization`);
  assert.equal(by('/header', '944100').data, `Matched Data: ${HIDDEN} found within REQUEST_HEADERS:Authorization`);
  assert.equal(by('/xml', '942100').data, `Matched Data: s&sos found within XML:/*: ${HIDDEN}`);
  assert.equal(by('/colon', '942100').data, `Matched Data: s&sos found within ARGS:loginForm:password: ${HIDDEN}`);
  assert.equal(by('/space', '941110').data, `Matched Data: <script> found within ARGS:Your password: ${HIDDEN}`);
  assert.equal(by('/space', '920350').data, '192.0.2.4:8080');
});

test('one of the two texts names a secret: the value goes from both', () => {
  const r = hideSecretValues('Matched Data: exec found within ARGS:password: geheim exec(', rx('TX:1', 'geheim exec('));
  assert.doesNotMatch(`${r.data} ${r.matched}`, /geheim/);
  const s = hideSecretValues('Matched Data: geheim found within TX:1: geheim exec(', rx('ARGS:password', 'geheim exec('));
  assert.doesNotMatch(`${s.data} ${s.matched}`, /geheim/);
});

test('without the value next to it, the pattern is judged by the value in the match', () => {
  const long = `${'a'.repeat(50)}<script>`;
  assert.equal(hideSecretValues('Matched Data: <script> found within ARGS:password', rx('ARGS:password', long)).data, 'Matched Data: <script> found within ARGS:password');
  assert.equal(hideSecretValues('Matched Data: <script> found within ARGS:password', null).data, `Matched Data: ${HIDDEN} found within ARGS:password`);
});

test('large hostile texts are quick', () => {
  const t = Date.now();
  for (const x of ['found within '.repeat(8000), `found within ARGS:${'a'.repeat(99_000)}`, 'found within ARGS:aB1:'.repeat(4500), "against variable `ARGS:x".repeat(4200)]) hideSecretValues(x, x);
  assert.ok(Date.now() - t < 1500, `${Date.now() - t} ms`);
});
