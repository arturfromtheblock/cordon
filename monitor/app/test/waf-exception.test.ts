// From a WAF hit to the suggested exception (lib/waf-exception.ts), and the patterns behind it (lib/waf-sets.ts).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { covered, excludable, hitTarget, isoDay, patternMatches, siteForHost, suggestPath, targetParts } from '../lib/waf-exception.ts';
import { WAF_RULE_RE, WAF_TARGET_RE } from '../lib/waf-sets.ts';
import { validateSite } from '../lib/sites.ts';
// @ts-expect-error – plain JS module of the control agent (no types)
import * as agent from '../../control/sites.mjs';

test('hitTarget: the variable a hit names, when an exception can name it', () => {
  assert.equal(hitTarget("Matched Data: s&sos found within ARGS:id: 1' OR '1'='1", null), 'ARGS:id');
  assert.equal(hitTarget('Matched Data: x found within ARGS:json.items.array_0.name: y', null), 'ARGS:json.items.array_0.name');
  assert.equal(hitTarget('Matched Data: sqlmap found within REQUEST_HEADERS:User-Agent: sqlmap/1.8', null), 'REQUEST_HEADERS:User-Agent');
  assert.equal(hitTarget('Matched Data: x found within REQUEST_COOKIES:sid: abc', null), 'REQUEST_COOKIES:sid');
  assert.equal(hitTarget('Matched Data: x found within ARGS_NAMES:a.b: a.b', null), 'ARGS_NAMES:a.b');
  // from the match text when the data has none
  assert.equal(hitTarget(null, "Matched \"Operator `Rx' with parameter `x' against variable `ARGS:q' (Value: `1' )"), 'ARGS:q');
  assert.equal(hitTarget('detected', "Matched \"Operator `DetectSQLi' with parameter `' against variable `ARGS:note' (Value: `x' )"), 'ARGS:note');
});

test('hitTarget: nothing for whole collections, bodies, names an exception cannot hold, or no text at all', () => {
  for (const data of ['Matched Data: x found within REQUEST_BODY: abc', 'Matched Data: x found within XML:/*: abc', 'Matched Data: x found within ARGS:a[0]: 1',
    'Matched Data: x found within ARGS:q,ctl:ruleEngine=Off: 1', 'Matched Data: x found within FILES:upload: a.php', 'Matched Data: x found within REQUEST_URI: /a',
    `Matched Data: x found within ARGS:${'a'.repeat(81)}: 1`, 'no variable here', ''])
    assert.equal(hitTarget(data, null), null, data);
  assert.equal(hitTarget(null, null), null);
  assert.equal(hitTarget(null, "against variable `REQUEST_HEADERS' (Value"), null);
});

test('suggestPath: query string dropped, id-like segments become "*", other paths stay as they are', () => {
  assert.equal(suggestPath('/api/c/1234/notes?x=1'), '/api/c/*/notes');
  assert.equal(suggestPath('/api/c/3f2b8c1e-9d4a-4f6b-8a1c-2e5d7f9b0a13/notes'), '/api/c/*/notes');
  assert.equal(suggestPath('/files/0123456789abcdef0123'), '/files/*');
  assert.equal(suggestPath('/t/V1StGXR8_Z5jdHi6B-myT/open'), '/t/*/open');
  assert.equal(suggestPath('/login'), '/login');
  assert.equal(suggestPath('/api/v2/search#x'), '/api/v2/search');
  assert.equal(suggestPath('/?next=1'), '/');
  assert.equal(suggestPath('/settings/notifications'), '/settings/notifications');
});

test('suggestPath: nothing when the path cannot be a pattern', () => {
  for (const uri of ['/a%20b', '/a/../b', '/a//b', '/a/', '/a b', "/a'b", '/a"b', '/a|b', 'http://x/a', '', `/${'a'.repeat(201)}`]) assert.equal(suggestPath(uri), null, uri);
  assert.equal(suggestPath(null), null);
});

test('every suggestion is accepted by both validators', () => {
  const base = { id: 'main', enabled: true, domains: ['app.example.com'], upstream: 'app:3000', profile: 'generic', waf: 'on', maxBodyMB: 25, cert: 'shared', ingest: null };
  for (const [uri, data] of [['/api/c/1234/notes?x=1', 'Matched Data: x found within ARGS:q: 1'], ['/?a=1', null], ['/a.b/c_d~e-f', 'Matched Data: x found within REQUEST_COOKIES:sid: 1']] as const) {
    const x = { rule: '942100', path: suggestPath(uri), target: hitTarget(data, null) };
    const site = { ...base, wafExceptions: [x] };
    assert.ok(validateSite(site).ok, uri);
    assert.doesNotThrow(() => agent.renderSite(site), uri);
  }
});

test('excludable: detection rules only; the patterns equal the agent\'s', () => {
  for (const r of ['942100', '920420', '941100', '953100']) assert.ok(excludable(r), r);
  for (const r of ['949110', '959100', '980170', '10900', '11000', '901340', '']) assert.ok(!excludable(r), r);
  assert.equal(String(WAF_RULE_RE), String(agent.WAF_RULE_RE));
  assert.equal(String(WAF_TARGET_RE), String(agent.WAF_TARGET_RE));
});

test('patternMatches and covered: exact path, "*" is one whole segment, target must be the same or the whole request', () => {
  assert.ok(patternMatches('/api/c/*/notes', '/api/c/7/notes'));
  assert.ok(patternMatches('/', '/'));
  for (const [p, path] of [['/api/c/*/notes', '/api/c/7/notes/x'], ['/api/c/*/notes', '/api/c//notes'], ['/api/c/*/notes', '/api/c/7/8/notes'], ['/a', '/A'], ['/', '/a'], ['/a', '/']])
    assert.ok(!patternMatches(p, path), `${p} ${path}`);
  const list = [{ rule: '942100', path: '/api/c/*/notes', target: 'ARGS:q' }, { rule: '920420', path: '/', target: null }];
  assert.ok(covered(list, '942100', '/api/c/7/notes?q=1', 'ARGS:q'));
  assert.ok(!covered(list, '942100', '/api/c/7/notes?r=1', 'ARGS:r'));
  assert.ok(!covered(list, '942100', '/api/c/7/notes', null));
  assert.ok(!covered(list, '941100', '/api/c/7/notes?q=1', 'ARGS:q'));
  assert.ok(covered(list, '920420', '/?x=1', 'REQUEST_HEADERS:Content-Type'));
  assert.ok(!covered(list, '920420', null, null));
});

test('isoDay, targetParts, siteForHost', () => {
  assert.equal(isoDay('2026-11-11T09:00:00.000Z', 'de'), '11.11.2026');
  assert.equal(isoDay('2026-11-11T09:00:00.000Z', 'en'), '2026-11-11');
  assert.equal(isoDay(null, 'en'), '');
  assert.equal(isoDay('yesterday', 'de'), '');
  assert.deepEqual(targetParts('ARGS:q'), { kind: 'arg', name: 'q' });
  assert.deepEqual(targetParts('ARGS_NAMES:a.b'), { kind: 'argName', name: 'a.b' });
  assert.deepEqual(targetParts('REQUEST_COOKIES:sid'), { kind: 'cookie', name: 'sid' });
  assert.deepEqual(targetParts('REQUEST_COOKIES_NAMES:sid'), { kind: 'cookieName', name: 'sid' });
  assert.deepEqual(targetParts('REQUEST_HEADERS:User-Agent'), { kind: 'header', name: 'User-Agent' });
  const sites = [{ id: 'a', domains: ['app.example.com'] }, { id: 'b', domains: ['shop.example.com', 'www.example.com'] }];
  assert.equal(siteForHost(sites, 'WWW.example.com')?.id, 'b');
  assert.equal(siteForHost(sites, 'app.example.com:443')?.id, 'a');
  assert.equal(siteForHost(sites, 'other.example.com'), null);
  assert.equal(siteForHost(sites, null), null);
});

test('hitTarget: the visitor\'s own text cannot name another target', () => {
  assert.equal(hitTarget('Matched Data: <b found within ARGS:comment: > found within ARGS:q: <b found within ARGS:comment: >', null), null);
  assert.equal(hitTarget('Matched Data: x found within ARGS:q: x', null), 'ARGS:q');
});
