// User-agent rules in the agent: the shared cases (monitor/app/test/fixtures/ua-rule-cases.json – the dashboard runs
// the same file against its own copy of the rules) and what is written into the nginx map. Pure, no Docker.
// Run: node --test monitor/control/test/ua-rules.test.mjs
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  BROWSER_UAS, checkUaRule, checkUaRules, hitsBrowser, MAX_UA_RULES, renderUaRules, UA_ACTIONS, UA_NOTE_MAX, UA_TEXT_MAX, UA_TEXT_MIN, UA_VALUE, uaPattern,
} from '../ua-rules.mjs';

const F = JSON.parse(readFileSync(new URL('../../app/test/fixtures/ua-rule-cases.json', import.meta.url), 'utf8'));
const setOf = (c) => (c.generate !== undefined
  ? { blockEmpty: false, rules: Array.from({ length: c.generate }, (_, i) => ({ text: `rule-${String(i).padStart(4, '0')}`, action: i % 2 ? 'check' : 'block' })) }
  : c.set);
const messageOf = (fn) => { try { fn(); return null; } catch (e) { return e.message; } };
const rule = (text, action = 'block') => ({ text, action });

test('fixture: every rule case', () => {
  assert.ok(F.rules.length >= 60);
  for (const c of F.rules) {
    if (c.ok) {
      assert.equal(messageOf(() => checkUaRule(c.rule)), null, c.name);
      if (c.expect) assert.deepEqual(checkUaRule(c.rule), c.expect, c.name);
    } else {
      assert.equal(messageOf(() => checkUaRule(c.rule)), c.error, c.name);
      // a refused rule is the caller's mistake (status 422), never a server error
      assert.throws(() => checkUaRule(c.rule), (e) => e.status === 422, c.name);
    }
  }
});

test('fixture: every set case', () => {
  assert.ok(F.sets.length >= 15);
  for (const c of F.sets) {
    if (c.ok) {
      assert.equal(messageOf(() => checkUaRules(setOf(c))), null, c.name);
      if (c.expect) assert.deepEqual(checkUaRules(setOf(c)), c.expect, c.name);
    } else assert.equal(messageOf(() => checkUaRules(setOf(c))), c.error, c.name);
  }
});

test('limits are the ones the dashboard shows', () => {
  assert.deepEqual([MAX_UA_RULES, UA_TEXT_MIN, UA_TEXT_MAX, UA_NOTE_MAX], [200, 2, 100, 200]);
  assert.deepEqual(UA_ACTIONS, ['block', 'check']);
  assert.deepEqual(UA_VALUE, { block: 1, check: 2 });
});

test('a text common browsers send is refused, whatever its case', () => {
  assert.ok(BROWSER_UAS.length >= 5);
  for (const t of ['Mozilla', 'mozilla/5.0', 'AppleWebKit', 'gecko', 'Safari']) {
    assert.equal(hitsBrowser(t), true, t);
    assert.match(messageOf(() => checkUaRule(rule(t))) ?? '', /^This text is part of what common browsers send/, t);
  }
  for (const t of ['sqlmap', 'python-requests', 'GPTBot', 'HeadlessChrome']) assert.equal(hitsBrowser(t), false, t);
});

test('uaPattern: letters and digits stay, every other character becomes \\xHH', () => {
  assert.equal(uaPattern('sqlmap'), 'sqlmap');
  assert.equal(uaPattern('GPTBot09'), 'GPTBot09');
  assert.equal(uaPattern('curl/'), 'curl\\x2f');
  assert.equal(uaPattern('a.b'), 'a\\x2eb');
  assert.equal(uaPattern('Nmap Scripting Engine'), 'Nmap\\x20Scripting\\x20Engine');
  assert.equal(uaPattern('a"; } $x \\'), 'a\\x22\\x3b\\x20\\x7d\\x20\\x24x\\x20\\x5c');
  // every printable ASCII character: nothing but letters, digits and \xHH is left
  let all = '';
  for (let i = 0x20; i <= 0x7e; i++) all += String.fromCharCode(i);
  const out = uaPattern(all);
  assert.match(out, /^(?:[A-Za-z0-9]|\\x[0-9a-f]{2})+$/);
  // … and the pattern matches exactly the text it was made from
  assert.equal(new RegExp(`^${out}$`).test(all), true);
  for (const t of ['a.b', 'curl/', 'x+y', 'a|b', '(x)', 'a*', '^a$', '[ab]']) {
    const re = new RegExp(`^${uaPattern(t)}$`);
    assert.equal(re.test(t), true, t);
    assert.equal(re.test(t.replace(/[^A-Za-z0-9]/, 'Z')), false, t);
  }
});

test('renderUaRules: block entries before check entries, each in list order', () => {
  const out = renderUaRules({ blockEmpty: false, rules: [rule('first-check', 'check'), rule('sqlmap'), rule('curl/', 'check'), rule('nikto')] });
  const lines = out.split('\n').filter((l) => l && !l.startsWith('#'));
  assert.deepEqual(lines, ['"~*^1:.*sqlmap" 1;', '"~*^1:.*nikto" 1;', '"~*^1:.*first\\x2dcheck" 2;', '"~*^1:.*curl\\x2f" 2;']);
  assert.ok(out.endsWith('\n'));
  assert.match(out.split('\n')[0], /^# /);
});

test('renderUaRules: the entry for an empty User-Agent only with blockEmpty', () => {
  const on = renderUaRules({ blockEmpty: true, rules: [rule('sqlmap')] });
  const off = renderUaRules({ blockEmpty: false, rules: [rule('sqlmap')] });
  assert.ok(on.includes('\n"1:" 1;\n'));
  assert.equal(off.includes('""'), false);
  // it stands before the rules
  assert.ok(on.indexOf('"1:" 1;') < on.indexOf('sqlmap'));
  // no rules at all: only the comment (and the empty entry when switched on)
  assert.deepEqual(renderUaRules({ blockEmpty: false, rules: [] }).split('\n').filter((l) => l && !l.startsWith('#')), []);
  assert.deepEqual(renderUaRules({ blockEmpty: true, rules: [] }).split('\n').filter((l) => l && !l.startsWith('#')), ['"1:" 1;']);
});

test('renderUaRules: a text cannot leave its map entry', () => {
  const evil = 'a"; } evil $x \\';
  const out = renderUaRules({ blockEmpty: false, rules: [rule(evil), rule('b{c};$d', 'check'), rule("it's #1")] });
  const lines = out.split('\n').filter((l) => l && !l.startsWith('#'));
  assert.equal(lines.length, 3);
  for (const l of lines) {
    const m = /^"~\*\^1:\.\*(.+)" ([12]);$/.exec(l);
    assert.ok(m, l);
    // inside the quotes: no quote, semicolon, brace, dollar, hash or space, and a backslash only as \xHH
    assert.match(m[1], /^(?:[A-Za-z0-9]|\\x[0-9a-f]{2})+$/, l);
    for (const ch of ['"', ';', '{', '}', '$', '#', "'", ' ']) assert.equal(m[1].includes(ch), false, `${ch} in ${l}`);
  }
  assert.equal(lines[0], `"~*^1:.*${uaPattern(evil)}" 1;`);
});

test('renderUaRules checks the set first: an invalid set writes nothing', () => {
  assert.throws(() => renderUaRules({ blockEmpty: false, rules: [rule('x')] }), (e) => e.status === 422);
  assert.throws(() => renderUaRules({ blockEmpty: false, rules: [rule('Mozilla')] }), (e) => e.status === 422);
  assert.throws(() => renderUaRules({ blockEmpty: false, rules: [rule('sqlmap'), rule('SQLMAP', 'check')] }), /Duplicate rule/);
  assert.throws(() => renderUaRules({ blockEmpty: false, rules: [rule('line\nbreak')] }), (e) => e.status === 422);
});
