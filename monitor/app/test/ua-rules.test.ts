// Monitor side of the user-agent rules. The shared cases (test/fixtures/ua-rule-cases.json) run here and in the agent's
// suite (monitor/control/test/ua-rules.test.mjs); on top, every case is run through the agent's module as well and both
// must agree – outcome, clean copy and message.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  applyUaOp, BROWSER_UAS, checkUaRule, checkUaRules, cleanUaParam, cleanUaRules, hitsBrowser, MAX_UA_RULES, UA_ACTIONS, UA_NOTE_MAX, UA_TEXT_MAX, UA_TEXT_MIN,
  UaOpError, uaPrefill, UaRuleError, uaRuleProblem, type UaRuleSet,
} from '../lib/ua-rules.ts';
import { PRESET_NOTE, presetById, presetMissing, UA_PRESETS } from '../lib/ua-presets.ts';
import { knownUaMessage, uaMessage } from '../lib/ua-messages.ts';
import { makeT } from '../lib/i18n/index.ts';
// @ts-expect-error – plain JS module of the control agent (no types); used only for the parity check
import * as agent from '../../control/ua-rules.mjs';

type RuleCase = { name: string; rule: unknown; ok: boolean; error?: string; expect?: unknown };
type SetCase = { name: string; set?: unknown; generate?: number; ok: boolean; error?: string; expect?: unknown };
const F = JSON.parse(readFileSync(new URL('./fixtures/ua-rule-cases.json', import.meta.url), 'utf8')) as { rules: RuleCase[]; sets: SetCase[] };
const setOf = (c: SetCase) => (c.generate !== undefined
  ? { blockEmpty: false, rules: Array.from({ length: c.generate }, (_, i) => ({ text: `rule-${String(i).padStart(4, '0')}`, action: i % 2 ? 'check' : 'block' })) }
  : c.set);
const messageOf = (fn: () => unknown): string | null => { try { fn(); return null; } catch (e) { return (e as Error).message; } };
const en = makeT('en').t, de = makeT('de').t;

test('fixture: every rule case (and the agent agrees)', () => {
  assert.ok(F.rules.length >= 60);
  for (const c of F.rules) {
    const mine = messageOf(() => checkUaRule(c.rule));
    const theirs = messageOf(() => agent.checkUaRule(c.rule));
    if (c.ok) {
      assert.equal(mine, null, c.name);
      assert.equal(theirs, null, `agent: ${c.name}`);
      const out = checkUaRule(c.rule);
      if (c.expect) assert.deepEqual(out, c.expect, c.name);
      assert.deepEqual(agent.checkUaRule(c.rule), out, `agent output: ${c.name}`);
    } else {
      assert.equal(mine, c.error, c.name);
      assert.equal(theirs, c.error, `agent: ${c.name}`);
      assert.throws(() => checkUaRule(c.rule), UaRuleError, c.name);
    }
  }
});

test('fixture: every rule set (and the agent agrees)', () => {
  assert.ok(F.sets.length >= 15);
  for (const c of F.sets) {
    const set = setOf(c);
    const mine = messageOf(() => checkUaRules(set));
    const theirs = messageOf(() => agent.checkUaRules(set));
    if (c.ok) {
      assert.equal(mine, null, c.name);
      assert.equal(theirs, null, `agent: ${c.name}`);
      const out = checkUaRules(set);
      if (c.expect) assert.deepEqual(out, c.expect, c.name);
      if (c.generate !== undefined) assert.equal(out.rules.length, c.generate, c.name);
      assert.deepEqual(agent.checkUaRules(set), out, `agent output: ${c.name}`);
    } else {
      assert.equal(mine, c.error, c.name);
      assert.equal(theirs, c.error, `agent: ${c.name}`);
    }
  }
});

test('limits, actions and the browser list are the agent\'s', () => {
  assert.equal(MAX_UA_RULES, agent.MAX_UA_RULES);
  assert.equal(UA_TEXT_MIN, agent.UA_TEXT_MIN);
  assert.equal(UA_TEXT_MAX, agent.UA_TEXT_MAX);
  assert.equal(UA_NOTE_MAX, agent.UA_NOTE_MAX);
  assert.deepEqual([...UA_ACTIONS], agent.UA_ACTIONS);
  assert.deepEqual([...BROWSER_UAS], agent.BROWSER_UAS);
  for (const t of ['Mozilla', 'chrome', 'SAFARI/', 'mobile', 'Gecko', '; ', 'x64']) {
    assert.equal(hitsBrowser(t), true, t);
    assert.equal(agent.hitsBrowser(t), true, t);
  }
  for (const t of ['sqlmap', 'GPTBot', 'curl/', 'HeadlessChrome', 'python-requests']) {
    assert.equal(hitsBrowser(t), false, t);
    assert.equal(agent.hitsBrowser(t), false, t);
  }
});

test('every message of both validators has a translation; unknown text passes unchanged', () => {
  const seen = new Set<string>();
  for (const c of [...F.rules, ...F.sets]) if (c.error) seen.add(c.error);
  for (const file of ['../lib/ua-rules.ts', '../../control/ua-rules.mjs']) {
    const src = readFileSync(new URL(file, import.meta.url), 'utf8');
    for (const m of src.matchAll(/\b(?:err|uaErr)\(\s*'((?:[^'\\]|\\.)+)'/g)) seen.add(m[1].replace(/\\'/g, "'"));
  }
  assert.ok(seen.size >= 12, `only ${seen.size} messages found`);
  assert.deepEqual([...seen].filter((m) => !knownUaMessage(m)), []);
  assert.equal(uaMessage('Text: 2–100 characters', en), 'The text needs 2–100 characters.');
  assert.equal(uaMessage('At most 200 rules', de), 'Höchstens 200 Regeln.');
  assert.notEqual(uaMessage('Duplicate rule', de), uaMessage('Duplicate rule', en));
  assert.equal(uaMessage('Something new', de), 'Something new');
  assert.equal(uaMessage(undefined, en), en('uar.err.setting'));
  assert.equal(uaMessage('x'.repeat(400), en).length, 300);
});

test('uaRuleProblem: null for a good rule, the message otherwise', () => {
  assert.equal(uaRuleProblem({ text: 'sqlmap', action: 'block' }), null);
  assert.equal(uaRuleProblem({ text: 'Chrome', action: 'block' }), 'This text is part of what common browsers send – it would block ordinary visitors');
  assert.equal(uaRuleProblem({ text: 's', action: 'block' }), 'Text: 2–100 characters');
});

test('suggestion groups: four groups, every entry is a valid rule, no text twice, all together fit', () => {
  assert.deepEqual(UA_PRESETS.map((p) => p.id), ['scanners', 'ai', 'seo', 'scripts']);
  assert.deepEqual(UA_PRESETS.filter((p) => p.warn).map((p) => p.id), ['scripts']);
  const all: { text: string; action: string; note: string }[] = [];
  for (const p of UA_PRESETS) {
    assert.ok(p.texts.length >= 6, p.id);
    assert.ok(en(p.labelKey) && de(p.labelKey), p.id);
    for (const text of p.texts) {
      assert.equal(uaRuleProblem({ text, action: p.action, note: PRESET_NOTE }), null, `${p.id}: ${text}`);
      assert.equal(messageOf(() => agent.checkUaRule({ text, action: p.action, note: PRESET_NOTE })), null, `agent ${p.id}: ${text}`);
      all.push({ text, action: p.action, note: PRESET_NOTE });
    }
  }
  // the whole list as one set: no duplicates in any case, within the limit
  assert.ok(all.length <= MAX_UA_RULES);
  assert.equal(checkUaRules({ blockEmpty: false, rules: all }).rules.length, all.length);
  for (const t of ['sqlmap', 'GPTBot', 'AhrefsBot', 'python-requests']) assert.ok(all.some((r) => r.text === t), t);
  assert.equal(presetById('ai')?.id, 'ai');
  assert.equal(presetById('nope'), null);
  assert.equal(presetById(undefined), null);
  const ai = presetById('ai')!;
  assert.deepEqual(presetMissing(ai, []), [...ai.texts]);
  assert.deepEqual(presetMissing(ai, [{ text: 'gptbot' }, { text: 'CCBOT' }]), ai.texts.filter((t) => t !== 'GPTBot' && t !== 'CCBot'));
  assert.deepEqual(presetMissing(ai, ai.texts.map((text) => ({ text }))), []);
});

const NOW = new Date('2026-11-16T10:20:30.456Z');
const CUR: UaRuleSet = { blockEmpty: false, rules: [{ text: 'sqlmap', action: 'block', note: 'preset', by: 'first@example.com', at: '2026-11-01T08:00:00Z' }] };

test('applyUaOp add: by and at are set here (never taken from the body), existing rules keep theirs', () => {
  const c = applyUaOp(CUR, { op: 'add', rule: { text: 'HeadlessChrome', action: 'check', note: '  seen today ', by: 'evil@example.com', at: '2000-01-01T00:00:00Z' } }, NOW, 'ops@example.com');
  assert.equal(c.kind, 'add');
  assert.deepEqual(c.kind === 'add' ? c.texts : null, ['HeadlessChrome']);
  assert.deepEqual(c.set, { blockEmpty: false, rules: [CUR.rules[0], { text: 'HeadlessChrome', action: 'check', note: 'seen today', by: 'ops@example.com', at: '2026-11-16T10:20:30Z' }] });
  // the agent accepts exactly this
  assert.deepEqual(agent.checkUaRules(c.set), c.set);
  // the current set is not changed in place
  assert.equal(CUR.rules.length, 1);
});

test('applyUaOp add: invalid, browser text and duplicates (any case) are refused with the rule message', () => {
  const bad = (rule: unknown) => messageOf(() => applyUaOp(CUR, { op: 'add', rule }, NOW, 'ops@example.com'));
  assert.equal(bad({ text: 'Mozilla', action: 'block' }), 'This text is part of what common browsers send – it would block ordinary visitors');
  assert.equal(bad({ text: 'SQLMAP', action: 'check' }), 'Duplicate rule');
  assert.equal(bad({ text: 'x', action: 'block' }), 'Text: 2–100 characters');
  assert.equal(bad({ text: 'nikto', action: 'drop' }), 'Unknown action');
  assert.equal(bad({ text: 'nikto', action: 'block', note: 5 }), 'Note: at most 200 characters');
  assert.equal(bad(null), 'Text: 2–100 characters');
  assert.equal(bad(' nikto'), 'Text: 2–100 characters');
  const full: UaRuleSet = { blockEmpty: false, rules: Array.from({ length: MAX_UA_RULES }, (_, i) => ({ text: `rule-${i}`, action: 'block' as const, note: '', by: null, at: null })) };
  assert.equal(messageOf(() => applyUaOp(full, { op: 'add', rule: { text: 'nikto', action: 'block' } }, NOW, 'ops@example.com')), 'At most 200 rules');
});

test('applyUaOp preset: only texts that are not rules yet are added; nothing new is refused', () => {
  const rules = ['SqlMap', 'nikto', 'nuclei'].map((text) => ({ text, action: 'block', note: PRESET_NOTE }));
  const c = applyUaOp(CUR, { op: 'preset', rules }, NOW, 'ops@example.com');
  assert.deepEqual(c.kind === 'add' ? c.texts : null, ['nikto', 'nuclei']);
  assert.deepEqual(c.set.rules.map((r) => [r.text, r.by, r.note]), [['sqlmap', 'first@example.com', 'preset'], ['nikto', 'ops@example.com', 'preset'], ['nuclei', 'ops@example.com', 'preset']]);
  assert.throws(() => applyUaOp(CUR, { op: 'preset', rules: [rules[0]] }, NOW, 'x@example.com'), (e: UaOpError) => e instanceof UaOpError && e.code === 'nothing');
  assert.throws(() => applyUaOp(CUR, { op: 'preset', rules: 'all' }, NOW, 'x@example.com'), (e: UaOpError) => e instanceof UaOpError && e.code === 'op');
  assert.throws(() => applyUaOp(CUR, { op: 'preset', rules: [{ text: 'Chrome', action: 'block' }] }, NOW, 'x@example.com'), UaRuleError);
});

test('applyUaOp remove: by text in any case; unknown text is "not found"; a rule today\'s checks would refuse can still go', () => {
  const two: UaRuleSet = { blockEmpty: true, rules: [...CUR.rules, { text: 'Chrome', action: 'block', note: '', by: null, at: null }] };
  const c = applyUaOp(two, { op: 'remove', text: 'CHROME' }, NOW, 'ops@example.com');
  assert.deepEqual(c.kind === 'remove' ? c.texts : null, ['Chrome']);
  assert.deepEqual(c.set, { blockEmpty: true, rules: CUR.rules });
  for (const text of ['nikto', '', 5, undefined, 'sqlma'])
    assert.throws(() => applyUaOp(CUR, { op: 'remove', text }, NOW, 'x@example.com'), (e: UaOpError) => e instanceof UaOpError && e.code === 'notFound', String(text));
});

test('applyUaOp blockEmpty: a boolean that changes the switch; unknown operations are refused', () => {
  const c = applyUaOp(CUR, { op: 'blockEmpty', value: true }, NOW, 'ops@example.com');
  assert.deepEqual(c, { kind: 'empty', value: true, set: { blockEmpty: true, rules: CUR.rules } });
  assert.throws(() => applyUaOp(CUR, { op: 'blockEmpty', value: false }, NOW, 'x@example.com'), (e: UaOpError) => e.code === 'nothing');
  for (const value of ['true', 1, null, undefined])
    assert.throws(() => applyUaOp(CUR, { op: 'blockEmpty', value }, NOW, 'x@example.com'), (e: UaOpError) => e.code === 'op', String(value));
  for (const op of ['replace', '', undefined, 5, '__proto__'])
    assert.throws(() => applyUaOp(CUR, { op }, NOW, 'x@example.com'), (e: UaOpError) => e instanceof UaOpError && e.code === 'op', String(op));
});

test('cleanUaRules: what the agent returned, malformed entries skipped; no rule set at all → null', () => {
  const raw = { blockEmpty: true, rules: [
    { text: 'sqlmap', action: 'block', note: 'preset', by: 'ops@example.com', at: '2026-11-16T09:30:00Z' },
    { text: 'Chrome', action: 'check' },             // would be refused today, but is in force: shown
    { text: 'nikto', action: 'drop' }, { text: 5, action: 'block' }, null, 'x', { text: 'bøt', action: 'block' },
    { text: 'zgrab', action: 'block', note: 7, by: '', at: 'yesterday' },
  ] };
  assert.deepEqual(cleanUaRules(raw), { blockEmpty: true, rules: [
    { text: 'sqlmap', action: 'block', note: 'preset', by: 'ops@example.com', at: '2026-11-16T09:30:00Z' },
    { text: 'Chrome', action: 'check', note: '', by: null, at: null },
    { text: 'zgrab', action: 'block', note: '', by: null, at: null },
  ] });
  assert.deepEqual(cleanUaRules({ rules: [] }), { blockEmpty: false, rules: [] });
  assert.deepEqual(cleanUaRules({ blockEmpty: 'yes', rules: [] }), { blockEmpty: false, rules: [] });
  for (const v of [null, undefined, [], 'x', {}, { rules: 'x' }, { error: 'unauthorized' }]) assert.equal(cleanUaRules(v), null, JSON.stringify(v));
});

test('uaPrefill: the product token in front, else the whole header cut to the longest rule text', () => {
  assert.equal(uaPrefill('sqlmap/1.8#stable'), 'sqlmap');
  assert.equal(uaPrefill('sqlmap/1.8.11#stable (https://sqlmap.org)'), 'sqlmap');
  assert.equal(uaPrefill('curl/8.11.1'), 'curl');
  assert.equal(uaPrefill('python-requests/2.32.3'), 'python-requests');
  assert.equal(uaPrefill('Go-http-client/1.1'), 'Go-http-client');
  assert.equal(uaPrefill('GPTBot'), 'GPTBot');
  // the token is what browsers send too: the whole header, for the person to shorten
  const bot = 'Mozilla/5.0 (compatible; GPTBot/1.2; +https://example.com/bot)';
  assert.equal(uaPrefill(bot), bot);
  const long = `Mozilla/5.0 (compatible; ${'x'.repeat(200)})`;
  assert.equal(uaPrefill(long), long.slice(0, 100));
  assert.equal(uaPrefill(long).length, 100);
  // a browser's own header: the cut text is still part of what browsers send – the dialog then says so
  assert.equal(uaRuleProblem({ text: uaPrefill(BROWSER_UAS[0]), action: 'block' }), 'This text is part of what common browsers send – it would block ordinary visitors');
  // every prefill is printable and has no space at the ends
  for (const ua of ['  spaced/1.0  ', 'x', 'a\tb\nc', 'bøt/1.0 (test)', `${'y'.repeat(99)} z`, '(weird) thing']) {
    const p = uaPrefill(ua);
    assert.match(p, /^[\x20-\x7e]*$/, ua);
    assert.equal(p, p.trim(), ua);
    assert.ok(p.length <= 100, ua);
  }
  assert.equal(uaPrefill('x'), 'x');   // too short for a rule: shown as it is, the dialog says why it cannot be saved
  for (const v of ['', undefined, null, 5, ['sqlmap'], 'x'.repeat(501)]) assert.equal(uaPrefill(v), '', String(v).slice(0, 20));
  assert.equal(cleanUaParam('a\u0000b‮c'), 'a b c');
});
