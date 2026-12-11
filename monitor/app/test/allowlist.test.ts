import { enText } from '../lib/messages.ts';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  AllowlistError, AllowlistNotFound, ALLOW_AUDIT_LABEL, allowTarget, applyAllowOp, cleanEntries, COMPLETE, MAX_ENTRIES, flagsOf, isAllowable, isExpired, nestingProblem, normalizeCidr, prefillIp, validateEntry, validateList,
  type AllowEntry,
} from '../lib/allowlist.ts';

const NOW = new Date('2026-10-27T12:00:00.000Z');
const input = (o: Record<string, unknown> = {}) => ({ cidr: '1.2.3.4', expiresIn: '1d', f2b: true, rate: false, bans: false, geo: false, waf: 'on', ...o });
const entry = (cidr: string, o: Partial<AllowEntry> = {}): AllowEntry => ({
  cidr, note: '', created: NOW.toISOString(), createdBy: 'a@example.com', expires: null, f2b: true, rate: false, bans: false, geo: false, waf: 'on', ...o,
});

const nestingText = (m: ReturnType<typeof nestingProblem>) => (m ? enText(m) : '');
test('normalizeCidr: host bits cleared, single IPs get /32 or /128, IPv6 canonical', () => {
  assert.equal(normalizeCidr('1.2.3.4'), '1.2.3.4/32');
  assert.equal(normalizeCidr('5.6.7.8/16'), '5.6.0.0/16');
  assert.equal(normalizeCidr('2A00:1450:4001:0::/48'), '2a00:1450:4001::/48');
  assert.equal(normalizeCidr(' 2a00:1450:4001::1 '), '2a00:1450:4001::1/128');
});

test('normalizeCidr: too broad, private, reserved, documentation, mapped, zone and junk are rejected', () => {
  for (const bad of ['1.2.0.0/15', '2a00::/47', '0.0.0.0/0', '10.1.2.3', '192.168.0.0/16', '203.0.113.5', '192.0.2.1', '198.51.100.0/24',
    '2001:db8::1', '::ffff:1.2.3.4', '::FFFF:0102:0304', 'fe80::1%eth0', 'abc', '', '1.2.3.4/33', '1.2.3.4/8/8', '127.0.0.1', '100.64.0.1', '224.1.2.3', 'fd00::1'])
    assert.throws(() => normalizeCidr(bad), AllowlistError, bad);
  assert.throws(() => normalizeCidr(42 as unknown as string), AllowlistError);
});

test('validateEntry: expiry, note, flags', () => {
  const e = validateEntry(input({ expiresIn: '1d', note: ' scan ' }), NOW, 'a@example.com');
  assert.equal(e.cidr, '1.2.3.4/32');
  assert.equal(e.note, 'scan');
  assert.equal(e.created, NOW.toISOString());
  assert.equal(e.createdBy, 'a@example.com');
  assert.equal(e.expires, new Date(NOW.getTime() + 86400000).toISOString());
  assert.equal(validateEntry(input({ expiresIn: '1h' }), NOW, 'x').expires, new Date(NOW.getTime() + 3600000).toISOString());
  assert.equal(validateEntry(input({ expiresIn: '7d' }), NOW, 'x').expires, new Date(NOW.getTime() + 7 * 86400000).toISOString());
  assert.equal(validateEntry(input({ expiresIn: 'never' }), NOW, 'x').expires, null);
  assert.equal(validateEntry(input({ note: undefined }), NOW, 'x').note, '');
  assert.equal(validateEntry(input({ note: 'x'.repeat(100) }), NOW, 'x').note.length, 100);
  assert.throws(() => validateEntry(input({ note: 'x'.repeat(101) }), NOW, 'x'), AllowlistError);
  assert.throws(() => validateEntry(input({ note: 'a‮b' }), NOW, 'x'), AllowlistError);
  assert.throws(() => validateEntry(input({ note: 'a\nb' }), NOW, 'x'), AllowlistError);
  assert.throws(() => validateEntry(input({ f2b: false }), NOW, 'x'), /changes nothing/);
  assert.equal(validateEntry(input({ f2b: false, waf: 'detect' }), NOW, 'x').waf, 'detect');
  for (const bad of [null, [], 'x', input({ expiresIn: '2d' }), input({ waf: 'maybe' }), input({ f2b: 'yes' }), input({ cidr: 5 }), input({ note: 5 }), input({ cidr: '10.1.2.3' })])
    assert.throws(() => validateEntry(bad, NOW, 'x'), AllowlistError, JSON.stringify(bad));
  assert.throws(() => validateEntry(input(), NOW, ''), AllowlistError);
});

test('validateList: count, duplicates after normalisation, overlap allowed, stored values re-checked', () => {
  const many = Array.from({ length: MAX_ENTRIES + 1 }, (_, i) => entry(`5.${i}.0.0/16`));
  assert.throws(() => validateList(many), AllowlistError);
  assert.equal(validateList(many.slice(0, MAX_ENTRIES)).length, MAX_ENTRIES);
  assert.throws(() => validateList([entry('1.2.3.4/32'), entry('1.2.3.4/32')]), /Duplicate/);
  const nested = [entry('5.6.0.0/16'), entry('5.6.7.10/32', { geo: true })];
  assert.deepEqual(validateList(nested), nested);
  assert.throws(() => validateList([entry('1.2.3.4')]), AllowlistError, 'not normalised');
  assert.throws(() => validateList([entry('2A00:1450:4001::/48')]), AllowlistError);
  assert.throws(() => validateList([entry('10.1.2.3/32')]), AllowlistError);
  assert.throws(() => validateList([entry('1.2.3.4/32', { f2b: false })]), /changes nothing/);
  assert.throws(() => validateList([entry('1.2.3.4/32', { waf: 'x' as never })]), AllowlistError);
  assert.throws(() => validateList([entry('1.2.3.4/32', { note: 'x'.repeat(101) })]), AllowlistError);
  assert.throws(() => validateList([entry('1.2.3.4/32', { expires: 'soon' })]), AllowlistError);
  assert.throws(() => validateList([entry('1.2.3.4/32', { created: 'nope' })]), AllowlistError);
  assert.throws(() => validateList([entry('1.2.3.4/32', { expires: new Date(NOW.getTime() + 366 * 86400000).toISOString() })], NOW), AllowlistError);
  assert.equal(validateList([entry('1.2.3.4/32', { expires: new Date(NOW.getTime() + 365 * 86400000).toISOString() })], NOW).length, 1);
  assert.throws(() => validateList('x' as never), AllowlistError);
});

test('flagsOf and COMPLETE', () => {
  assert.equal(flagsOf({ ...entry('1.2.3.4/32'), ...COMPLETE }), 'frbg');
  assert.equal(flagsOf(entry('1.2.3.4/32', { f2b: true, geo: true })), 'fg');
  assert.equal(flagsOf(entry('1.2.3.4/32', { f2b: false, waf: 'off' })), '');
  assert.equal(COMPLETE.waf, 'off');
});

test('isExpired: inclusive at expires, never for null', () => {
  const at = new Date(NOW.getTime() + 1000);
  const e = entry('1.2.3.4/32', { expires: at.toISOString() });
  assert.equal(isExpired(e, at), true);
  assert.equal(isExpired(e, new Date(at.getTime() - 1)), false);
  assert.equal(isExpired(entry('1.2.3.4/32'), at), false);
});

test('parity with the agent: note characters, 6to4 and Teredo', () => {
  for (const c of ['\u00ad', '\u200b', '\u202e', '\u2028', '\u2029', '\ufeff', '\u0085', '\u061c'])
    assert.throws(() => validateEntry(input({ note: `a${c}b` }), NOW, 'x'), AllowlistError, c.charCodeAt(0).toString(16));
  assert.equal(validateEntry(input({ note: 'scanner – Müller 日本' }), NOW, 'x').note, 'scanner – Müller 日本');
  for (const bad of ['2002:0102:0304::/48', '2002::/16', '2001:0:4136:e378::/48', '2001::1'])
    assert.throws(() => normalizeCidr(bad), AllowlistError, bad);
  assert.equal(normalizeCidr('2a00:1450:4001::/48'), '2a00:1450:4001::/48');
});

test('validateList: expiry before creation, expiry beyond now + 365 days, unknown keys stripped', () => {
  const day = 86400000;
  assert.throws(() => validateList([entry('1.2.3.4/32', { expires: new Date(NOW.getTime() - 1000).toISOString() })], NOW), /before creation/);
  // created long ago, expiry 300 days after creation but more than 365 days from now
  const old = entry('1.2.3.4/32', { created: new Date(NOW.getTime() - 100 * day).toISOString(), expires: new Date(NOW.getTime() + 366 * day).toISOString() });
  assert.throws(() => validateList([old], NOW), /365/);
  const dirty = { ...entry('1.2.3.4/32'), extra: 'x', __proto__x: 1 } as AllowEntry;
  const clean = validateList([dirty], NOW);
  assert.deepEqual(Object.keys(clean[0]).sort(), ['bans', 'cidr', 'created', 'createdBy', 'expires', 'f2b', 'geo', 'note', 'rate', 'waf']);
  assert.throws(() => validateList([[] as never], NOW), AllowlistError);
});

test('applyAllowOp: add, update (same cidr replaces), remove, unknown, expired dropped', () => {
  const cur = [entry('5.6.0.0/16'), entry('1.2.3.4/32', { note: 'old' }), entry('5.6.7.10/32', { expires: new Date(NOW.getTime() - 1).toISOString(), created: new Date(NOW.getTime() - 5000).toISOString() })];
  const add = applyAllowOp(cur, { op: 'add', entry: input({ cidr: '2a00:1450:4001:0::/48' }) }, NOW, 'a@example.com');
  assert.equal(add.kind, 'added');
  assert.deepEqual(add.entries.map((e) => e.cidr), ['5.6.0.0/16', '1.2.3.4/32', '2a00:1450:4001::/48']);
  const upd = applyAllowOp(cur, { op: 'add', entry: input({ cidr: '1.2.3.4', note: 'new' }) }, NOW, 'a@example.com');
  assert.equal(upd.kind, 'updated');
  assert.deepEqual(upd.entries.map((e) => [e.cidr, e.note]), [['5.6.0.0/16', ''], ['1.2.3.4/32', 'new']]);
  const rem = applyAllowOp(cur, { op: 'remove', cidr: '1.2.3.4' }, NOW, 'a@example.com');
  assert.equal(rem.kind, 'removed');
  assert.equal(rem.entry.cidr, '1.2.3.4/32');
  assert.deepEqual(rem.entries.map((e) => e.cidr), ['5.6.0.0/16']);
  assert.throws(() => applyAllowOp(cur, { op: 'remove', cidr: '5.6.7.99' }, NOW, 'a'), AllowlistNotFound);
  assert.throws(() => applyAllowOp(cur, { op: 'remove', cidr: '5.6.7.10' }, NOW, 'a'), AllowlistNotFound); // already expired
  assert.throws(() => applyAllowOp(cur, { op: 'remove', cidr: 5 }, NOW, 'a'), AllowlistNotFound);
  assert.throws(() => applyAllowOp(cur, { op: 'nuke' }, NOW, 'a'), /Unknown operation/);
  assert.throws(() => applyAllowOp(cur, { op: 'add', entry: input({ cidr: '10.1.2.3' }) }, NOW, 'a'), AllowlistError);
  const full = Array.from({ length: MAX_ENTRIES }, (_, i) => entry(`5.${i}.0.0/16`));
  assert.throws(() => applyAllowOp(full, { op: 'add', entry: input() }, NOW, 'a'), /At most/);
  assert.equal(applyAllowOp(full, { op: 'add', entry: input({ cidr: '5.0.0.0/16' }) }, NOW, 'a').kind, 'updated');
});

test('audit text', () => {
  assert.deepEqual(ALLOW_AUDIT_LABEL, { added: 'Allowlist entry added', updated: 'Allowlist entry updated', removed: 'Allowlist entry removed' });
  const x = '2026-10-28T12:00:00.000Z';
  assert.equal(allowTarget(entry('1.2.3.4/32', { f2b: true, rate: true, expires: x })), `1.2.3.4/32 fr ${x}`);
  assert.equal(allowTarget(entry('5.6.0.0/16', { ...COMPLETE })), '5.6.0.0/16 frbg waf=off never');
  assert.equal(allowTarget(entry('5.6.0.0/16', { f2b: false, waf: 'detect' })), '5.6.0.0/16 - waf=detect never');
});

test('cleanEntries: drops malformed and expired rows, keeps good ones, null without a list', () => {
  const good = entry('1.2.3.4/32', { expires: new Date(NOW.getTime() + 1000).toISOString() });
  const gone = entry('5.6.0.0/16', { expires: new Date(NOW.getTime() - 1000).toISOString(), created: new Date(NOW.getTime() - 5000).toISOString() });
  const rows = [good, gone, null, 'x', [], { ...good, f2b: 'yes' }, { ...good, waf: 'maybe' }, { ...good, created: 'x' }, { ...good, expires: 5 }, { ...good, note: 1 }, { ...good, extra: 1 }];
  const out = cleanEntries({ entries: rows }, NOW)!;
  assert.deepEqual(out.map((e) => e.cidr), ['1.2.3.4/32', '1.2.3.4/32']);
  assert.equal('extra' in out[1], false);
  assert.equal(cleanEntries({}, NOW), null);
  assert.equal(cleanEntries(null, NOW), null);
  assert.equal(cleanEntries({ entries: 'x' }, NOW), null);
  assert.deepEqual(cleanEntries({ entries: [] }, NOW), []);
});

test('prefillIp: plain address only, bounded, no zone id', () => {
  for (const v of ['1.2.3.4', '2a00:1450:4001::5']) assert.equal(prefillIp(v), v);
  for (const v of [undefined, null, ['1.2.3.4'], '', ' 1.2.3.4', '1.2.3.4/32', 'fe80::1%eth0', 'x'.repeat(46), '1.2.3.4'.padEnd(46, '0'), 'abc'])
    assert.equal(prefillIp(v), '', String(v));
});

test('isAllowable: IP page link only for addresses the list accepts', () => {
  for (const v of ['1.2.3.4', '2a00:1450:4001::5']) assert.equal(isAllowable(v), true, v);
  for (const v of ['10.1.2.3', '192.168.1.1', '127.0.0.1', '100.64.0.1', '192.0.2.1', '2001:db8::1', '2002:102:304::1', 'fe80::1', '::ffff:1.2.3.4', 'x'])
    assert.equal(isAllowable(v), false, v);
});

test('nested entries: Fail2Ban and WAF cannot be stricter or different inside an allowlisted network (audit run 5)', () => {
  // nginx-only differences are fine: geo picks the longest prefix
  assert.equal(nestingProblem([entry('5.6.0.0/16', { rate: true, bans: true, geo: true }), entry('5.6.7.9/32', { rate: false })]), null);
  // more Fail2Ban skip inside is fine (union = what the inner entry asks for)
  assert.equal(nestingProblem([entry('5.6.0.0/16', { f2b: false, rate: true }), entry('5.6.7.9/32', { f2b: true })]), null);
  // the network skips Fail2Ban, the address inside wants it back -> refused (ignoreip would still cover it)
  assert.match(nestingText(nestingProblem([entry('5.6.0.0/16'), entry('5.6.7.9/32', { f2b: false, rate: true })])), /cannot turn Fail2Ban back on/);
  // any different WAF setting inside -> refused (both address files would match); order of the entries does not matter
  for (const [o, i] of [['off', 'on'], ['off', 'detect'], ['detect', 'off'], ['on', 'off']] as const) {
    const list = [entry('5.6.7.9/32', { waf: i }), entry('5.6.0.0/16', { waf: o })];
    assert.match(nestingText(nestingProblem(list)), /same ModSecurity setting/, `${o} around ${i}`);
    assert.throws(() => validateList(list), AllowlistError);
  }
  // IPv6 the same way; disjoint networks and the two IP versions never conflict
  assert.match(nestingText(nestingProblem([entry('2a00:1450:4001::/48', { waf: 'off' }), entry('2a00:1450:4001::5/128')])), /same ModSecurity/);
  assert.equal(nestingProblem([entry('5.6.0.0/16', { waf: 'off' }), entry('5.7.0.9/32')]), null);
  // applyAllowOp refuses the add that would create the conflict and leaves the list as it was
  const cur = [entry('5.6.0.0/16', { waf: 'off', f2b: true })];
  assert.throws(() => applyAllowOp(cur, { op: 'add', entry: input({ cidr: '5.6.7.9', waf: 'on' }) }, NOW, 'a@example.com'), AllowlistError);
  assert.equal(applyAllowOp(cur, { op: 'add', entry: input({ cidr: '5.6.7.9', waf: 'off', rate: true }) }, NOW, 'a@example.com').entries.length, 2);
});
