// The setup assistant: what a new installation starts with, that every other database stays as it was, the saved state,
// and the requests that switch features on (lib/setup-state.ts, lib/setup-steps.ts).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { SCHEMA } from '../lib/db.ts';
import { migrate } from '../lib/schema.ts';
import { loginCountryOn, saveLoginCountry } from '../lib/login-country.ts';
import { saveVulnCheck, vulnCheckOn, readState } from '../lib/vulns-store.ts';
import { softwareView } from '../lib/vulns-view.ts';
import { makeT } from '../lib/i18n/index.ts';
import { firstStart, readSetup, saveSetup } from '../lib/setup-state.ts';
import { savedMarks, savedSince } from '../lib/setup-unsaved.ts';
import { FEATURE, FEATURES, featureRequests, isSetupStep, SETUP_STEPS } from '../lib/setup-steps.ts';

const fresh = () => { const d = new DatabaseSync(':memory:'); d.exec(SCHEMA); migrate(d); return d; };
const person = (d: DatabaseSync, role = 1) => Number(d.prepare("INSERT INTO users(email, pw_hash, must_change, created_at, updated_at, role_id) VALUES (?, 'x', 0, 1, 1, ?)").run(`p${Math.random()}@example.com`, role).lastInsertRowid);
const lists = (d: DatabaseSync) => (d.prepare('SELECT enabled FROM threat_lists').all() as { enabled: number }[]).map((x) => x.enabled);
const settings = (d: DatabaseSync) => JSON.stringify(d.prepare('SELECT key, value FROM settings ORDER BY key').all());

test('a new installation: optional parts of the dashboard off, assistant open – once', () => {
  const d = fresh();
  assert.deepEqual(lists(d), [1], 'the schema itself is unchanged');
  assert.equal(firstStart(d), true);
  assert.deepEqual([loginCountryOn(d), vulnCheckOn(d), lists(d)], [false, false, [0]]);
  assert.deepEqual(readSetup(d), { state: 'open', step: 'language' });
  // the first account comes only with the next start (invalid ADMIN_EMAIL): what was switched on meanwhile stays
  d.exec('UPDATE threat_lists SET enabled = 1');
  assert.equal(firstStart(d), false);
  assert.deepEqual(lists(d), [1]);
});

test('a database with an account (update, restored backup) is left exactly as it is', () => {
  const d = fresh(); const a = person(d);
  const before = settings(d);
  assert.equal(firstStart(d), false);
  assert.equal(settings(d), before);
  assert.deepEqual([loginCountryOn(d), vulnCheckOn(d), lists(d), readSetup(d).state], [true, true, [1], null]);
  // … also when somebody opens the assistant there
  saveSetup(d, a, { step: 'sites', state: 'later' });
  assert.equal(settings(d), before);
});

test('the step is kept, "later" and "done" are saved, a finished assistant stays finished', () => {
  const d = fresh(); firstStart(d); const a = person(d), b = person(d, 2);
  saveSetup(d, a, { step: 'mail' }); assert.deepEqual(readSetup(d), { state: 'open', step: 'mail' });
  assert.throws(() => saveSetup(d, b, { state: 'done' }), /not_admin/);
  saveSetup(d, a, { state: 'later' }); assert.deepEqual(readSetup(d), { state: 'later', step: 'mail' });
  saveSetup(d, a, { step: 'finish', state: 'done' });
  saveSetup(d, a, { step: 'basics', state: 'later' }); assert.deepEqual(readSetup(d), { state: 'done', step: 'finish' });
  d.prepare("UPDATE settings SET value = 'nonsense' WHERE key LIKE 'setup:%'").run();
  assert.deepEqual(readSetup(d), { state: null, step: 'language' });
  assert.ok(SETUP_STEPS.every(isSetupStep)); assert.ok(!isSetupStep('x'));
});

test('switches: only an active admin, and "off" is said instead of "not compared yet"', () => {
  const d = fresh(); const a = person(d), b = person(d, 2), T = makeT('en');
  assert.throws(() => saveVulnCheck(d, b, false), /not_admin/);
  assert.equal(softwareView(undefined, readState(d), null, T, 1).state, 'pending');
  saveVulnCheck(d, a, false); assert.equal(vulnCheckOn(d), false);
  const v = softwareView(undefined, readState(d), null, T, 1, vulnCheckOn(d));
  assert.equal(v.state, 'off'); assert.equal(v.title, T.t('vuln.off'));
  saveVulnCheck(d, a, true); saveLoginCountry(d, a, true);
  assert.deepEqual([vulnCheckOn(d), loginCountryOn(d)], [true, true]);
});

test('the first account is created after the first start, with the language of setup.sh', () => {
  const src = fs.readFileSync(path.join(import.meta.dirname, '../lib/auth.ts'), 'utf8');
  const seed = src.slice(src.indexOf('export function seedAdmin()'), src.indexOf('// ── Sign-in'));
  assert.ok(seed.indexOf('if (n > 0) return;') < seed.indexOf('firstStart(db())') && seed.indexOf('firstStart(db())') < seed.indexOf('INSERT INTO users'));
  assert.match(seed, /isLocale\(lang\)/);
  // … and before anything runs in the background
  const inst = fs.readFileSync(path.join(import.meta.dirname, '../instrumentation.ts'), 'utf8');
  for (const s of ['startThreatLists()', 'startVulnCheck()']) assert.ok(inst.indexOf('startIngest()') < inst.indexOf(s), s);
});

test('requests for the chosen features: detection in one, only missing ban path groups, nothing that was not chosen', () => {
  const now = { groups: ['vcs', 'secrets'], wafHour: 3, torId: 7 };
  assert.deepEqual(featureRequests([], now), []);
  const all = featureRequests(FEATURES, now);
  assert.deepEqual(all.map((x) => x.req.url), ['/api/detect', '/api/ban-paths', '/api/ban-paths', '/api/login-country', '/api/threat', '/api/waf-auto', '/api/checks', '/api/checks']);
  assert.deepEqual([...new Set(all.flatMap((x) => x.keys))].sort(), [...FEATURES].sort());
  assert.deepEqual(all[0].req.body, { op: 'set', bots: { attack: true }, decoyPath: true, watch: true });
  assert.deepEqual(featureRequests(['decoy'], now)[0].req.body, { op: 'set', decoyPath: true });
  assert.deepEqual(featureRequests(['secrets', 'tor'], { ...now, groups: ['secrets'], torId: null }).map((x) => x.req.body), [{ op: 'preset', group: 'secrets' }]);
  assert.deepEqual(featureRequests(['waf'], now)[0].req.body, { enabled: true, hour: 3 });
  for (const k of FEATURES) assert.match(FEATURE[k].href, /^\/[a-z-]+(\?tab=[a-z]+)?(#[a-z-]+)?$/);
});

// just enough of an element for closest() and querySelectorAll()
class Node {
  up: Node | null; cls: string; kids: Node[] = [];
  constructor(cls: string, up: Node | null = null) { this.cls = cls; this.up = up; up?.kids.push(this); }
  closest(): Node | null { return /card|group|form/.test(this.cls) ? this : this.up?.closest() ?? null; }
  querySelectorAll(): Node[] { return this.kids.flatMap((k) => [...(k.cls === 'success' ? [k] : []), ...k.querySelectorAll()]); }
}
test('leaving a step: "saved" counts for its own form only, and not for what is typed afterwards', () => {
  const card = new Node('card'), main = new Node('field', card), group = new Node('group', card), token = new Node('field', group);
  const other = new Node('card'), address = new Node('field', other);
  const old = new WeakSet<object>();
  const open = (x: Node) => !savedSince(x, old);
  assert.deepEqual([main, token, address].map(open), [true, true, true]);
  const saved = new Node('success', group);
  assert.deepEqual([main, token, address].map(open), [true, false, true]);
  new Node('success', card);
  assert.deepEqual([main, token, address].map(open), [false, false, true]);
  for (const m of savedMarks(token)) old.add(m); // typed again, the message still stands there
  assert.deepEqual([main, token, address].map(open), [false, true, true]);
  assert.ok(old.has(saved));
});
