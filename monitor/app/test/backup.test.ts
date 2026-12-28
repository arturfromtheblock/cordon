// Encrypted backup, dashboard side: what the agent's answer turns into (lib/backup.ts), the overdue rule
// (lib/notify/rules.ts), its messages, and schema step 12. Dummy data only.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { BACKUP_KEEP, BACKUP_OVERDUE_DAYS, backupView, parseBackup, setupAnswer, targetProblem, type BackupStatus } from '../lib/backup.ts';
import { makeT } from '../lib/i18n/index.ts';
import { SCHEMA } from '../lib/db.ts';
import { migrate, SCHEMA_VERSION } from '../lib/schema.ts';
import { backupFinding } from '../lib/notify/rules.ts';
import { applyFindings } from '../lib/notify/state.ts';
import { EVENTS } from '../lib/notify/config.ts';
import { demoAgent } from '../lib/demo-agent.ts';

const NOW = Date.UTC(2026, 10, 12, 12, 0, 0);
const H = 3600000, DAY = 24 * H;
const iso = (ms: number) => new Date(ms).toISOString();
const KEY = `age1${'q'.repeat(58)}`;
const IDENTITY = `AGE-SECRET-KEY-1${'Q'.repeat(58)}`;
const FILE = 'cordon-20261112-020003.age';
const base = { configured: true, recipient: KEY, target: '', since: iso(NOW - 30 * DAY), defaultTarget: '/srv/cordon/data/backups',
  ok: { at: iso(NOW - 10 * H), file: FILE, size: 3 * 1024 * 1024 }, failed: null, running: false, log: 'line\n' };
const st = (over: Record<string, unknown> = {}) => parseBackup({ ...base, ...over }) as BackupStatus;

test('parseBackup keeps well-formed values only', () => {
  assert.equal(parseBackup(null), null);
  assert.equal(parseBackup('x'), null);
  assert.equal(parseBackup({ error: 'not found' }), null, 'an older agent without backups');
  const s = st({ ok: { at: 'never', file: '../x', size: -1 }, failed: { at: iso(NOW), code: '<b>' }, log: 5, target: 7 });
  assert.equal(s.ok, null);
  assert.deepEqual(s.failed, { at: NOW, code: 'other' });
  assert.equal(s.log, '');
  assert.equal(s.target, '');
  assert.equal(st().ok?.at, NOW - 10 * H);
  // a private key is never part of the state, whatever the agent sends
  assert.ok(!JSON.stringify(parseBackup({ ...base, identity: IDENTITY })).includes('AGE-SECRET'));
});

test('targetProblem: empty = default folder; absolute paths outside the system folders', () => {
  for (const ok of ['', '/srv/backup', '/volume1/Cordon Backup', '/mnt/usb/Sicherung für zu Hause', '/srv/backup/']) assert.equal(targetProblem(ok), false, ok);
  for (const bad of ['srv', '/', '//', '/etc', '/etc/x', '/a/../b', '/a//b', '/a"b', "/a'b", '/a,b', '/a\nb', '/usr/local', `/${'x'.repeat(300)}`, 5, null]) assert.equal(targetProblem(bad), true, String(bad));
});

test('setupAnswer: the pair, or null when the agent sent anything else', () => {
  assert.deepEqual(setupAnswer({ recipient: KEY, identity: IDENTITY, more: 1 }), { recipient: KEY, identity: IDENTITY });
  for (const bad of [null, {}, { recipient: KEY }, { recipient: 'age1x', identity: IDENTITY }, { recipient: KEY, identity: 'x' }]) assert.equal(setupAnswer(bad), null);
});

test('waiting for the approval on the server: a first key, a new key, only another folder', () => {
  const T = makeT('en'), other = `age1${'z'.repeat(58)}`;
  const view = (o: object) => backupView(parseBackup({ configured: true, recipient: KEY, target: '/srv/a', since: null, defaultTarget: '/srv/cordon/data/backups', ok: null, failed: null, running: false, log: '', ...o }), T, NOW);
  assert.equal(view({}).waiting, null);
  assert.deepEqual(view({ configured: false, recipient: null, target: '', pending: { recipient: KEY, target: '' } }).waiting, { key: KEY, folder: '/srv/cordon/data/backups', newKey: true });
  assert.equal(view({ configured: false, recipient: null, pending: { recipient: KEY, target: '' } }).line, 'waiting for approval');
  assert.deepEqual(view({ pending: { recipient: other, target: '/srv/a' } }).waiting, { key: other, folder: '/srv/a', newKey: true });
  assert.equal(view({ pending: { recipient: KEY, target: '/srv/b' } }).waiting!.newKey, false);
  assert.equal(view({ pending: { recipient: IDENTITY, target: '' } }).waiting, null);
});

test('view: not set up, fine, running, failed after a good one, failed without any, overdue', () => {
  const T = makeT('en');
  const off = backupView(st({ configured: false, recipient: null, since: null, ok: null }), T, NOW);
  assert.equal(off.configured, false); assert.equal(off.tone, 'neutral'); assert.equal(off.last, null); assert.equal(off.key, null);
  const good = backupView(st(), T, NOW);
  assert.equal(good.tone, 'ok'); assert.equal(good.error, null); assert.equal(good.overdue, false);
  assert.equal(good.last?.file, FILE); assert.match(good.last!.size, /3/);
  assert.equal(good.folder, '/srv/cordon/data/backups'); assert.equal(good.ownFolder, false);
  assert.ok(good.key!.length < 24 && good.key!.startsWith('age1'), 'shortened key');
  const own = backupView(st({ target: '/srv/hyper' }), T, NOW);
  assert.equal(own.folder, '/srv/hyper'); assert.equal(own.ownFolder, true);
  assert.equal(backupView(st({ running: true }), T, NOW).running, true);
  const failed = backupView(st({ failed: { at: iso(NOW - H), code: 'missing' } }), T, NOW);
  assert.equal(failed.tone, 'bad'); assert.match(failed.error!, /folder/i);
  // a failure that a later good backup made obsolete is not shown
  assert.equal(backupView(st({ failed: { at: iso(NOW - 11 * H), code: 'missing' } }), T, NOW).error, null);
  const never = backupView(st({ ok: null, since: iso(NOW - H) }), T, NOW);
  assert.equal(never.last, null); assert.equal(never.tone, 'warn'); assert.equal(never.overdue, false);
  const old = backupView(st({ ok: { ...base.ok, at: iso(NOW - 3 * DAY) } }), T, NOW);
  assert.equal(old.overdue, true); assert.equal(old.tone, 'bad');
});

test('the number of kept files on the page is the one backup.sh uses', () => {
  const src = fs.readFileSync(path.join(import.meta.dirname, '..', '..', '..', 'backup.sh'), 'utf8');
  assert.match(src, new RegExp(`^KEEP=${BACKUP_KEEP}\\b`, 'm'));
});

test('every failure code has a text in both languages', () => {
  const src = fs.readFileSync(path.join(import.meta.dirname, '..', '..', 'control', 'backup.mjs'), 'utf8');
  const codes = [...src.match(/FAIL_CODES = \[([^\]]+)\]/)![1].matchAll(/'([a-z]+)'/g)].map((m) => m[1]);
  assert.ok(codes.length >= 12);
  for (const loc of ['en', 'de'] as const) {
    const texts = codes.map((code) => backupView(st({ ok: null, failed: { at: iso(NOW - H), code } }), makeT(loc), NOW).error!);
    for (const x of texts) assert.ok(x && !/bak\./.test(x), x);
    assert.equal(new Set(texts).size, texts.length, 'each code has its own text');
  }
});

test('backup_overdue: active after two days without a good backup, inactive when recent, silent when not set up', () => {
  assert.deepEqual(backupFinding(null, NOW), []);
  assert.deepEqual(backupFinding(st({ configured: false }), NOW), []);
  assert.equal(backupFinding(st(), NOW)[0].active, false);
  const late = backupFinding(st({ ok: { ...base.ok, at: iso(NOW - BACKUP_OVERDUE_DAYS * DAY - H) } }), NOW)[0];
  assert.equal(late.event, 'backup_overdue'); assert.equal(late.active, true); assert.equal(late.subject, null);
  // never a good one: counted from the setup
  assert.deepEqual(backupFinding(st({ ok: null, since: iso(NOW - DAY) }), NOW), [], 'too early to judge');
  assert.equal(backupFinding(st({ ok: null, since: iso(NOW - 3 * DAY) }), NOW)[0].active, true);
  assert.deepEqual(backupFinding(st({ ok: null, since: null }), NOW), []);
  // a clock that ran ahead: a backup from the future is no proof of a recent one, and none of a missing one
  assert.deepEqual(backupFinding(st({ ok: { ...base.ok, at: iso(NOW + 3 * DAY) } }), NOW), []);
});

test('backup_overdue is announced once and once more when a backup worked again', () => {
  const d = new DatabaseSync(':memory:'); d.exec(SCHEMA); migrate(d);
  const late = backupFinding(st({ ok: { ...base.ok, at: iso(NOW - 3 * DAY) } }), NOW);
  assert.deepEqual(applyFindings(d, late, NOW).map((x) => x.kind), ['raised']);
  assert.deepEqual(applyFindings(d, late, NOW + H), []);
  assert.deepEqual(applyFindings(d, backupFinding(st({ ok: { ...base.ok, at: iso(NOW + H) } }), NOW + 2 * H), NOW + 2 * H).map((x) => x.kind), ['recovered']);
  assert.ok((EVENTS as readonly string[]).includes('backup_overdue'));
});

test('step 12: channels that hear about stopped services also hear about missing backups', () => {
  const d = new DatabaseSync(':memory:'); d.exec(SCHEMA); migrate(d);
  const back = (value: string) => {
    d.prepare("INSERT INTO settings(key, value) VALUES ('notify_channels', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value").run(value);
    d.exec('PRAGMA user_version = 11');
    assert.equal(migrate(d), SCHEMA_VERSION);
    return (d.prepare("SELECT value FROM settings WHERE key = 'notify_channels'").get() as { value: string }).value;
  };
  const out = JSON.parse(back(JSON.stringify([
    { id: 'a', name: 'A', events: ['service_down', 'target_down'], sealed: 'keep' }, { id: 'b', events: ['attack_spike'] },
    { id: 'c', events: ['service_down', 'backup_overdue'] }, { id: 'd' }, null])));
  // later steps add their own events
  for (const c of [out[0], out[2]]) c.events = c.events.filter((e: string) => !['app_vulnerability', 'waf_update_failed', 'tripwire_hit', 'login_new_country', 'forward_failed'].includes(e));
  assert.deepEqual(out[0], { id: 'a', name: 'A', events: ['service_down', 'target_down', 'backup_overdue'], sealed: 'keep' });
  assert.deepEqual(out[1].events, ['attack_spike']);
  assert.deepEqual(out[2].events, ['service_down', 'backup_overdue']);
  assert.deepEqual(out[3], { id: 'd' }); assert.equal(out[4], null);
  assert.equal(back('not json'), 'not json', 'damaged settings stay as they are');
});

test('demo: a set-up backup, nothing can be changed', () => {
  const v = backupView(parseBackup(demoAgent('GET', '/backup', NOW).data), makeT('de'), NOW);
  assert.equal(v.configured, true); assert.equal(v.tone, 'ok'); assert.ok(v.last);
  assert.equal(demoAgent('POST', '/backup/setup', NOW).ok, false);
});

test('route: password for every change, the private key only in the answer and never in the log', () => {
  const src = fs.readFileSync(path.join(import.meta.dirname, '..', 'app', 'api', 'backup', 'route.ts'), 'utf8');
  assert.match(src, /no-store/);
  for (const line of src.split('\n').filter((l) => /audit\(|console\./.test(l))) assert.doesNotMatch(line, /identity|recipient|r\.data|pair/, line);
});
