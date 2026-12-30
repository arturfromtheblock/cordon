// Notification settings API: the logic of the routes (lib/notify/api.ts) with injected password check, audit and delivery,
// the recent list (lib/notify/recent.ts), and the structure of the route files (session, admin, demo, origin via apiUser).
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { randomBytes } from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'notify-routes-'));
process.env.DATA_DIR = dir;
process.env.MONITOR_SECRET = randomBytes(32).toString('base64');
let d: DatabaseSync;
let api: typeof import('../lib/notify/api.ts');
let recent: typeof import('../lib/notify/recent.ts');
let cfg: typeof import('../lib/notify/config.ts');
let makeT: typeof import('../lib/i18n/index.ts').makeT;
let admin: { id: number; email: string };
const en = () => makeT('en').t;
const de = () => makeT('de').t;

before(async () => {
  d = (await import('../lib/db.ts')).db();
  api = await import('../lib/notify/api.ts');
  recent = await import('../lib/notify/recent.ts');
  cfg = await import('../lib/notify/config.ts');
  makeT = (await import('../lib/i18n/index.ts')).makeT;
  const { ROLE_ADMIN } = await import('../lib/schema.ts');
  const now = Date.now();
  const id = Number(d.prepare('INSERT INTO users(email, pw_hash, must_change, created_at, updated_at, role_id) VALUES (?,?,0,?,?,?)')
    .run('admin@example.com', 'x', now, now, ROLE_ADMIN).lastInsertRowid);
  admin = { id, email: 'admin@example.com' };
});
after(() => { try { d.close(); } catch { /* closed */ } fs.rmSync(dir, { recursive: true, force: true }); });

type Entry = { actor: string; action: string; target: string | null; ok: boolean; detail: string | null | undefined };
let log: Entry[] = [];
const deps = (over: Record<string, unknown> = {}) => ({
  d, t: en(), now: 1_700_000_000_000, secretOk: true, passwordOk: (p: unknown) => p === 'right',
  audit: (actor: string, action: string, target: string | null, _r: string | null, ok: boolean, detail?: string | null) => { log.push({ actor, action, target, ok, detail }); },
  ...over,
});
const hook = (extra: object = {}, name = 'Hook') => ({ kind: 'webhook', name, enabled: true, lang: 'en', events: ['target_down'], quiet: null,
  webhook: { url: 'https://hooks.example.com/x', headerName: 'X-Token', ...extra } });
const mail = (name = 'Mail') => ({ kind: 'email', name, enabled: true, lang: 'de', events: ['target_down'], quiet: null, email: { to: ['a@example.com'] } });
const json = async (r: Response) => (await r.json()) as Record<string, unknown>;
const reset = () => { log = []; d.exec('DELETE FROM notifications'); d.exec("DELETE FROM settings WHERE key LIKE 'notify_%'"); };

test('GET: an admin gets channels, thresholds, limits, recent and secretOk', () => {
  reset();
  const r = api.getNotifications(d, true, true) as Record<string, unknown>;
  assert.deepEqual(Object.keys(r).sort(), ['channels', 'limits', 'recent', 'secretOk', 'thresholds']);
  assert.equal(r.secretOk, true);
  assert.deepEqual(r.thresholds, cfg.DEFAULT_THRESHOLDS);
});

test('GET: a person without admin gets the recent list only', () => {
  reset();
  assert.deepEqual(Object.keys(api.getNotifications(d, false, true)), ['recent']);
});

test('POST: a wrong password is refused with 403, stores nothing and is audited without the password', async () => {
  reset();
  const r = await api.saveNotifications({ password: 'wrong', channels: [mail()] }, admin, deps());
  assert.equal(r.status, 403);
  assert.deepEqual(cfg.readConfig((k) => (d.prepare('SELECT value FROM settings WHERE key = ?').get(k) as { value: string } | undefined)?.value ?? null).channels, []);
  assert.equal(log.length, 1);
  assert.deepEqual([log[0].action, log[0].ok, log[0].detail], ['Notifications changed', false, 'password']);
  assert.ok(!JSON.stringify(log).includes('wrong'));
});

test('POST: saves, audits names and thresholds only, and a posted secret never shows up again', async () => {
  reset();
  const r = await api.saveNotifications({ password: 'right', channels: [hook({ secret: 'TOPSECRET-VALUE' }, 'Pager')], thresholds: { certDays: 30 } }, admin, deps());
  assert.equal(r.status, 200);
  const out = await json(r);
  assert.equal(out.ok, true);
  assert.ok(!JSON.stringify(out).includes('TOPSECRET-VALUE'));
  const channels = out.channels as { webhook: { hasSecret: boolean } }[];
  assert.equal(channels[0].webhook.hasSecret, true);
  assert.deepEqual([log[0].action, log[0].ok, log[0].target], ['Notifications changed', true, null]);
  assert.match(log[0].detail ?? '', /Pager/);
  assert.match(log[0].detail ?? '', /certDays/);
  assert.ok(!(log[0].detail ?? '').includes('hooks.example.com') && !(log[0].detail ?? '').includes('TOPSECRET'));
  const later = JSON.stringify(api.getNotifications(d, true, true));
  assert.ok(!later.includes('TOPSECRET-VALUE'));
  assert.ok(!later.includes('secret_enc'));
  assert.ok(!(d.prepare("SELECT value FROM settings WHERE key = 'notify_channels'").get() as { value: string }).value.includes('TOPSECRET'));
});

test('POST: audit detail names added, removed and changed channels', async () => {
  reset();
  const first = await json(await api.saveNotifications({ password: 'right', channels: [mail('A'), mail('B')] }, admin, deps()));
  const [a] = first.channels as { id: string }[];
  log = [];
  await api.saveNotifications({ password: 'right', channels: [{ ...mail('A2'), id: a.id }, mail('C')] }, admin, deps());
  const detail = log[0].detail ?? '';
  assert.match(detail, /added: C/);
  assert.match(detail, /removed: B/);
  assert.match(detail, /changed: A2/);
});

test('POST: the audit detail says a stored secret was removed by a destination change (name only, never the value)', async () => {
  reset();
  const first = await json(await api.saveNotifications({ password: 'right', channels: [hook({ secret: 'KEEP-OUT-123' }, 'Pager')] }, admin, deps()));
  const [h] = first.channels as { id: string }[];
  log = [];
  await api.saveNotifications({ password: 'right', channels: [{ ...hook({ url: 'https://new.example.com/x' }, 'Pager'), id: h.id }] }, admin, deps());
  const detail = log[0].detail ?? '';
  assert.match(detail, /secret removed: Pager/);
  assert.ok(!detail.includes('KEEP-OUT') && !detail.includes('example.com'), detail);
});

test('POST: invalid input answers 400 in the asker language and audits the refusal', async () => {
  reset();
  const r = await api.saveNotifications({ password: 'right', thresholds: { certDays: 99 } }, admin, deps({ t: de() }));
  assert.equal(r.status, 400);
  assert.match(String((await json(r)).error), /certDays/);
  assert.deepEqual([log[0].ok, log[0].detail], [false, 'error']);
});

test('POST: without MONITOR_SECRET saving is allowed only when no secret is stored', async () => {
  reset();
  const noKey = deps({ secretOk: false });
  const refused = await api.saveNotifications({ password: 'right', channels: [hook({ secret: 'x' })] }, admin, noKey);
  assert.equal(refused.status, 409);
  assert.equal(String((await json(refused)).error), en()('err.api.noSecret'));
  const ok = await api.saveNotifications({ password: 'right', channels: [mail()] }, admin, noKey);
  assert.equal(ok.status, 200);
});

test('POST: a person who is no longer an active admin cannot save', async () => {
  reset();
  const r = await api.saveNotifications({ password: 'right', channels: [mail()] }, { id: 999999, email: 'gone@example.com' }, deps());
  assert.ok(r.status >= 400);
});

test('test route: unknown channelId answers 404 and sends nothing', async () => {
  reset();
  let sent = 0;
  const r = await api.testNotification({ password: 'right', channelId: 'nope' }, admin, deps({ deliver: async () => { sent++; return { ok: true }; } }));
  assert.equal(r.status, 404);
  assert.equal(sent, 0);
});

test('test route: wrong password is refused and audited, nothing is sent', async () => {
  reset();
  let sent = 0;
  const r = await api.testNotification({ password: 'wrong', channelId: 'x' }, admin, deps({ deliver: async () => { sent++; return { ok: true }; } }));
  assert.equal(r.status, 403);
  assert.equal(sent, 0);
  assert.deepEqual([log[0].action, log[0].ok, log[0].detail], ['Test notification sent', false, 'password']);
});

test('test route: sends in the channel language, records a test row, audits the channel name', async () => {
  reset();
  const saved = await json(await api.saveNotifications({ password: 'right', channels: [mail('Ops mail')] }, admin, deps()));
  const id = (saved.channels as { id: string }[])[0].id;
  log = [];
  let got: { subject: string } | null = null;
  const r = await api.testNotification({ password: 'right', channelId: id }, admin, deps({ deliver: async (_c: unknown, _s: unknown, m: { subject: string }) => { got = m; return { ok: true }; } }));
  assert.deepEqual(await json(r), { ok: true });
  assert.equal(got!.subject, makeT('de').t('notify.test.subject'));
  assert.deepEqual([log[0].action, log[0].target, log[0].ok], ['Test notification sent', 'Ops mail', true]);
  const row = d.prepare('SELECT event, channel_name, result, error FROM notifications').get() as Record<string, unknown>;
  assert.deepEqual({ ...row }, { event: 'test', channel_name: 'Ops mail', result: 'sent', error: null });
});

test('test route: a failure gives the category text, no host or secret, and is rate-limited per channel', async () => {
  reset();
  const saved = await json(await api.saveNotifications({ password: 'right', channels: [hook({ secret: 'SEKRET' }, 'Hook')] }, admin, deps()));
  const id = (saved.channels as { id: string }[])[0].id;
  log = [];
  const fail = deps({ deliver: async () => ({ ok: false, category: 'tls' }) });
  const r = await api.testNotification({ password: 'right', channelId: id }, admin, fail);
  const out = await json(r);
  assert.equal(out.ok, false);
  assert.equal(out.error, en()('err.notify.test.tls'));
  assert.deepEqual([log[0].ok, log[0].detail, log[0].target], [false, 'tls', 'Hook']);
  assert.ok(!JSON.stringify([out, log]).includes('hooks.example.com') && !JSON.stringify([out, log]).includes('SEKRET'));
  assert.deepEqual({ ...(d.prepare('SELECT result, error FROM notifications').get() as object) }, { result: 'failed', error: 'tls' });
  const again = await api.testNotification({ password: 'right', channelId: id }, admin, deps({ ...fail, now: 1_700_000_000_000 + 5000 }));
  assert.equal(again.status, 429);
  const later = await api.testNotification({ password: 'right', channelId: id }, admin, deps({ ...fail, now: 1_700_000_000_000 + 11000 }));
  assert.equal(later.status, 200);
});

test('test route: a channel with a stored secret is not tested without MONITOR_SECRET', async () => {
  reset();
  const saved = await json(await api.saveNotifications({ password: 'right', channels: [hook({ secret: 'x' }, 'S')] }, admin, deps()));
  const id = (saved.channels as { id: string }[])[0].id;
  const r = await api.testNotification({ password: 'right', channelId: id }, admin, deps({ secretOk: false, now: 1_800_000_000_000 }));
  assert.equal(r.status, 409);
});

test('recent: newest first, at most 200, no payload, folded rows are shown as digested', () => {
  reset();
  const ins = d.prepare("INSERT INTO notifications(ts, event, subject, channel_id, channel_name, kind, recovered, attempts, next_try, result, error, payload) VALUES (?,?,?,?,?,?,0,1,NULL,?,?,'SECRET-PAYLOAD')");
  for (let i = 0; i < 205; i++) ins.run(1000 + i, 'target_down', 'site', 'c1', 'Ops', 'email', 'sent', null);
  ins.run(5000, 'target_down', 'site', 'c1', 'Ops', 'email', 'sent', 'digest');
  ins.run(5001, 'digest', null, 'c1', 'Ops', 'email', 'sent', null);
  const rows = recent.recentNotifications(d) as unknown as Record<string, unknown>[];
  assert.equal(rows.length, 200);
  assert.equal(rows[0].event, 'digest');
  assert.equal(rows[0].status, 'sent');
  assert.equal(rows[1].status, 'digested');
  assert.equal(rows[1].error, null);
  assert.equal(rows[2].status, 'sent');
  assert.ok(rows.every((r) => !('payload' in r)));
  assert.ok(!JSON.stringify(rows).includes('SECRET-PAYLOAD'));
});

// structure of the route files (they import next/headers and the @/ alias, so node --test cannot load them)
const API = path.join(import.meta.dirname, '..', 'app', 'api', 'settings', 'notifications');
const src = (f: string) => fs.readFileSync(path.join(API, f), 'utf8').replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:'"`\\])\/\/.*$/gm, '$1');

test('GET route: a session is enough (read), admin decides the content', () => {
  const s = src('route.ts');
  assert.match(s, /export async function GET[\s\S]*apiUser\(\{ need: null, read: true \}\)/);
  assert.match(s, /can\(u\.perms, 'admin'\)/);
});

test('POST routes: admin, re-check after the body (which also refuses in demo mode), then the logic', () => {
  for (const [f, call] of [['route.ts', 'saveNotifications'], ['test/route.ts', 'testNotification']] as const) {
    const s = src(f);
    const post = s.slice(s.search(/export async function POST/));
    assert.match(post, /apiUser\(\{ need: 'admin' \}\)/, f);
    assert.match(post, new RegExp(`await body\\(req\\)[\\s\\S]*stillAllowed\\(u, \\{ need: 'admin' \\}\\)[\\s\\S]*${call}\\(`), f);
    assert.ok(!/demoOk/.test(post), f);
  }
});

test('demo mode refuses the re-check that both POST routes call', async () => {
  const { demoRefuses } = await import('../lib/demo-flag.ts');
  assert.equal(demoRefuses({ need: 'admin' } as never, { DEMO_MODE: '1' }), true);
  assert.equal(demoRefuses({ need: 'admin' } as never, {}), false);
});

test('header hint: decided on the server for admins only, links to Settings › Notifications, no channel names', () => {
  const s = fs.readFileSync(path.join(import.meta.dirname, '..', 'app', '(dash)', 'layout.tsx'), 'utf8');
  assert.match(s, /const notifyFailing = user\.perms\.has\('admin'\) && notifyHint\(\);/);
  const chip = /\{notifyFailing \? <Link href="\/settings\?tab=notifications" className="update-hint"[^\n]*\n/.exec(s)?.[0] ?? '';
  assert.ok(chip, 'the chip uses the update chip class');
  assert.ok(!/name/.test(chip.replace(/className/g, '')), chip);
  assert.match(s, /deliveryFailing\(db\(\), readConfig\(setting\)\.channels\.filter\(\(c\) => c\.enabled\)/);
});
