// Notification channels and thresholds: rules and storage (lib/notify/config.ts).
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { randomBytes } from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import { KeyedError } from '../lib/messages.ts';

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'notify-config-'));
process.env.DATA_DIR = dir;
process.env.MONITOR_SECRET = randomBytes(32).toString('base64');
let d: DatabaseSync;
let c: typeof import('../lib/notify/config.ts');
let admin: number;
before(async () => {
  d = (await import('../lib/db.ts')).db();
  c = await import('../lib/notify/config.ts');
  const { ROLE_ADMIN } = await import('../lib/schema.ts');
  const now = Date.now();
  admin = Number(d.prepare('INSERT INTO users(email, pw_hash, must_change, created_at, updated_at, role_id) VALUES (?,?,0,?,?,?)')
    .run('admin@example.com', 'x', now, now, ROLE_ADMIN).lastInsertRowid);
});
after(() => { try { d.close(); } catch { /* closed */ } fs.rmSync(dir, { recursive: true, force: true }); });

const get = (k: string) => (d.prepare('SELECT value FROM settings WHERE key = ?').get(k) as { value: string } | undefined)?.value ?? null;
const base = { name: 'Ops', enabled: true, lang: 'en', events: ['target_down'], quiet: null };
const mail = (to: string[] = ['a@example.com']) => ({ ...base, kind: 'email', email: { to } });
const hook = (extra: object = {}) => ({ ...base, kind: 'webhook', webhook: { url: 'https://hooks.example.com/x', headerName: 'X-Token', ...extra } });
const keyed = (key: string) => (e: unknown) => e instanceof KeyedError && e.key === key;

test('an eleventh channel is refused and nothing is stored', () => {
  const ten = Array.from({ length: 10 }, (_, i) => ({ ...mail(), name: `c${i}` }));
  assert.equal(c.saveConfig(d, admin, { channels: ten }).channels.length, 10);
  assert.throws(() => c.saveConfig(d, admin, { channels: [...ten, mail()] }), keyed('err.notify.tooMany'));
  assert.equal(c.readConfig(get).channels.length, 10);
  c.saveConfig(d, admin, { channels: [] });
});

test('e-mail channel: 1-10 valid recipients', () => {
  const eleven = Array.from({ length: 11 }, (_, i) => `u${i}@example.com`);
  assert.throws(() => c.checkChannel(mail(eleven)), keyed('err.notify.recipients'));
  assert.throws(() => c.checkChannel(mail([])), keyed('err.notify.recipients'));
  assert.throws(() => c.checkChannel(mail(['ok@example.com', 'not-an-address'])), keyed('err.notify.address'));
  assert.deepEqual(c.checkChannel(mail(eleven.slice(0, 10))).email?.to.length, 10);
});

test('quiet hours: 22:00-07:00 accepted, 24:00 refused', () => {
  assert.deepEqual(c.checkChannel({ ...mail(), quiet: { from: '22:00', to: '07:00' } }).quiet, { from: '22:00', to: '07:00' });
  for (const q of [{ from: '24:00', to: '07:00' }, { from: '22:00', to: '7:00' }, { from: '22:00', to: '22:00' }, 'x']) {
    assert.throws(() => c.checkChannel({ ...mail(), quiet: q }), keyed('err.notify.quiet'), JSON.stringify(q));
  }
});

test('a threshold outside its limits is refused and the stored value stays', () => {
  assert.equal(c.readConfig(get).thresholds.certDays, 14);
  c.saveConfig(d, admin, { thresholds: { certDays: 30 } });
  assert.equal(c.readConfig(get).thresholds.certDays, 30);
  assert.throws(() => c.saveConfig(d, admin, { thresholds: { certDays: 61, targetFails: 5 } }), keyed('err.notify.threshold'));
  assert.throws(() => c.saveConfig(d, admin, { thresholds: { loginFails: 2 } }), keyed('err.notify.threshold'));
  assert.throws(() => c.saveConfig(d, admin, { thresholds: { newBans: 2.5 } }), keyed('err.notify.threshold'));
  const t = c.readConfig(get).thresholds;
  assert.equal(t.certDays, 30);
  assert.equal(t.targetFails, c.DEFAULT_THRESHOLDS.targetFails, 'a refused save changes nothing, not even the valid fields');
  for (const [k, { min, max }] of Object.entries(c.THRESHOLD_LIMITS)) {
    c.saveConfig(d, admin, { thresholds: { [k]: min } });
    c.saveConfig(d, admin, { thresholds: { [k]: max } });
  }
});

test('a webhook saved without a new secret keeps the sealed one; null removes it', () => {
  const saved = c.saveConfig(d, admin, { channels: [hook({ secret: 's3cret-value' })] }).channels[0];
  assert.equal(saved.webhook?.hasSecret, true);
  assert.equal(c.channelSecret(saved.id), 's3cret-value');
  assert.ok(!get('notify_channels')!.includes('s3cret-value'), 'sealed in the database');
  for (const none of [undefined, '']) {
    c.saveConfig(d, admin, { channels: [{ ...hook(none === undefined ? {} : { secret: none }), id: saved.id, name: 'Renamed' }] });
    assert.equal(c.channelSecret(saved.id), 's3cret-value');
  }
  assert.equal(c.readConfig(get).channels[0].name, 'Renamed');
  c.saveConfig(d, admin, { channels: [{ ...hook({ secret: null }), id: saved.id }] });
  assert.equal(c.channelSecret(saved.id), null);
  assert.equal(c.readConfig(get).channels[0].webhook?.hasSecret, false);
});

test('readConfig never contains a secret; ntfy token is sealed too', () => {
  const ntfy = { ...base, kind: 'ntfy', ntfy: { url: 'https://ntfy.example.com', topic: 'cordon_1', token: 'tk-123456' } };
  const out = c.saveConfig(d, admin, { channels: [hook({ secret: 'hook-secret' }), ntfy] });
  const json = JSON.stringify(out) + JSON.stringify(c.readConfig(get));
  assert.ok(!json.includes('hook-secret') && !json.includes('tk-123456') && !json.includes('secret_enc'));
  assert.equal(out.channels[1].ntfy?.hasToken, true);
  assert.equal(c.channelSecret(out.channels[1].id), 'tk-123456');
});

test('unknown event keys are dropped; kind cannot change for an id', () => {
  const ch = c.checkChannel({ ...mail(), events: ['mode_changed', 'bogus', 'target_down', 7] });
  assert.deepEqual(ch.events, ['target_down', 'mode_changed']);
  const id = c.saveConfig(d, admin, { channels: [mail()] }).channels[0].id;
  assert.match(id, /^[0-9a-f-]{36}$/);
  assert.throws(() => c.saveConfig(d, admin, { channels: [{ ...hook(), id }] }), keyed('err.notify.kindChange'));
  assert.throws(() => c.saveConfig(d, admin, { channels: [{ ...mail(), id }, { ...mail(), id }] }), keyed('err.notify.duplicate'));
});

test('field rules: name, language, url, header, topic', () => {
  assert.throws(() => c.checkChannel({ ...mail(), name: '' }), keyed('err.notify.name'));
  assert.throws(() => c.checkChannel({ ...mail(), name: 'x'.repeat(61) }), keyed('err.notify.name'));
  assert.equal(c.checkChannel({ ...mail(), name: 'x'.repeat(60) }).name.length, 60);
  assert.throws(() => c.checkChannel({ ...mail(), lang: 'fr' }), keyed('err.notify.lang'));
  for (const url of ['http://h.example.com/x', 'https://u:p@h.example.com/', 'https://u@h.example.com/', 'ftp://h.example.com', 'nope', '', `https://h.example.com/${'a'.repeat(500)}`, 5]) {
    assert.throws(() => c.checkChannel({ ...hook(), webhook: { url, headerName: null } }), keyed('err.notify.url'), String(url));
  }
  for (const h of ['Host', 'content-LENGTH', 'Content-Type', 'transfer-encoding', 'CONNECTION', 'bad name', 'x:y', 'a\r\nb']) {
    assert.throws(() => c.checkChannel(hook({ headerName: h })), keyed('err.notify.header'), h);
  }
  assert.equal(c.checkChannel(hook({ headerName: null })).webhook?.headerName, null);
  assert.throws(() => c.checkChannel(hook({ secret: 'a\nb' })), keyed('err.notify.secret'));
  const ntfy = (topic: unknown) => ({ ...base, kind: 'ntfy', ntfy: { url: 'https://ntfy.example.com', topic } });
  for (const t of ['', 'a b', 'a/b', 'x'.repeat(65), 3]) assert.throws(() => c.checkChannel(ntfy(t)), keyed('err.notify.topic'), String(t));
  assert.equal(c.checkChannel(ntfy('x'.repeat(64))).ntfy?.topic.length, 64);
  assert.throws(() => c.checkChannel({ ...base, kind: 'sms' }), keyed('err.notify.kind'));
});

test('only an active admin saves', () => {
  const now = Date.now();
  const other = Number(d.prepare('INSERT INTO users(email, pw_hash, must_change, created_at, updated_at, role_id) VALUES (?,?,0,?,?,NULL)')
    .run('viewer@example.com', 'x', now, now).lastInsertRowid);
  assert.throws(() => c.saveConfig(d, other, { channels: [] }), /not_admin/);
});

test('a destination change without a new secret drops the stored one; with a new secret it is replaced; other changes keep it', () => {
  c.saveConfig(d, admin, { channels: [] });
  const ntfy = (extra: object = {}) => ({ ...base, kind: 'ntfy', ntfy: { url: 'https://ntfy.example.com', topic: 'cordon_1', ...extra } });
  const out = c.saveConfig(d, admin, { channels: [hook({ secret: 'hook-secret' }), ntfy({ token: 'ntfy-token' })] }).channels;
  const [h, n] = out.map((x) => x.id);
  const save = (hw: object, nw: object, over: object = {}) =>
    c.saveConfig(d, admin, { channels: [{ ...hook(hw), id: h, ...over }, { ...ntfy(nw), id: n, ...over }] });
  // unrelated changes: name, events, quiet hours, language, enabled
  save({}, {}, { name: 'Other', events: ['mode_changed', 'target_down'], quiet: { from: '22:00', to: '07:00' }, lang: 'de', enabled: false });
  assert.equal(c.channelSecret(h, get), 'hook-secret');
  assert.equal(c.channelSecret(n, get), 'ntfy-token');
  // url changed with a new secret: the new one
  save({ url: 'https://other.example.com/x', secret: 'new-hook' }, { url: 'https://push.example.com', token: 'new-token' });
  assert.equal(c.channelSecret(h, get), 'new-hook');
  assert.equal(c.channelSecret(n, get), 'new-token');
  // url changed without a secret: gone
  const after = save({ url: 'https://third.example.com/x' }, { url: 'https://ntfy.example.com' }).channels;
  assert.equal(c.channelSecret(h, get), null);
  assert.equal(c.channelSecret(n, get), null);
  assert.deepEqual([after[0].webhook?.hasSecret, after[1].ntfy?.hasToken], [false, false]);
  // header name (webhook) and topic (ntfy) count as destination too
  save({ secret: 's1' }, { token: 't1' });
  save({ headerName: 'X-Other' }, { topic: 'cordon_2' });
  assert.equal(c.channelSecret(h, get), null);
  assert.equal(c.channelSecret(n, get), null);
});

test('a webhook header value sent with an empty header name is refused', () => {
  for (const headerName of [null, '', undefined]) {
    assert.throws(() => c.checkChannel(hook({ headerName, secret: 'value' })), keyed('err.notify.headerSecret'), String(headerName));
  }
  assert.equal(c.checkChannel(hook({ headerName: null, secret: '' })).webhook?.headerName, null, 'empty = keep, allowed');
  assert.equal(c.checkChannel(hook({ headerName: null, secret: null })).webhook?.headerName, null, 'null = remove, allowed');
});

test('form hint: as soon as the destination of a channel with a stored secret is edited, the secret has to be entered again', async () => {
  const { destinationMoved, secretHint } = await import('../lib/notify/secret-hint.ts');
  const wh = { webhook: { url: 'https://hooks.example.com/x', headerName: 'X-Token' } };
  const nt = { ntfy: { url: 'https://ntfy.example.com', topic: 'cordon_1' } };
  const d = (over: object = {}) => ({ url: 'https://hooks.example.com/x', headerName: 'X-Token', topic: '', ...over });
  assert.equal(destinationMoved(d(), wh), false);
  assert.equal(destinationMoved(d({ url: ' https://hooks.example.com/x ' }), wh), false, 'blanks are trimmed as on save');
  assert.equal(destinationMoved(d({ url: 'https://hooks.example.com/y' }), wh), true);
  assert.equal(destinationMoved(d({ headerName: 'X-Other' }), wh), true);
  assert.equal(destinationMoved({ url: 'https://ntfy.example.com', headerName: '', topic: 'cordon_1' }, nt), false);
  assert.equal(destinationMoved({ url: 'https://ntfy.example.com', headerName: '', topic: 'cordon_2' }, nt), true);
  assert.equal(destinationMoved(d(), null), false, 'a new channel has nothing stored');
  assert.equal(secretHint(true, false, false), 'stored');
  assert.equal(secretHint(true, false, true), 'reenter');
  assert.equal(secretHint(true, true, true), 'gone');
  assert.equal(secretHint(false, false, true), 'none');
});
