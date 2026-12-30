// Export and import of the settings: the file (lib/transfer.ts), every area (lib/transfer-sections.ts) and the actions
// (lib/transfer-run.ts) with a stand-in for the control agent and a temporary database.
import { after, before, beforeEach, test } from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createHash, randomBytes } from 'node:crypto';
import { makeT } from '../lib/i18n/index.ts';
import { checkFile, checkLeft, diff, FILE_FORMAT, FILE_KIND, merge, same, secretUrl, stillMissing, type Obj, type SettingsFile } from '../lib/transfer.ts';
import { openFile, sealFile } from '../lib/transfer-crypt.ts';
import { PRESETS } from '../lib/threat-presets.ts';
import type { AgentFn } from '../lib/sites-client.ts';
import type { X } from '../lib/transfer-sections.ts';

const APP = path.join(import.meta.dirname, '..');
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'transfer-'));
process.env.DATA_DIR = dir;
process.env.MONITOR_SECRET = randomBytes(32).toString('base64');
const { t } = makeT('en');
const clone = <T>(v: T): T => structuredClone(v);
const F = JSON.parse(fs.readFileSync(new URL('./fixtures/site-cases.json', import.meta.url), 'utf8'));
const NOW = new Date('2026-06-01T12:00:00Z');

let dbm: typeof import('../lib/db.ts'), S: typeof import('../lib/transfer-sections.ts'), R: typeof import('../lib/transfer-run.ts');
let inv: typeof import('../lib/invite-settings.ts'), ncfg: typeof import('../lib/notify/config.ts'), fo: typeof import('../lib/failover-store.ts');
let fw: typeof import('../lib/forward-store.ts'), roles: typeof import('../lib/roles.ts'), su: typeof import('../lib/stepup.ts'), pol: typeof import('../lib/policy.ts');
let ms: typeof import('../lib/settings-store.ts');
before(async () => {
  dbm = await import('../lib/db.ts'); S = await import('../lib/transfer-sections.ts'); R = await import('../lib/transfer-run.ts');
  inv = await import('../lib/invite-settings.ts'); ncfg = await import('../lib/notify/config.ts'); fo = await import('../lib/failover-store.ts');
  fw = await import('../lib/forward-store.ts'); roles = await import('../lib/roles.ts'); su = await import('../lib/stepup.ts'); pol = await import('../lib/policy.ts');
  ms = await import('../lib/settings-store.ts');
  dbm.run("INSERT INTO users(id, email, pw_hash, must_change, created_at, updated_at, role_id) VALUES (1, 'admin@example.com', 'x', 0, 1, 1, 1)");
});
after(() => { try { dbm.db().close(); } catch { /* closed */ } fs.rmSync(dir, { recursive: true, force: true }); });
beforeEach(() => { dbm.run('DELETE FROM settings'); dbm.run('DELETE FROM threat_lists'); dbm.run('DELETE FROM roles WHERE builtin = 0'); });

// ── a server: what the agent holds ──
const SECRET = { ingest: 'ingest-token-secret', desec: 'desec-token-secret', smtp: 'smtp-password-secret', hook: 'whsec-hook-secret-0123456789', ntfy: 'tk_ntfytokensecret', failover: 'failover-token-secret', person: 'person-hash-secret' };
interface World { sites: any[]; state: Obj; acme: any; stack: Obj; pending: Obj; nets: any; logs: any; login: any; front: any; allow: any[]; policy: any; geo: any; bp: any; ua: any; detect: any; protect: any; up: any }
const empty = (): World => ({
  sites: [], state: {}, acme: { email: null, alias: null, defaults: { email: null, alias: null }, dns: { provider: 'desec', alias: null, access: {} } },
  stack: { LAN_SUBNET: '192.0.2.0/24', CORDON_IP: '192.0.2.11', TZ: 'Europe/Berlin', DESEC_TOKEN: { set: false } }, pending: {},
  nets: { saved: false, damaged: false, nets: [], leftOut: [] }, logs: { maxMB: 50, keep: 1 },
  login: { on: false, wanted: false, running: false, settings: { expirationH: 12, inactivityH: 2 }, people: [], addresses: [], protected: [], problems: [] },
  front: { enabled: false, provider: 'cloudflare', header: 'X-Forwarded-For', nets: [], only: [] }, allow: [], policy: clone(pol.DEFAULT_POLICY), geo: null, bp: { rules: [] }, ua: { blockEmpty: false, rules: [] },
  detect: { bots: { attack: true, scraper: false, seo: false, ai: false }, decoyPath: true, decoyNames: [], tripwires: [], watch: true },
  protect: { auto: false, perMinute: 3000, skipSites: [], drop: 'off' }, up: { autoCheck: true, waf: { enabled: false, hour: 3 } },
});
const BY = { by: 'other@example.com', at: '2026-01-02T03:04:05Z' };
function full(): World {
  const w = empty();
  w.sites = [
    { ...clone(F.base), id: 'app', domains: ['app.example.com'], updated: '2026-01-01T00:00:00Z', updatedBy: 'other@example.com', wafExceptions: [{ rule: '942360', path: '/api', target: null, ...BY }] },
    { ...clone(F.base), id: 'hooks', domains: ['hooks.example.com'], cert: 'own', ingest: { ...clone(F.baseIngest), tokenSet: true } },
  ];
  w.state = { hooks: { ownCert: { notAfter: 'x' }, ingest: { token: true } }, app: {} };
  w.acme = { ...w.acme, email: 'ops@example.com', alias: 'acme.example.com' };
  w.stack.DESEC_TOKEN = { set: true, value: SECRET.desec }; w.stack.TZ = 'Europe/Paris';
  w.nets = { saved: true, damaged: false, leftOut: [], nets: [{ net: '192.0.2.0/24', name: 'Office', kind: 'lan' }] };
  w.logs = { maxMB: 100, keep: 3 };
  w.login = { ...w.login, settings: { expirationH: 24, inactivityH: 4 }, people: [{ id: 'p1', user: 'anna', name: 'Anna', email: 'anna@example.com', hash: SECRET.person, sites: [] }] };
  w.allow = [{ cidr: '9.9.9.9/32', note: 'Office', created: '2026-01-01T00:00:00.000Z', createdBy: 'other@example.com', expires: null, f2b: true, rate: false, bans: true, geo: false, waf: 'on' }];
  w.policy.stages = [5, 50, 500]; w.geo = { mode: 'block', countries: ['CU'] };
  w.bp.rules = [{ path: '/wp-login.php', note: 'none here', ...BY }]; w.ua = { blockEmpty: true, rules: [{ text: 'sqlmap', action: 'block', note: '', ...BY }] };
  w.detect = { ...w.detect, bots: { ...w.detect.bots, ai: true }, decoyNames: ['administrator'], tripwires: [{ name: 'svc-4f9a2c7e', note: 'wiki', ...BY }] };
  w.protect = { auto: true, perMinute: 6000, skipSites: ['app'], drop: 'attack' }; w.up = { autoCheck: false, waf: { enabled: true, hour: 4 } };
  return w;
}
function agentOf(w: World) {
  const posts: { p: string; body: any }[] = [];
  let refuse: ((p: string, b: any) => any) | null = null;
  const agent: AgentFn = async (m, p, body: any) => {
    const ok = (data: object) => ({ ok: true, status: 200, data: { ...clone(data) } as any });
    if (m === 'GET') {
      switch (p) {
        case '/sites': return ok({ managed: true, sites: w.sites, state: w.state, error: null, sync: null });
        case '/stack': return ok({ current: w.stack, pending: w.pending });
        case '/acme': return ok(w.acme);
        case '/local-nets': return ok(w.nets);
        case '/logs': return ok({ policy: w.logs });
        case '/login': return ok(w.login);
        case '/front': return ok({ ...w.front, inForce: [], rangesAt: null, updated: null, updatedBy: null });
        case '/allowlist': return ok({ entries: w.allow });
        case '/ban-paths': return ok(w.bp);
        case '/ua-rules': return ok(w.ua);
        case '/detect': return ok({ ...w.detect, botCounts: {}, decoyPaths: {}, updated: null, updatedBy: null });
        case '/protect': return ok({ ...w.protect, attack: null, pausedUntil: null, dropping: { on: false, running: true, failed: false, held: false, figures: { networks: 0, busy: 0, refused: 0 } }, updated: null, updatedBy: null });
        case '/update/status': return ok(w.up);
      }
      return { ok: false, status: 404, data: { error: 'unknown' } } as any;
    }
    posts.push({ p, body: clone(body) });
    const no = refuse?.(p, body);
    if (no) return no;
    switch (p) {
      case '/sites/save': w.sites = [...w.sites.filter((s) => s.id !== body.site.id), clone(body.site)]; return ok({ ok: true, state: {}, site: body.site });
      case '/stack': Object.assign(w.pending, body.values, body.values.DESEC_TOKEN ? { DESEC_TOKEN: { set: true } } : {}); return ok({ ok: true, pending: w.pending, changed: true });
      case '/acme': for (const k of ['email', 'alias']) if (body[k] !== undefined) w.acme[k] = body[k]; return ok({ ok: true });
      case '/acme/dns': Object.assign(w.acme.dns, { provider: body.provider, alias: body.alias ?? null }); if (body.access) w.acme.dns.access[body.provider] = { set: Object.keys(body.access) }; return ok({ ok: true });
      case '/sites/ingest-token': w.state[body.id] = { ingest: { token: true } }; return ok({ ok: true, changed: true });
      case '/local-nets': w.nets = { saved: true, damaged: false, leftOut: [], nets: body.nets }; return ok({ ok: true, ...w.nets });
      case '/logs/policy': w.logs = body.policy; return ok({ ok: true, policy: w.logs });
      case '/front': w.front = body; return ok({ ok: true });
      case '/allowlist': w.allow = body.entries; return ok({ ok: true });
      case '/f2b/policy': w.policy = body.policy; return ok({ ok: true });
      case '/geo/policy': w.geo = body.policy; return ok({ ok: true });
      case '/ban-paths': w.bp = { rules: body.rules }; return ok({ ok: true });
      case '/ua-rules': w.ua = { blockEmpty: body.blockEmpty, rules: body.rules }; return ok({ ok: true });
      case '/detect': w.detect = Object.fromEntries(['bots', 'decoyPath', 'decoyNames', 'tripwires', 'watch'].map((k) => [k, body[k]])); return ok({ ok: true });
      case '/protect': w.protect = Object.fromEntries(['auto', 'perMinute', 'skipSites', 'drop'].map((k) => [k, body[k]])); return ok({ ok: true });
      case '/update/auto-check': w.up.autoCheck = body.enabled; return ok({ ok: true });
      case '/update/waf-auto': w.up.waf = { enabled: body.enabled, hour: body.hour }; return ok({ ok: true });
    }
    return { ok: false, status: 404, data: { error: 'unknown' } } as any;
  };
  return { agent, posts, refuse: (f: typeof refuse) => { refuse = f; } };
}
function mk(w: World, over: Partial<X> = {}) {
  const a = agentOf(w), audits: unknown[][] = [], done: string[] = [];
  const x: X = {
    agent: a.agent, d: dbm.db(), u: { id: 1, email: 'admin@example.com' }, t, now: () => NOW, audit: (...r) => { audits.push(r); }, stillAdmin: () => true, requireActiveAdmin: () => {},
    vault: async () => null, siteCtx: {}, saveMonitor: (id, up) => ms.saveMonitorSettings(dbm.db(), id, up),
    saveStepUp: (skip) => { dbm.setSetting(su.STEPUP_KEY, JSON.stringify(skip)); },
    banPolicy: () => w.policy, geo: () => w.geo, neededPaths: async () => new Map(), passkeys: { available: true, viaPasskey: true },
    appLogin: async (b) => { if (b.action === 'on') w.login.wanted = b.on; else w.login.settings = { expirationH: b.expirationH, inactivityH: b.inactivityH }; return { status: 200, json: { ok: true } }; },
    saveForward: (c) => fw.saveForward(dbm.db(), 1, c),
    after: { threat: async () => { done.push('threat'); return null; }, mail: async () => { done.push('mail'); return null; }, failover: () => { done.push('failover'); }, signIns: () => { done.push('signIns'); }, updates: () => { done.push('updates'); } },
    ...over,
  };
  return { x, audits, done, ...a };
}
/** settings of the dashboard's own database, with secrets where there are any */
function seedDb() {
  inv.saveInviteSettings({ delivery: 'link_mail', smtp: { host: 'smtp.example.com', port: 587, security: 'starttls', user: 'mailer', from: 'edge@example.com', password: SECRET.smtp } });
  const base = { enabled: true, lang: 'en', events: ['cert_expiring'], quiet: null };
  const d = dbm.db(), one = ncfg.readConfig(dbm.setting);
  ncfg.saveConfig(d, 1, { thresholds: one.thresholds, channels: [
    ncfg.checkChannel({ ...base, id: 'c1', name: 'Phone', kind: 'ntfy', ntfy: { url: 'https://ntfy.example.com', topic: 'cordon-alerts', token: SECRET.ntfy } }),
    ncfg.checkChannel({ ...base, id: 'c2', name: 'Chat', kind: 'webhook', webhook: { url: `https://chat.example.com/services/T0123/B4567/${SECRET.hook.replace(/-/g, '')}`, headerName: '' } }),
  ] });
  fo.saveFailover(d, 1, { ...fo.readFailoverConfig(d), enabled: true, domain: 'acme.example.com', subname: 'edge', mainIp: '203.0.113.10', failoverIp: '203.0.113.20' }, SECRET.failover);
  d.prepare('INSERT INTO threat_lists(name, url, interval_h, enabled, created_at) VALUES (?,?,?,?,?),(?,?,?,?,?)').run('Tor', PRESETS[5].url, 6, 1, 1, 'Paid', 'https://lists.example.com/feed?apikey=0123456789abcdef', 24, 1, 1);
  dbm.setSetting('threat_exceptions', '198.51.100.0/24\n# partner\n203.0.113.9');
  dbm.setSetting('retention.requestsDays', '90');
  dbm.setSetting('vulns:enabled', '1');
  const r = roles.createRole(d, 1, 'Night shift', ['bans']);
  d.prepare('UPDATE roles SET passkey_only = 1 WHERE id = ?').run(r);
  dbm.setSetting(su.STEPUP_KEY, '["sites"]');
}
const SECRETS = () => [...Object.values(SECRET), SECRET.hook.replace(/-/g, ''), '0123456789abcdef', '$x'];
const file = (sections: Obj, left: SettingsFile['left'] = {}): SettingsFile => ({ kind: FILE_KIND, format: FILE_FORMAT, version: 'dev', exported: '', sections: sections as SettingsFile['sections'], left });
async function importAll(x: X, f: SettingsFile) {
  const out = [];
  for (const s of S.SECTIONS) if (f.sections[s.id]) out.push((await R.importSection(x, s.id, clone(f.sections[s.id]), [...f.left[s.id] ?? [], ...f.secrets?.[s.id] ?? []], f.secrets?.[s.id]))!);
  return out;
}

// ── the file ──
test('a file: kind, format and sections are checked, the notes about secrets are cleaned', () => {
  for (const bad of [null, [], {}, { kind: 'x', format: 1, sections: {} }, { kind: FILE_KIND, format: '1', sections: {} }, { kind: FILE_KIND, format: 1, sections: { sites: [] } }]) assert.deepEqual(checkFile(bad), { ok: false, problem: 'notSettings' });
  assert.deepEqual(checkFile({ kind: FILE_KIND, format: FILE_FORMAT + 1, sections: {} }), { ok: false, problem: 'newer' });
  assert.deepEqual(checkLeft([{ kind: 'channel', id: 'a', name: 'x\ny' }, { kind: 'other', id: 'a', name: 'b' }, 7]), [{ kind: 'channel', id: 'a', name: 'x y' }]);
  assert.deepEqual(stillMissing([{ kind: 'channel', id: 'a', name: 'A' }, { kind: 'list', id: 'a', name: 'A' }], [{ kind: 'channel', id: 'a', name: 'other' }]), [{ kind: 'list', id: 'a', name: 'A' }]);
});
test('merge: known fields only, lists by their key, other entries stay, a refused entry does not stop the rest', () => {
  const lists = { rules: { key: (v: any) => v.id } };
  const cur = { on: true, deep: { a: 1, b: 2 }, plain: [1, 2], rules: [{ id: 'a', n: 1, extra: 'kept' }, { id: 'b', n: 2 }] };
  const m = merge(cur, { on: false, deep: { b: 3, z: 1 }, plain: [3], rules: [{ id: 'a', n: 9 }, { id: 'c', n: 3 }, { id: 'c', n: 4 }, { id: 'bad' }, 5], later: 1, __proto__: { x: 1 } } as Obj, lists,
    (_l, item) => ((item as Obj).id === 'bad' ? { reason: 'no' } : { item }));
  assert.deepEqual(m.next, { on: false, deep: { a: 1, b: 3 }, plain: [3], rules: [{ id: 'a', n: 9, extra: 'kept' }, { id: 'b', n: 2 }, { id: 'c', n: 3 }] });
  assert.deepEqual([m.unknown, m.skipped], [['deep.z', 'later'], [{ name: 'bad', reason: 'no' }]]);
  assert.deepEqual(diff(cur, m.next, lists).map((c) => `${c.op} ${c.name} ${c.detail ?? ''}`), ['change on true → false', 'change deep.b 2 → 3', 'change plain 1, 2 → 3', 'change a n', 'add c ']);
  assert.ok(same({ a: 1, b: [1, { c: 2 }] }, { b: [1, { c: 2 }], a: 1 }) && !same([1, 2], [2, 1]) && !same({ a: undefined }, {}));
});
test('addresses that carry a key are recognised, the suggested lists are not', () => {
  for (const p of PRESETS) assert.equal(secretUrl(p.url), false, p.url);
  for (const u of ['https://hooks.example.com/services/T01/B02/abcdEFGH1234abcdEFGH1234', 'https://user:pw@example.com/', 'https://example.com/x?token=abc', 'https://example.com/list?k=0123456789abcdef01', 'not a url',
    'https://example.com/hook/a8f3Kd02', 'https://example.com/webhooks/9f8e7d6c5b4a', 'https://example.com/x?v=abcd1234']) assert.equal(secretUrl(u), true, u);
  for (const u of ['https://example.com/hook', 'https://example.com/cordon-alerts?format=text']) assert.equal(secretUrl(u), false, u);
});

// ── export ──
test('export: every area is readable, no secret is in the file, what is missing is named', async () => {
  seedDb();
  const { x, audits, posts } = mk(full());
  const { file: f, failed } = await R.exportSettings(x, '1.2.3');
  assert.deepEqual(failed, []);
  assert.deepEqual(Object.keys(f.sections), S.SECTIONS.map((s) => s.id));
  const text = JSON.stringify(f);
  for (const s of SECRETS()) assert.ok(!text.includes(s), `a secret is in the file: ${s}`);
  for (const personal of ['other@example.com', 'anna']) assert.ok(!text.includes(personal), personal);
  assert.deepEqual(Object.values(f.left).flat().map((l) => l.kind).sort(), ['channel', 'channelSecret', 'desecToken', 'failoverToken', 'ingest', 'list', 'mailPassword', 'people', 'siteCert']);
  const n = f.sections as any;
  assert.deepEqual([n.sites.sites.length, n.allowlist.entries.length, n.banPaths.rules.length, n.uaRules.rules.length, n.localNets.nets.length, n.threatLists.lists.length, n.notifications.channels.length, n.roles.roles.length], [2, 1, 1, 1, 1, 1, 1, 1]);
  assert.ok(checkFile(JSON.parse(text)).ok);
  assert.deepEqual([posts.length, audits.length, audits[0][1]], [0, 1, 'Settings exported']);
});
test('export: an area that cannot be read is named, the others are in the file', async () => {
  const { x } = mk(empty());
  const agent: AgentFn = (m, p, b, ms) => (p === '/front' || p === '/logs' ? Promise.resolve({ ok: false, status: p === '/logs' ? 404 : 503, data: { error: 'fetch failed' } } as any) : x.agent(m, p, b, ms));
  const { file: f, failed } = await R.exportSettings({ ...x, agent }, 'dev');
  assert.deepEqual(failed.map((e) => e.label), [t('tr.s.logs'), t('tr.s.front')]);
  assert.equal(failed[0].error, t('tr.err.old'));
  assert.ok(!('front' in f.sections) && 'sites' in f.sections);
});

// ── import ──
test('the file of a server changes nothing on that server', async () => {
  seedDb();
  const { x, posts, done } = mk(full());
  const { file: f } = await R.exportSettings(x, 'dev');
  const c = await R.checkImport(x, f);
  for (const s of c.sections) assert.deepEqual([s.id, s.total, s.skipped, s.unknown, s.left, s.error], [s.id, 0, [], [], [], null]);
  for (const r of await importAll(x, f)) assert.deepEqual([r.id, r.total, r.problems, r.error], [r.id, 0, [], null]);
  assert.deepEqual([posts, done], [[], []]);
});
test('a new server gets all of it; what needs a secret waits and is named; a second import changes nothing', async () => {
  seedDb();
  const { file: f } = await R.exportSettings(mk(full()).x, 'dev');
  dbm.run('DELETE FROM settings'); dbm.run('DELETE FROM threat_lists'); dbm.run('DELETE FROM roles WHERE builtin = 0');
  const w = empty(), m = mk(w);
  const plan = await R.checkImport(m.x, f);
  assert.deepEqual([m.posts.length, m.audits.length], [0, 0], 'the check changes nothing');
  assert.deepEqual(plan.sections.filter((s) => s.error || s.skipped.length || s.unknown.length), []);
  const r = await importAll(m.x, f);
  assert.deepEqual(r.filter((s) => s.error || s.skipped.length).map((s) => [s.id, s.error, s.skipped]), []);
  assert.deepEqual(r.flatMap((s) => s.problems), [t('tr.err.mailLater'), t('tr.err.failoverLater')]);
  assert.deepEqual(r.flatMap((s) => s.left.map((l) => l.kind)).sort(), ['channel', 'channelSecret', 'desecToken', 'failoverToken', 'ingest', 'list', 'mailPassword', 'people', 'siteCert']);
  // the plan was true
  assert.deepEqual(r.map((s) => [s.id, s.total]), plan.sections.map((s) => [s.id, s.total]));
  const again = await R.exportSettings(m.x, 'dev');
  const want = clone(f.sections) as any;
  want.mail.delivery = 'link'; want.failover.enabled = false;
  assert.deepEqual(again.file.sections, want);
  // who and when: the person who imports
  assert.deepEqual([w.bp.rules[0].by, w.allow[0].createdBy, w.sites.find((s) => s.id === 'app').wafExceptions[0].by, w.detect.tripwires[0].by], Array(4).fill('admin@example.com'));
  const n = m.posts.length;
  delete (f.sections as any).mail; delete (f.sections as any).failover;
  for (const s of await importAll(m.x, f)) assert.deepEqual([s.id, s.total], [s.id, 0]);
  assert.equal(m.posts.length, n);
  // the names of traps stay out of the action log
  assert.ok(!JSON.stringify(m.audits).includes('svc-4f9a2c7e') && !JSON.stringify(m.audits).includes('administrator'));
});
test('entries that exist only here stay, with who added them', async () => {
  const w = full(), m = mk(w);
  const before = clone(w);
  await importAll(m.x, file({ banPaths: { rules: [{ path: '/xmlrpc.php', note: '' }] }, uaRules: { rules: [{ text: 'SQLMAP', action: 'block', note: 'tool' }] }, sites: { sites: [] }, allowlist: { entries: [] }, detection: { decoyNames: ['root'] } }));
  assert.deepEqual(w.bp.rules, [before.bp.rules[0], { path: '/xmlrpc.php', note: '', by: 'admin@example.com', at: '2026-06-01T12:00:00Z' }]);
  assert.deepEqual(w.ua, { blockEmpty: true, rules: [{ text: 'SQLMAP', action: 'block', note: 'tool', by: 'admin@example.com', at: '2026-06-01T12:00:00Z' }] });
  assert.deepEqual([w.sites, w.allow, w.detect.tripwires, w.detect.decoyNames], [before.sites, before.allow, before.detect.tripwires, ['administrator', 'root']]);
});
test('a stored secret stays as long as it belongs to the same place, and none is taken from a file', async () => {
  seedDb();
  const m = mk(empty());
  const { file: f } = await R.exportSettings(m.x, 'dev');
  const s = clone(f.sections) as any;
  s.mail.smtp.from = 'new@example.com'; s.mail.smtp.password = 'typed-into-the-file';
  s.notifications.channels[0].name = 'Mobile'; s.notifications.channels[0].ntfy.token = 'tk_typedintothefile';
  s.failover.token = 'typed-into-the-file';
  const r = await importAll(m.x, file({ mail: s.mail, notifications: s.notifications, failover: s.failover }));
  assert.deepEqual(r.flatMap((v) => [...v.problems, v.error].filter(Boolean)), []);
  assert.equal(inv.readInviteSettings().smtp?.from, 'new@example.com');
  assert.equal(inv.smtpForSending()?.smtp.pass, SECRET.smtp);
  const c = ncfg.readConfig(dbm.setting).channels;
  assert.deepEqual(c.map((x) => [x.name, x.ntfy?.hasToken ?? null]), [['Mobile', true], ['Chat', null]], 'the channel with a secret address is still there');
  // another server: the password does not go there
  s.mail.smtp.host = 'evil.example.net';
  assert.deepEqual((await importAll(m.x, file({ mail: s.mail })))[0].problems, [t('tr.err.mailLater')]);
  assert.equal(inv.readInviteSettings().smtp?.hasPassword ?? false, false);
});
test('what does not pass the rules is left out with the reason, the rest goes in', async () => {
  const w = full(), m = mk(w, { neededPaths: async () => new Map([['/reports', 'needed by app']]) });
  const r = await importAll(m.x, file({
    sites: { sites: [{ ...clone(F.base), id: 'two', domains: ['app.example.com'] }, { ...clone(F.base), id: 'three', domains: ['three.example.com'] }, { id: 'broken', domains: 7 }, { ...clone(F.base), id: 'panel', kind: 'dashboard' }] },
    allowlist: { entries: [{ cidr: '9.9.9.10', note: 'old', expires: '2020-01-01T00:00:00Z', f2b: true, rate: false, bans: false, geo: false, waf: 'on' }, { cidr: '0.0.0.0/0', note: 'all', f2b: true }] },
    banPaths: { rules: [{ path: '/reports', note: '' }, { path: 'x', note: '' }, { path: '/ok.php', note: '' }] },
    threatLists: { lists: [{ name: 'Local', url: 'http://127.0.0.1/x', hours: 24, enabled: true }, { name: 'Odd', url: 'https://example.com/l.txt', hours: 5, enabled: true }], exceptions: ['nonsense'] },
    roles: { roles: [{ name: 'Admin', permissions: ['bans'], passkeyOnly: false }, { name: 'Boss', permissions: ['admin'], passkeyOnly: false }] },
    notifications: { channels: [{ id: 'z', name: 'Z', kind: 'none' }] },
  }));
  assert.deepEqual(r.map((s) => [s.id, s.total, s.skipped.length, s.error]), [['sites', 1, 3, null], ['allowlist', 0, 2, null], ['banPaths', 1, 2, null], ['threatLists', 0, 3, null], ['notifications', 0, 1, null], ['roles', 0, 2, null]]);
  for (const s of r) for (const k of s.skipped) assert.ok(k.reason && k.reason !== t('err.api.wrong') && !/undefined|TypeError/.test(k.reason), `${s.id}: ${k.reason}`);
  assert.ok(w.sites.some((s) => s.id === 'three'));
});
test('a damaged section is refused as a whole and changes nothing', async () => {
  const m = mk(full());
  const bad: Obj = {
    stack: { values: { LAN_SUBNET: 'x' } }, certs: { provider: 'nobody' }, monitor: { keepRequestsDays: 'many' }, localNets: { nets: [{ net: 'x' }] }, logs: { maxMB: -1 }, appLogin: { expirationH: 0 },
    front: { nets: ['x'] }, banRules: { stages: [3, 2, 1] }, countries: { filter: { mode: 'x' } }, uaRules: { blockEmpty: 'yes' }, detection: { bots: { ai: 'x' } }, protection: { perMinute: 1 },
    mail: { delivery: 'pigeon' }, notifications: { thresholds: 7 }, checks: { vulnerabilities: 'x' }, failover: { enabled: 1 }, forward: { enabled: true }, updates: { firewall: { hour: 99 } }, stepup: { ask: { sites: 'x' } }, roles: { admin: { passkeyOnly: 'x' } },
  };
  for (const r of await importAll(m.x, file(bad))) {
    assert.ok(r.error || r.problems.length || r.skipped.length, `${r.id} was accepted`);
    for (const e of [r.error, ...r.problems]) assert.ok(e !== t('err.api.wrong'), `${r.id}: ${e}`);
  }
  assert.deepEqual(m.posts, []);
  assert.equal(dbm.db().prepare('SELECT count(*) AS n FROM settings').get()!.n, 0);
});
test('unknown areas and fields of a newer version are named, not stored', async () => {
  const m = mk(empty());
  const f = file({ logs: { maxMB: 70, colour: 'red' }, future: { a: 1 } });
  const c = await R.checkImport(m.x, f);
  assert.deepEqual([c.unknown, c.sections.map((s) => [s.id, s.total, s.unknown])], [['future'], [['logs', 1, ['colour']]]]);
  assert.equal(await R.importSection(m.x, 'future', { a: 1 }, []), null);
  assert.equal(await R.importSection(m.x, 'logs', [], []), null);
});
test('a refusal of the agent is reported and logged as failed; without the admin role nothing is written', async () => {
  const w = empty(), m = mk(w);
  m.refuse((p) => (p === '/ban-paths' ? { ok: false, status: 503, data: { error: 'fetch failed' } } : null));
  const f = file({ banPaths: { rules: [{ path: '/ok.php', note: '' }] } });
  const [r] = await importAll(m.x, f);
  assert.equal(r.problems.length, 1);
  assert.deepEqual(m.audits.at(-1)!.slice(1, 5), ['Settings imported', 'banPaths', null, false]);
  const n = m.posts.length;
  const [no] = await importAll({ ...m.x, stillAdmin: () => false }, f);
  assert.deepEqual([no.error, m.posts.length], [t('err.api.notAllowed'), n]);
});
test('stack values: an empty one never removes the one here, secrets are not part of it', async () => {
  const w = full(), m = mk(w);
  const [r] = await importAll(m.x, file({ stack: { values: { TZ: 'Europe/Rome', CORDON_IP: '', DESEC_TOKEN: 'typed-into-the-file', COMPOSE_PROFILES: 'login' } } }));
  assert.deepEqual([r.problems, r.error, r.unknown, w.pending], [[], null, ['values.DESEC_TOKEN', 'values.COMPOSE_PROFILES'], { TZ: 'Europe/Rome' }]);
});
test('the DNS provider changes only where its access was entered', async () => {
  const w = empty(), m = mk(w), f = file({ certs: { email: 'ops@example.com', alias: null, provider: 'ionos', zone: null } });
  const [r] = await importAll(m.x, f);
  assert.deepEqual([r.problems.length, w.acme.email, w.acme.dns.provider], [1, 'ops@example.com', 'desec']);
  w.acme.dns.access = { ionos: { set: ['key'] } };
  assert.deepEqual([(await importAll(m.x, f))[0].problems, w.acme.dns.provider], [[], 'ionos']);
});

// ── the complete, encrypted file ──
const PW = 'a long file password';
const IONOS = { IONOS_PREFIX: 'prefix-0123456789', IONOS_SECRET: 'ionos-secret-0123456789abcdef' };
const TOKEN = 'ab'.repeat(32), DESEC = 'desectokenvalue0123456789abc';
const vault = async () => ({ dns: { provider: 'ionos', access: IONOS }, desecToken: DESEC, ingest: { hooks: { token: TOKEN, files: {} } } });
function complete(): World { const w = full(); w.acme.dns = { provider: 'ionos', alias: null, access: { ionos: { set: Object.keys(IONOS) } } }; return w; }

test('encrypted: nothing of the content is readable; wrong password, changed file and other costs are refused', async () => {
  const f = { ...file({ logs: { maxMB: 5 } }), version: '1.2.3', exported: '2026-06-01', secrets: { certs: [{ kind: 'desecToken' as const, id: 'desec', name: 'deSEC', value: { token: DESEC } }] } };
  const s = await sealFile(f, PW), text = JSON.stringify(s);
  for (const x of [DESEC, 'desecToken', 'maxMB']) assert.ok(!text.includes(x) && !Buffer.from(s.encrypted.data, 'base64').includes(x));
  assert.deepEqual(await openFile(JSON.parse(text), PW), { ok: true, file: f });
  const flip = (v: string) => (v[0] === 'A' ? 'B' : 'A') + v.slice(1);
  for (const [raw, pw, problem] of [[s, 'wrong password', 'filePassword'], [s, undefined, 'filePassword'], [{ ...s, exported: '2027-01-01' }, PW, 'filePassword'], [{ ...s, encrypted: { ...s.encrypted, data: flip(s.encrypted.data) } }, PW, 'filePassword'],
    [{ ...s, encrypted: { ...s.encrypted, cipher: 'scrypt-9999999-8-1+aes-256-gcm' } }, PW, 'newer'], [{ ...s, encrypted: { ...s.encrypted, iv: '' } }, PW, 'notSettings'], [{ ...s, encrypted: null }, PW, 'notSettings']] as const) assert.deepEqual(await openFile(raw, pw), { ok: false, problem });
});
test('secrets written into a readable file are ignored', async () => {
  const r = await openFile({ ...file({ certs: {} }), secrets: { certs: [{ kind: 'desecToken', id: 'desec', name: 'x', value: { token: DESEC } }] } }, undefined);
  assert.ok(r.ok && r.file.secrets === undefined);
});
test('complete: a new server works without entering anything by hand; a second import changes nothing', async () => {
  seedDb();
  const src = mk(complete(), { vault }), { file: f, missing } = (await R.exportSettings(src.x, 'dev', undefined, true))!;
  assert.deepEqual(Object.values(f.secrets!).flat().map((s) => s.kind).sort(), ['channel', 'channelSecret', 'desecToken', 'dnsAccess', 'failoverToken', 'ingest', 'list', 'mailPassword']);
  assert.deepEqual(Object.values(f.left).flat().map((s) => s.kind).sort(), ['people', 'siteCert']);
  assert.equal(missing.length, 2);
  for (const s of [...SECRETS(), DESEC, TOKEN, IONOS.IONOS_SECRET]) assert.ok(!JSON.stringify([src.audits, missing]).includes(s));
  dbm.run('DELETE FROM settings'); dbm.run('DELETE FROM threat_lists'); dbm.run('DELETE FROM roles WHERE builtin = 0');
  const w = empty(), m = mk(w), plan = await R.checkImport(m.x, f);
  const shown = JSON.stringify(plan);
  for (const s of [...SECRETS(), DESEC, TOKEN, IONOS.IONOS_SECRET]) assert.ok(!shown.includes(s), 'the check gives no value to the browser');
  const r = await importAll(m.x, f);
  assert.deepEqual(r.flatMap((s) => [s.error, ...s.problems].filter(Boolean)), []);
  assert.deepEqual(r.flatMap((s) => s.left.map((l) => l.kind)).sort(), ['people', 'siteCert']);
  assert.deepEqual([inv.smtpForSending()?.smtp.pass, inv.readInviteSettings().delivery, fo.failoverToken(dbm.db()), fo.readFailoverConfig(dbm.db()).enabled], [SECRET.smtp, 'link_mail', SECRET.failover, true]);
  assert.deepEqual(ncfg.readConfig(dbm.setting).channels.map((c) => c.name).sort(), ['Chat', 'Phone']);
  assert.equal(ncfg.channelSecret('c1'), SECRET.ntfy);
  assert.equal(dbm.db().prepare('SELECT count(*) AS n FROM threat_lists').get()!.n, 2);
  const sent = (p: string) => m.posts.find((e) => e.p === p)!.body;
  assert.deepEqual([sent('/acme/dns').access, sent('/sites/ingest-token').token, m.posts.some((e) => e.p === '/stack' && e.body.values.DESEC_TOKEN === DESEC)], [IONOS, TOKEN, true]);
  assert.equal(r.find((s) => s.id === 'certs')!.then, t('tr.then.apply'));
  for (const s of [...SECRETS(), DESEC, TOKEN, IONOS.IONOS_SECRET]) assert.ok(!JSON.stringify([m.audits, r]).includes(s), 'nor the log or the result');
  for (const s of await importAll(m.x, f)) assert.deepEqual([s.id, s.total], [s.id, 0]);
});
test('complete: a secret stored here stays', async () => {
  seedDb();
  const { file: f } = (await R.exportSettings(mk(complete(), { vault }).x, 'dev', undefined, true))!;
  for (const s of f.secrets!.mail) s.value.password = 'older';
  for (const s of f.secrets!.failover) s.value.token = 'older-token-0123456789';
  await importAll(mk(complete()).x, f);
  assert.deepEqual([inv.smtpForSending()?.smtp.pass, fo.failoverToken(dbm.db())], [SECRET.smtp, SECRET.failover]);
});
test('complete: nothing without the release on the server, and the attempt is in the action log', async () => {
  const m = mk(complete());
  assert.equal(await R.exportSettings(m.x, 'dev', undefined, true), null);
  assert.deepEqual(m.audits.map((a) => [a[1], a[4]]), [['Settings exported with access data', false]]);
});
test('complete: whoever has a passkey needs it, and under another address the password is not enough', async () => {
  const pc = await import('../lib/passkey-confirm.ts'), d = dbm.db();
  assert.deepEqual(pc.passkeyNeed(d, 1, null, true), { kind: 'none' });
  d.prepare("INSERT INTO passkeys(id, user_id, public_key, counter, transports, name, created_at, rp) VALUES ('pk1', 1, x'01', 0, NULL, 'Key', 1, NULL)").run();
  const need = pc.passkeyNeed(d, 1, null, true);
  assert.ok(need.kind === 'passkey' && need.list.length === 1);
  assert.deepEqual([pc.passkeyNeed(d, 1, 'cordon.example.com', true).kind, pc.passkeyNeed(d, 1, null, false).kind], ['elsewhere', 'elsewhere']);
  const cfg = { rpID: 'edge.example.com', origin: 'https://edge.example.com' }, ask = (ch: any, r: unknown) => pc.confirmProblem(d, 1, need.list, cfg, ch, r);
  assert.equal(await ask(null, { id: 'pk1' }), 'err.passkey.expired');
  assert.equal(await ask({ challenge: 'x', user_id: null }, { id: 'pk1' }), 'err.passkey.expired', 'a challenge of the sign-in page');
  assert.equal(await ask({ challenge: 'x', user_id: 1 }, undefined), 'err.passkey.unknown');
  assert.equal(await ask({ challenge: 'x', user_id: 1 }, { id: 'other' }), 'err.passkey.unknown');
  assert.equal(await ask({ challenge: 'x', user_id: 1 }, { id: 'pk1', rawId: 'pk1', type: 'public-key', response: {} }), 'err.passkey.verify');
  // the release names the passkeys root has seen: one more, one less or another one, and nothing is given out
  const mark = `.${createHash('sha256').update('x').digest('hex').slice(0, 16)}`;
  const same = (l: [number, string][]) => pc.samePasskeys(d, 1, [[1, mark], ...l]);
  assert.deepEqual([pc.samePasskeys(d, 1, [[1, 'pk1']]), pc.samePasskeys(d, 1, [[1, '.0000000000000000'], [1, 'pk1']]), pc.samePasskeys(d, 77, [])], [false, false, false], 'another password, an account that is not listed');
  assert.deepEqual([same([[1, 'pk1']]), same([[1, 'pk1'], [2, 'pk9']]), same([]), same([[2, 'pk1']]), same([[1, 'pk1'], [1, 'pk2']]), same([[1, 'pk2']])], [true, true, false, false, false, false]);
  d.prepare('DELETE FROM passkeys').run();
  assert.deepEqual([same([]), same([[1, 'pk1']])], [true, false], 'removing the passkey does not leave the password alone');
});
test('release on the server: until when and for which passkeys; an answer without the list counts as none', async () => {
  const rel = async (data: object, ok = true) => R.readRelease(mk(complete(), { agent: async () => ({ ok, status: 200, data }) as any }).x);
  assert.deepEqual(await rel({ until: 'T', passkeys: [[1, 'a'], ['x', 'b'], 3] }), { until: 'T', passkeys: [[1, 'a']] });
  assert.deepEqual([await rel({ until: 'T' }), await rel({ until: null }), await rel({ until: 'T' }, false)], [{ until: 'T', passkeys: [] }, null, null]);
});
test('complete: raises a notification, the readable export and a refused attempt do not', async () => {
  const { secretsFinding } = await import('../lib/notify/rules.ts'), d = dbm.db();
  const add = d.prepare('INSERT INTO audit(ts, actor, action, ok) VALUES (?, ?, ?, ?)');
  add.run(5000, 'admin@example.com', R.EXPORTED_FULL, 1); add.run(5001, 'admin@example.com', R.EXPORTED_FULL, 0); add.run(5002, 'admin@example.com', R.EXPORTED, 1); add.run(10, 'admin@example.com', R.EXPORTED_FULL, 1);
  assert.deepEqual(secretsFinding(d, 100).map((f) => [f.event, f.data.actor, f.data.at]), [['secrets_exported', 'admin@example.com', 5000]]);
});

test('step 20: a channel that hears about failed sign-ins also hears about the complete export, once', async () => {
  const { migrate, SCHEMA_VERSION } = await import('../lib/schema.ts'), { SCHEMA } = await import('../lib/db.ts'), d = new DatabaseSync(':memory:');
  d.exec(SCHEMA); migrate(d);
  d.prepare("INSERT INTO settings(key, value) VALUES ('notify_channels', ?)").run(JSON.stringify([{ id: 'a', events: ['login_failures'] }, { id: 'b', events: ['target_down'] }]));
  for (let i = 0; i < 2; i++) { d.exec('PRAGMA user_version = 19'); assert.equal(migrate(d), SCHEMA_VERSION); }
  const { value } = d.prepare("SELECT value FROM settings WHERE key = 'notify_channels'").get() as { value: string };
  assert.deepEqual(JSON.parse(value).map((c: any) => c.events), [['login_failures', 'secrets_exported'], ['target_down']]);
});

// ── a setting added later ──
const code = (d: string): string[] => fs.readdirSync(d, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? code(path.join(d, e.name)) : /\.tsx?$/.test(e.name) ? [path.join(d, e.name)] : []));
test('every key of the settings table is exported or named in NOT_EXPORTED', () => {
  const covered = new Set([...S.SECTIONS.flatMap((s) => s.keys ?? []), ...Object.keys(S.NOT_EXPORTED)]);
  const found = new Set<string>();
  for (const f of [...code(path.join(APP, 'lib')), ...code(path.join(APP, 'app'))]) {
    if (/i18n|transfer/.test(f)) continue;
    const src = fs.readFileSync(f, 'utf8');
    if (!/\bsettings\b|[sS]etting\(/.test(src)) continue;
    for (const m of src.matchAll(/\b(?:setSetting|setting)\('([^']+)'/g)) found.add(m[1]);
    for (const m of src.matchAll(/\b[A-Z_]*KEY[A-Z_]*\s*=\s*'([^']+)'/g)) found.add(m[1]);
    for (const m of src.matchAll(/settings\(key, value\) VALUES \('([^']+)'/g)) found.add(m[1]);
  }
  assert.ok(found.size >= 15, `only ${found.size} keys found`);
  assert.deepEqual([...found].filter((k) => !covered.has(k)), [], 'add these keys to an area in lib/transfer-sections.ts or to NOT_EXPORTED with the reason');
});
test('every setting the control agent takes is exported or named in NOT_EXPORTED_ROUTES', () => {
  const src = fs.readFileSync(path.join(APP, '../control/server.mjs'), 'utf8');
  const found = new Set([...src.matchAll(/'POST (\/[a-z0-9/-]+)'/g)].map((m) => m[1]));
  for (const l of src.split('\n')) if (/req\.method === 'POST'/.test(l)) for (const m of l.matchAll(/url\.pathname === '(\/[a-z0-9/-]+)'/g)) found.add(m[1]);
  const covered = new Set([...S.SECTIONS.flatMap((s) => s.routes ?? []), ...Object.keys(S.NOT_EXPORTED_ROUTES)]);
  assert.ok(found.size >= 40, `only ${found.size} routes found`);
  assert.deepEqual([...found].filter((k) => !covered.has(k)), [], 'add these routes to an area in lib/transfer-sections.ts or to NOT_EXPORTED_ROUTES with the reason');
  assert.deepEqual([...covered].filter((k) => !found.has(k)), [], 'routes that do not exist (any more)');
});
