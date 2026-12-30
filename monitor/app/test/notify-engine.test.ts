// The 60 s tick of the notification engine (lib/notify/engine.ts): wiring with every input injected, no network or files.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { SCHEMA } from '../lib/db.ts';
import { migrate } from '../lib/schema.ts';
import { DEFAULT_THRESHOLDS, type Channel } from '../lib/notify/config.ts';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { demoCertificate } from '../lib/demo-cert.ts';
import { dashboardCert, newEngineState, runTick, MAX_CONCURRENT, type TickDeps } from '../lib/notify/engine.ts';
import { readCerts } from '../lib/notify/rules.ts';

const NOW = Date.UTC(2026, 10, 12, 12, 0, 0);
const MIN = 60000, DAY = 86400000;
const iso = (ms: number) => new Date(ms).toISOString();
function freshDb(): DatabaseSync { const d = new DatabaseSync(':memory:'); d.exec(SCHEMA); migrate(d); return d; }
const ch = (id: string, over: Partial<Channel> = {}): Channel => ({ id, kind: 'webhook', name: `Hook ${id}`, enabled: true, lang: 'en',
  events: ['target_down', 'service_down', 'cert_renew_failed', 'mode_changed'], quiet: null,
  webhook: { url: 'https://example.com/h', headerName: null, hasSecret: false }, ...over });
const sites = [{ id: 'app', enabled: true, domains: ['app.example.com'] }];
const entry = (state: 'up' | 'down', at: number) => ({ state, fails: state === 'down' ? 3 : 0, since: iso(at - 5 * MIN), status: state === 'down' ? 503 : 200, ms: 20, checked: iso(at - 5000) });
const health = (state: 'up' | 'down', at: number, written = at - 5000) => ({ version: 1, written: iso(written), sites: { app: entry(state, at) } });
const okStatus = { containers: [{ name: 'cordon-nginx', exists: true, running: true, health: 'healthy' }], error: null };

function setup(over: Partial<TickDeps> = {}) {
  const d = freshDb();
  const calls = { health: 0, sites: 0, status: 0, deliver: [] as string[], logs: [] as string[] };
  let channels: Channel[] = [ch('c1')];
  const deps: TickDeps = {
    d, state: newEngineState(),
    config: () => ({ channels, thresholds: DEFAULT_THRESHOLDS }),
    secret: () => null,
    health: () => { calls.health++; return null; },
    renewals: () => null,
    certs: () => [],
    sites: () => { calls.sites++; return sites; },
    serviceStatus: async () => { calls.status++; return okStatus; },
    updateStatus: async () => null,
    readMode: () => ({ mode: 'normal' }),
    certJobs: async () => [],
    deliver: async (c) => { calls.deliver.push(c.id); return { ok: true }; },
    keepEventsDays: () => 90,
    log: (l) => calls.logs.push(l),
    deadlineMs: 200,
    clock: () => NOW,
    ...over,
  };
  return { d, deps, calls, setChannels: (c: Channel[]) => { channels = c; } };
}
const rows = (d: DatabaseSync) => d.prepare('SELECT id, event, subject, channel_id, result, attempts, error, recovered FROM notifications ORDER BY id').all() as
  { id: number; event: string; subject: string | null; channel_id: string; result: string; attempts: number; error: string | null; recovered: number }[];

test('a channel that never answers does not hold the tick; the fast channel is sent, the slow row stays pending', async () => {
  const { d, deps } = setup({
    config: () => ({ channels: [ch('slow'), ch('fast')], thresholds: DEFAULT_THRESHOLDS }),
    health: () => health('down', NOW),
    deliver: (c) => (c.id === 'slow' ? new Promise(() => {}) : Promise.resolve({ ok: true })),
  });
  const t0 = Date.now();
  await runTick(deps, NOW);
  assert.ok(Date.now() - t0 < 2000, 'returned at the tick deadline');
  const r = rows(d);
  assert.equal(r.find((x) => x.channel_id === 'fast')?.result, 'sent');
  assert.equal(r.find((x) => x.channel_id === 'slow')?.result, 'pending');
});

test('a row that is still in flight is not sent a second time by the next tick; a late result is still recorded', async () => {
  let release: (() => void) | null = null;
  const sentTo: string[] = [];
  const { d, deps } = setup({
    health: () => health('down', NOW),
    deliver: (c) => { sentTo.push(c.id); return new Promise((res) => { release = () => res({ ok: true }); }); },
  });
  await runTick(deps, NOW);
  await runTick(deps, NOW + MIN);
  assert.deepEqual(sentTo, ['c1']);
  release!();
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(rows(d)[0].result, 'sent');
});

test('an exception in one rule is logged once (not every tick) and does not stop the other rules', async () => {
  const { d, deps, calls } = setup({
    health: () => health('down', NOW),
    renewals: () => { throw new Error('boom'); },
  });
  await runTick(deps, NOW);
  await runTick(deps, NOW + MIN);
  assert.equal(calls.logs.filter((l) => l.includes('renew')).length, 1);
  assert.deepEqual(rows(d).map((r) => r.event), ['target_down']);
});

test('log lines carry no secrets, addresses or message bodies', async () => {
  const { deps, calls } = setup({
    health: () => health('down', NOW),
    secret: () => 'sekrit-token',
    deliver: async () => ({ ok: false, category: 'rejected' }),
  });
  await runTick(deps, NOW);
  const text = calls.logs.join('\n');
  assert.ok(!/sekrit|example\.com|https?:/.test(text), text);
});

test('without an enabled channel no rule query runs and nothing is stored', async () => {
  const { d, deps, calls } = setup({ config: () => ({ channels: [ch('c1', { enabled: false })], thresholds: DEFAULT_THRESHOLDS }) });
  await runTick(deps, NOW);
  assert.equal(calls.health + calls.sites + calls.status, 0);
  assert.equal(rows(d).length, 0);
});

test('an agent that does not answer raises service_down for cordon-control once and no target_down', async () => {
  const down = { containers: [], error: 'control agent not reachable' };
  const { d, deps } = setup({ serviceStatus: async () => down, health: () => health('down', NOW + 130000, NOW + 130000 - 1000) });
  await runTick(deps, NOW);
  assert.equal(rows(d).length, 0, 'not yet two minutes');
  await runTick(deps, NOW + 130000);
  await runTick(deps, NOW + 190000);
  const r = rows(d);
  assert.deepEqual(r.map((x) => [x.event, x.subject]), [['service_down', 'cordon-control']]);
});

test('when the agent returns with an old health.json nothing is recovered until a fresh file arrives', async () => {
  const down = { containers: [], error: 'control agent not reachable' };
  let status: typeof okStatus | typeof down = okStatus;
  let h: ReturnType<typeof health> | null = health('down', NOW);
  const { d, deps } = setup({ serviceStatus: async () => status, health: () => h });
  await runTick(deps, NOW);                       // target raised
  status = down;
  await runTick(deps, NOW + MIN);
  status = okStatus;
  h = health('up', NOW, NOW - 10 * MIN);          // written 10 minutes before the tick below: stale
  await runTick(deps, NOW + 2 * MIN);
  assert.deepEqual(rows(d).filter((r) => r.recovered).length, 0);
  h = health('up', NOW + 3 * MIN);                // fresh
  await runTick(deps, NOW + 3 * MIN);
  const rec = rows(d).filter((r) => r.recovered);
  assert.deepEqual(rec.map((r) => [r.event, r.subject]), [['target_down', 'app']]);
});

test('a service down for long enough is raised and recovered, and cordon-control recovers when the agent answers again', async () => {
  const down = { containers: [], error: 'x' };
  let status: { containers: { name: string; exists: boolean; running: boolean; health: string | null }[]; error: string | null } = down;
  const { d, deps } = setup({ serviceStatus: async () => status });
  await runTick(deps, NOW);
  await runTick(deps, NOW + 3 * MIN);
  status = { containers: [{ name: 'cordon-nginx', exists: true, running: false, health: null }], error: null };
  await runTick(deps, NOW + 4 * MIN);             // agent back: control recovers, nginx not yet 2 minutes down
  await runTick(deps, NOW + 7 * MIN);             // nginx down for 3 minutes
  status = okStatus;
  await runTick(deps, NOW + 8 * MIN);
  assert.deepEqual(rows(d).map((r) => [r.event, r.subject, r.recovered]), [
    ['service_down', 'cordon-control', 0], ['service_down', 'cordon-control', 1], ['service_down', 'cordon-nginx', 0], ['service_down', 'cordon-nginx', 1]]);
});

test('pending rows of a deleted or disabled channel end as failed / not_configured instead of being retried', async () => {
  const sent: string[] = [];
  const { d, deps, setChannels } = setup({
    health: () => health('down', NOW),
    deliver: async (c) => { sent.push(c.id); return { ok: false, category: 'connection' }; },
  });
  await runTick(deps, NOW);
  assert.equal(rows(d)[0].result, 'pending');
  setChannels([ch('c1', { enabled: false }), ch('c2')]);
  await runTick(deps, NOW + MIN);
  assert.deepEqual([rows(d)[0].result, rows(d)[0].error], ['failed', 'not_configured']);
  assert.deepEqual(sent, ['c1'], 'no second attempt');
});

test('mode changes during a restart gap are announced, old history on the first run is not', async () => {
  const { d, deps } = setup();
  const audit = (ts: number, target: string) => d.prepare("INSERT INTO audit(ts, actor, action, target, reason, ok) VALUES (?, 'a@example.com', ?, ?, NULL, 1)").run(ts, `Mode: ${target}`, target);
  audit(NOW - DAY, 'lockdown');
  await runTick(deps, NOW);                        // first run ever
  assert.equal(rows(d).length, 0);
  audit(NOW + 30000, 'maintenance');
  await runTick(deps, NOW + MIN);
  assert.deepEqual(rows(d).map((r) => r.event), ['mode_changed']);
  // a new engine instance (restart) reads the persisted tick time and still sees changes made in between
  audit(NOW + 2 * MIN, 'normal');
  deps.state = newEngineState();
  await runTick(deps, NOW + 5 * MIN);
  assert.equal(rows(d).filter((r) => r.event === 'mode_changed').length, 2);
});

test('notifications older than the events retention are deleted, at most once an hour; pending rows stay', async () => {
  const { d, deps } = setup({ keepEventsDays: () => 30 });
  const ins = d.prepare("INSERT INTO notifications(ts, event, subject, channel_id, channel_name, kind, recovered, attempts, next_try, result, error, payload) VALUES (?, 'target_down', NULL, 'c1', 'x', 'webhook', 0, 1, ?, ?, NULL, '{}')");
  ins.run(NOW - 40 * DAY, null, 'sent');
  ins.run(NOW - 40 * DAY, NOW + DAY, 'pending');
  ins.run(NOW - 10 * DAY, null, 'sent');
  await runTick(deps, NOW);
  assert.deepEqual(rows(d).map((r) => r.result), ['pending', 'sent']);
  ins.run(NOW - 40 * DAY, null, 'sent');
  await runTick(deps, NOW + 30 * MIN);
  assert.equal(rows(d).length, 3, 'not again within the hour');
  await runTick(deps, NOW + 61 * MIN);
  assert.equal(rows(d).length, 2);
});

const lastTick = (d: DatabaseSync) => Number((d.prepare("SELECT value FROM settings WHERE key = 'notify_last_tick'").get() as { value: string } | undefined)?.value);

test('held rows of a channel that is disabled end as failed / not_configured', async () => {
  const quiet = { from: '22:00', to: '07:00' };
  const at = new Date(2026, 10, 12, 23, 30).getTime();
  const { d, deps, setChannels } = setup({});
  setChannels([ch('c1', { quiet })]);
  await runTick(deps, at - MIN);
  d.prepare("INSERT INTO audit(ts, actor, action, target, reason, ok) VALUES (?, 'a@example.com', 'Mode: Lockdown', 'lockdown', NULL, 1)").run(at - 30000);
  await runTick(deps, at);
  assert.deepEqual(rows(d).map((r) => r.result), ['held']);
  setChannels([ch('c1', { quiet, enabled: false })]);
  await runTick(deps, at + MIN);
  assert.deepEqual(rows(d).map((r) => [r.result, r.error]), [['failed', 'not_configured']]);
});

test('an orphan check leaves a row alone while its delivery is in flight', async () => {
  let release: (() => void) | null = null;
  const { d, deps, setChannels } = setup({
    health: () => health('down', NOW),
    deliver: () => new Promise((res) => { release = () => res({ ok: true }); }),
  });
  await runTick(deps, NOW);
  setChannels([ch('c1', { enabled: false })]);
  await runTick(deps, NOW + MIN);
  assert.equal(rows(d)[0].result, 'pending');
  release!();
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(rows(d)[0].result, 'sent');
});

test('the tick time does not advance while the agent is away or its job list fails, so a failed manual certificate job is not lost', async () => {
  const down = { containers: [], error: 'control agent not reachable' };
  let status: typeof okStatus | typeof down = okStatus;
  let jobs: () => Promise<[]> = async () => [];
  const { d, deps } = setup({ serviceStatus: async () => status, certJobs: () => jobs() });
  await runTick(deps, NOW);
  assert.equal(lastTick(d), NOW);
  status = down;
  await runTick(deps, NOW + MIN);
  assert.equal(lastTick(d), NOW, 'agent away');
  status = okStatus;
  jobs = async () => { throw new Error('agent'); };
  await runTick(deps, NOW + 2 * MIN);
  assert.equal(lastTick(d), NOW, 'job list failed');
  jobs = async () => [];
  await runTick(deps, NOW + 3 * MIN);
  assert.equal(lastTick(d), NOW + 3 * MIN);
});

test('the tick time does not advance while the site list cannot be read, so a renewal outcome of that tick is not lost', async () => {
  let broken = false;
  const base = setup({});
  const read = base.deps.sites;
  const { d, deps } = setup({ sites: () => { if (broken) throw new Error('sites'); return read(); } });
  await runTick(deps, NOW);
  assert.equal(lastTick(d), NOW);
  broken = true;
  await runTick(deps, NOW + MIN);
  assert.equal(lastTick(d), NOW, 'site list unreadable');
  broken = false;
  await runTick(deps, NOW + 2 * MIN);
  assert.equal(lastTick(d), NOW + 2 * MIN);
});

test('runTick resolves when a rule throws a string or an error with paths, and logs neither text', async () => {
  const { deps, calls } = setup({
    renewals: () => { throw 'plain string /etc/secret'; },
    certs: () => { throw new Error('ENOENT /data/secret/file.pem'); },
  });
  await runTick(deps, NOW);
  const text = calls.logs.join('\n');
  assert.ok(calls.logs.length >= 2);
  assert.ok(!/secret|\/etc|\/data/.test(text), text);
});

test('at most 5 deliveries run at the same time; the rest wait for a later tick', async () => {
  const started: string[] = [];
  const releases: (() => void)[] = [];
  const many = Array.from({ length: 7 }, (_, i) => ch(`c${i}`));
  const { d, deps } = setup({
    config: () => ({ channels: many, thresholds: DEFAULT_THRESHOLDS }),
    health: () => health('down', NOW),
    deadlineMs: 50,
    deliver: (c) => { started.push(c.id); return new Promise((res) => releases.push(() => res({ ok: true }))); },
  });
  await runTick(deps, NOW);
  assert.equal(started.length, 5);
  releases.forEach((r) => r());
  await new Promise((r) => setTimeout(r, 10));
  await runTick(deps, NOW + MIN);
  assert.equal(started.length, 7);
  releases.forEach((r) => r());
  await new Promise((r) => setTimeout(r, 10));
  assert.deepEqual([...new Set(rows(d).map((r) => r.result))], ['sent']);
});

test('the dashboard certificate counts only when the dashboard serves HTTPS (host name set and certificate present)', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dashcert-'));
  try {
    const file = path.join(dir, 'fullchain.pem');
    fs.writeFileSync(file, demoCertificate(['dash.example.com'], NOW - DAY, NOW + 30 * DAY));
    assert.deepEqual(dashboardCert({ MONITOR_HOSTNAME: 'dash.example.com', MONITOR_TLS_CERT: file }).map((c) => c.name), ['_dashboard']);
    assert.deepEqual(dashboardCert({ MONITOR_TLS_CERT: file }), []);
    assert.deepEqual(dashboardCert({ MONITOR_HOSTNAME: 'dash.example.com', MONITOR_TLS_CERT: path.join(dir, 'none.pem') }), []);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('quiet hours: urgent is delivered at once, non-urgent is held and arrives once as a digest after the window; also across a restart gap', async () => {
  const quiet = { from: '22:00', to: '07:00' };
  const at = (h: number, m: number, day = 12) => new Date(2026, 10, day, h, m).getTime();
  const sentSubjects: string[] = [];
  let h: ReturnType<typeof health> | null = null;
  const { d, deps, setChannels } = setup({
    health: () => h,
    deliver: async (_c, _s, msg) => { sentSubjects.push(msg.subject); return { ok: true }; },
  });
  setChannels([ch('c1', { quiet })]);
  const audit = (ts: number) => d.prepare("INSERT INTO audit(ts, actor, action, target, reason, ok) VALUES (?, 'a@example.com', 'Mode: Lockdown', 'lockdown', NULL, 1)").run(ts);
  await runTick(deps, at(23, 29));
  audit(at(23, 29) + 30000);
  h = health('down', at(23, 30));
  await runTick(deps, at(23, 30));
  assert.deepEqual(rows(d).map((r) => [r.event, r.result]), [['target_down', 'sent'], ['mode_changed', 'held']]);
  assert.equal(sentSubjects.length, 1, 'only the urgent one went out');
  await runTick(deps, at(6, 59, 13));
  assert.equal(sentSubjects.length, 1);
  await runTick(deps, at(7, 1, 13));
  await runTick(deps, at(7, 2, 13));
  assert.equal(sentSubjects.length, 2, 'one digest, once');
  assert.equal(rows(d).filter((r) => r.event === 'digest').length, 1);

  // restart gap: the previous tick (persisted) was 06:50 inside the window, the next one is 07:20
  audit(at(6, 50, 14));
  d.prepare("INSERT INTO settings(key, value) VALUES ('notify_last_tick', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value").run(String(at(6, 49, 14)));
  await runTick(deps, at(6, 50, 14));
  deps.state = newEngineState();
  await runTick(deps, at(7, 20, 14));
  assert.equal(rows(d).filter((r) => r.event === 'digest').length, 2);
  assert.equal(sentSubjects.length, 3);
});

test('a stored tick time in the future (clock jumped back) neither throws nor announces anything again', async () => {
  const { d, deps } = setup();
  const audit = (ts: number) => d.prepare("INSERT INTO audit(ts, actor, action, target, reason, ok) VALUES (?, 'a@example.com', 'Mode: Lockdown', 'lockdown', NULL, 1)").run(ts);
  await runTick(deps, NOW - 2 * MIN);
  audit(NOW - MIN);
  await runTick(deps, NOW);
  assert.equal(rows(d).filter((r) => r.event === 'mode_changed').length, 1);
  d.prepare("UPDATE settings SET value = ? WHERE key = 'notify_last_tick'").run(String(NOW + DAY));
  await runTick(deps, NOW + MIN);
  assert.equal(rows(d).filter((r) => r.event === 'mode_changed').length, 1);
  assert.equal(lastTick(d), NOW + MIN);
});

// ── final review ────────────────────────────────────────

const queueRow = (d: DatabaseSync, event: string, subject: string) => Number(d.prepare(`INSERT INTO notifications(ts, event, subject, channel_id, channel_name, kind, recovered, attempts, next_try, result, error, payload)
  VALUES (?, ?, ?, 'c1', 'Hook c1', 'webhook', 0, 0, ?, 'pending', NULL, ?)`).run(NOW, event, subject, NOW, JSON.stringify({ subject, text: subject, json: {}, priority: 'default' })).lastInsertRowid);
const stateKeys = (d: DatabaseSync) => (d.prepare('SELECT key FROM alert_state ORDER BY key').all() as { key: string }[]).map((r) => r.key);

test('a site with the id "main" and an expiring own certificate gives one transition while the main certificate is fine', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'engine-certs-'));
  try {
    const main = path.join(dir, 'certs'), sc = path.join(dir, 'sitecerts');
    fs.mkdirSync(main); fs.mkdirSync(path.join(sc, 'main'), { recursive: true });
    fs.writeFileSync(path.join(main, 'fullchain.pem'), demoCertificate(['edge.example.com'], NOW - DAY, NOW + 60 * DAY));
    fs.writeFileSync(path.join(sc, 'main', 'fullchain.pem'), demoCertificate(['main.example.com'], NOW - DAY, NOW + 5 * DAY));
    const { d, deps } = setup({
      config: () => ({ channels: [ch('c1', { events: ['cert_expiring'] })], thresholds: DEFAULT_THRESHOLDS }),
      sites: () => [{ id: 'main', enabled: true, cert: 'own', domains: ['main.example.com'] }],
      certs: (ids) => readCerts({ main, sites: sc, siteIds: ids }),
    });
    for (let i = 0; i < 4; i++) await runTick(deps, NOW + i * MIN);
    assert.deepEqual(rows(d).map((r) => [r.event, r.subject, r.recovered]), [['cert_expiring', 'main', 0]]);
    assert.deepEqual(stateKeys(d), ['cert_expiring|main'], 'the main certificate (fine) has no state of its own to toggle');
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('only certificates of enabled sites with their own certificate are read; a certificate no longer in use is cleared silently', async () => {
  const asked: string[][] = [];
  let list = [
    { id: 'a', enabled: true, cert: 'own' as const, domains: ['a.example.com'] },
    { id: 'b', enabled: true, cert: 'own' as const, domains: ['b.example.com'] },
    { id: 'c', enabled: false, cert: 'own' as const, domains: ['c.example.com'] },
    { id: 'd', enabled: true, cert: 'shared' as const, domains: ['d.example.com'] },
  ];
  const { d, deps } = setup({
    config: () => ({ channels: [ch('c1', { events: ['cert_expiring'] })], thresholds: DEFAULT_THRESHOLDS }),
    sites: () => list,
    certs: (ids) => { asked.push([...ids]); return ids.map((name) => ({ name, notAfter: NOW + 5 * DAY })); },
  });
  await runTick(deps, NOW);
  assert.deepEqual(asked[0], ['a', 'b']);
  assert.deepEqual(rows(d).map((r) => r.subject), ['a', 'b']);
  list = list.map((s) => (s.id === 'b' ? { ...s, cert: 'shared' as const } : s));
  await runTick(deps, NOW + MIN);
  assert.equal(rows(d).length, 2, 'no recovery and no new message for the certificate that is no longer used');
  assert.deepEqual(stateKeys(d), ['cert_expiring|a']);
  list = list.map((s) => (s.id === 'b' ? { ...s, cert: 'own' as const } : s));
  await runTick(deps, NOW + 2 * MIN);
  assert.deepEqual(rows(d).map((r) => [r.subject, r.recovered]), [['a', 0], ['b', 0], ['b', 0]], 'in use again: raised again');
});

test('a deleted site loses its state without a message; re-added with the same id, a new outage is announced', async () => {
  const own = [{ ...sites[0], cert: 'own' as const }];
  let list: typeof own = own;
  let failRead = false;
  const { d, deps } = setup({
    health: () => health('down', NOW),
    sites: () => { if (failRead) throw new Error('read'); return list; },
  });
  d.prepare("INSERT INTO alert_state(key, event, subject, active, since, last_sent, data) VALUES ('cert_renew_failed|app', 'cert_renew_failed', 'app', 1, ?, ?, '{}')").run(NOW, NOW);
  await runTick(deps, NOW);
  assert.deepEqual(rows(d).map((r) => [r.event, r.subject]), [['target_down', 'app']]);
  failRead = true;
  await runTick(deps, NOW + 10000);
  assert.ok(stateKeys(d).includes('target_down|app'), 'a failed read of the site list deletes nothing');
  assert.ok(stateKeys(d).includes('cert_renew_failed|app'));
  failRead = false;
  list = [];
  await runTick(deps, NOW + 20000);
  assert.deepEqual(stateKeys(d).filter((k) => k.endsWith('|app')), []);
  assert.equal(rows(d).length, 1, 'nothing sent for the deleted site');
  list = own;
  await runTick(deps, NOW + 30000);
  assert.deepEqual(rows(d).map((r) => [r.event, r.subject, r.recovered]), [['target_down', 'app', 0], ['target_down', 'app', 0]]);
});

test('nginx stopped in mode "off": the service threshold starts only when the mode is left', async () => {
  let mode = 'off';
  const stopped = { containers: [{ name: 'cordon-nginx', exists: true, running: false, health: null }], error: null };
  const { d, deps } = setup({ serviceStatus: async () => stopped, readMode: () => ({ mode }) });
  await runTick(deps, NOW);
  await runTick(deps, NOW + 5 * MIN);
  mode = 'normal';
  await runTick(deps, NOW + 6 * MIN);
  await runTick(deps, NOW + 7 * MIN);
  assert.equal(rows(d).length, 0, 'not yet two minutes since the mode was left');
  await runTick(deps, NOW + 8 * MIN);
  assert.deepEqual(rows(d).map((r) => [r.event, r.subject]), [['service_down', 'cordon-nginx']]);
});

test('an urgent row created after ten non-urgent rows goes out in the first batch', async () => {
  const started: string[] = [];
  const { d, deps } = setup({
    health: () => null, deadlineMs: 50,
    deliver: (_c, _s, msg) => { started.push(msg.subject); return new Promise(() => {}); },
  });
  for (let i = 0; i < 10; i++) queueRow(d, 'mode_changed', `m${i}`);
  queueRow(d, 'cert_renew_failed', 'urgent');
  await runTick(deps, NOW);
  assert.equal(started.length, MAX_CONCURRENT);
  assert.equal(started[0], 'urgent');
  assert.deepEqual(started.slice(1), ['m0', 'm1', 'm2', 'm3']);
  const untouched = d.prepare("SELECT COUNT(*) AS n FROM notifications WHERE result = 'pending' AND attempts = 0").get() as { n: number };
  assert.equal(untouched.n, 11, 'rows not started (and those still in flight) have no attempt counted');
});

test('12 fast rows all go out in one tick, never more than 5 at the same time', async () => {
  let running = 0, most = 0;
  const { d, deps } = setup({
    health: () => null, deadlineMs: 2000,
    deliver: async () => {
      running++; most = Math.max(most, running);
      await new Promise((r) => setTimeout(r, 5));
      running--;
      return { ok: true };
    },
  });
  for (let i = 0; i < 12; i++) queueRow(d, 'mode_changed', `m${i}`);
  await runTick(deps, NOW);
  assert.deepEqual(rows(d).map((r) => r.result), Array(12).fill('sent'));
  assert.equal(most, MAX_CONCURRENT);
});

test('webhook paths: read only while an enabled channel wants the event', async () => {
  const hook = [{ ...sites[0], hooks: ['/api/hooks/*'] }];
  const run = async (events: Channel['events']) => {
    const { d, deps, setChannels } = setup({ sites: () => hook, ownAddresses: () => ['198.51.100.9'] });
    setChannels([ch('c1', { events }), ch('off', { events: ['hook_new_sender', 'hook_refused'], enabled: false })]);
    const req = d.prepare("INSERT INTO requests(ts, ip, method, uri, status, host, edge, geo) VALUES (?, ?, 'POST', '/api/hooks/a', ?, 'app.example.com', ?, ?)");
    req.run(NOW - 20 * DAY, '203.0.113.1', 200, 0, 1);
    await runTick(deps, NOW);
    req.run(NOW + 1000, '203.0.113.2', 200, 0, 1); req.run(NOW + 1000, '198.51.100.9', 200, 0, 1); req.run(NOW + 2000, '203.0.113.3', 444, 1, 0);
    await runTick(deps, NOW + MIN); await runTick(deps, NOW + 2 * MIN);
    return { events: rows(d).map((r) => `${r.event}:${r.subject}`), senders: d.prepare('SELECT COUNT(*) AS n FROM hook_senders').get()!.n };
  };
  assert.deepEqual(await run(['target_down']), { events: [], senders: 0 });
  assert.deepEqual(await run(['hook_new_sender', 'hook_refused']), { events: ['hook_new_sender:app', 'hook_refused:app'], senders: 2 });
});
