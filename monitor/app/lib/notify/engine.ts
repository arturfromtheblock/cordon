// The notification engine: one tick every 60 s. runTick is pure wiring: every input (database, settings, agent, files,
// transport, clock) is injected, so the tests need no network, agent or filesystem; startNotifications() builds the real ones.
//
// Order of a tick: (1) pending and held rows (digests too) of a channel that is gone or disabled end as failed/not_configured,
// unless a delivery of the row is still in flight; (2) rules (each in its own try/catch: a failing rule is logged once per
// distinct message and does not stop the others); after a successful read of the site list, the state of sites and site
// certificates that are gone or no longer in use is forgotten without a message; (3) applyFindings, enqueue, flushQuiet;
// (4) deliveries: due rows, urgent events first (URGENT), then oldest first; at most 5
// run at the same time (MAX_CONCURRENT) and the next due row starts as soon as one finishes, until the tick deadline
// (`deadlineMs`, 50 s). Rows not started by then stay as they are (no attempt counted) for the next tick; a delivery that
// finishes after the deadline still records its result. A row is marked as in flight in memory so that it is never sent twice
// at the same time.
// With no enabled channel the rules are skipped (cheap tick). The agent not answering is itself a finding (service_down for the
// control container) and then no target findings are made: stale or unknown health is "no finding", never a recovery.
// Delivery is at-least-once across a process restart: a row in flight at exit stays pending and is sent again.
// Log lines carry the channel name and the failure category only: no secrets, addresses or message bodies.
import crypto from 'node:crypto';
import path from 'node:path';
import type { DatabaseSync } from 'node:sqlite';
import { readRegularFileSync } from '../safe-file.ts';
import type { UpdateStatus } from '../updates.ts';
import type { Channel, EventKey, Finding, Thresholds } from './config.ts';
import type { DeliverResult, NotifyMessage } from './deliver.ts';
import {
  DASHBOARD_CERT, NGINX_CONTAINER, attackFinding, backupFinding, certFindings, failoverFinding, certSiteIds, loginFinding, modeFinding, secretsFinding, renewFindings, serviceFindings, spikeFinding,
  targetFindings, tripwireFindings, updateFinding, wafFinding, type CertJobRef, type ContainerRef, type Health, type RenewalsFile, type SiteRef,
} from './rules.ts';
import { flushQuiet } from './quiet.ts';
import { bundleNewCountries, newCountryFindings } from './login-rule.ts';
import { hookRefusedFindings, hookSenderFindings, readHookSenders } from '../hook-senders.ts';
import { forwardFinding } from './forward-rule.ts';
import type { BackupStatus } from '../backup.ts';
import { bundleVulnerabilities, vulnFindings } from './vuln-rule.ts';
import { applyFindings, dueDeliveries, enqueue, forgetSubjects, recordResult, type NotificationRow } from './state.ts';

export const TICK_MS = 60_000;
export const FIRST_TICK_MS = 30_000;
export const TICK_DEADLINE_MS = 50_000;
const CLEANUP_EVERY_MS = 3600_000;
const DAY = 86400000;
const LAST_TICK_KEY = 'notify_last_tick';
/** the control agent itself: raised as service_down when it does not answer */
export const CONTROL_NAME = process.env.CONTROL_CONTAINER || 'cordon-control';
const MAX_LOGGED = 200;
/** at most this many deliveries run at the same time; the next due row starts when one finishes, until the tick deadline */
export const MAX_CONCURRENT = 5;

/** what the engine keeps between ticks (in memory; one instance per process, see startNotifications) */
export interface EngineState {
  downSince: Map<string, number>;
  inFlight: Set<number>;
  logged: Set<string>;
  lastCleanup: number;
}
export const newEngineState = (): EngineState => ({ downSince: new Map(), inFlight: new Set(), logged: new Set(), lastCleanup: 0 });

export interface TickDeps {
  d: DatabaseSync;
  state: EngineState;
  config: () => { channels: Channel[]; thresholds: Thresholds };
  secret: (channelId: string) => string | null;
  health: () => Health | null;
  renewals: () => RenewalsFile | null;
  /** expiry of every certificate worth watching (MAIN_CERT, DASHBOARD_CERT and the site ids given: enabled sites with their own certificate) */
  certs: (siteIds: string[]) => { name: string; notAfter: number }[];
  sites: () => SiteRef[];
  serviceStatus: () => Promise<{ containers: readonly ContainerRef[]; error: string | null }>;
  updateStatus: () => Promise<UpdateStatus | null>;
  readMode: () => { mode: string };
  certJobs: () => Promise<CertJobRef[]>;
  /** the DNS failover: switched on, and the line its record points at (absent in older tests = no finding) */
  failover?: () => { enabled: boolean; line: 'main' | 'failover' | null } | null;
  /** the encrypted backup (Settings › Backup) as the agent reports it (absent in older tests = no finding) */
  backup?: () => Promise<BackupStatus | null>;
  /** the tripwires with their notes (absent in older tests = no finding) */
  tripwires?: () => { name: string; note: string }[];
  /** log forwarding: switched on, first failure since the last success (absent in older tests = no finding) */
  forward?: () => { enabled: boolean; failSince: number | null; lastOk: number | null } | null;
  /** the attack mode (Bans › Attack protection); null = not known (absent in older tests = no finding) */
  attack?: () => { on: boolean; auto: boolean } | null;
  /** own public addresses: never a webhook sender (absent in older tests = none) */
  ownAddresses?: () => readonly string[];
  deliver: (channel: Channel, secret: string | null, msg: NotifyMessage) => Promise<DeliverResult>;
  keepEventsDays: () => number;
  log: (line: string) => void;
  /** how long the tick waits for deliveries (default 50 s) */
  deadlineMs?: number;
  /** time of a finished delivery (default Date.now) */
  clock?: () => number;
}

/** name and code of an error only: messages can carry paths or database text */
function errorKind(e: unknown): string {
  if (!(e instanceof Error)) return 'error';
  const code = (e as { code?: unknown }).code;
  return typeof code === 'string' && /^[A-Z0-9_]{1,40}$/.test(code) ? `${e.name} ${code}` : e.name.slice(0, 40);
}

function logOnce(deps: TickDeps, key: string, line: string): void {
  const seen = deps.state.logged;
  if (seen.has(key)) return;
  if (seen.size >= MAX_LOGGED) seen.clear();
  seen.add(key);
  deps.log(line);
}

const readSetting = (d: DatabaseSync, key: string): string | null =>
  (d.prepare('SELECT value FROM settings WHERE key = ?').get(key) as { value: string } | undefined)?.value ?? null;
const writeSetting = (d: DatabaseSync, key: string, value: string): void => {
  d.prepare('INSERT INTO settings(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value').run(key, value);
};

/** pending and held rows (also digests) whose channel was deleted or disabled end as failed / not_configured; a row in flight
 *  is left to its delivery */
function failOrphans(d: DatabaseSync, channels: readonly Channel[], inFlight: ReadonlySet<number>): void {
  const live = new Set(channels.filter((c) => c.enabled).map((c) => c.id));
  const rows = d.prepare("SELECT id, channel_id FROM notifications WHERE result IN ('pending', 'held')").all() as { id: number; channel_id: string }[];
  const fail = d.prepare("UPDATE notifications SET result = 'failed', error = 'not_configured', next_try = NULL WHERE id = ? AND result IN ('pending', 'held')");
  for (const r of rows) if (!live.has(r.channel_id) && !inFlight.has(r.id)) fail.run(r.id);
}

/** the agent's answer to every rule that needs it; each rule runs on its own, a failure is logged once */
async function evaluate(deps: TickDeps, t: Thresholds, now: number, sinceTs: number, wanted: (e: EventKey) => boolean): Promise<{ findings: Finding[]; sinceOk: boolean }> {
  const findings: Finding[] = [];
  let sinceOk = true;
  const rule = async (name: string, fn: () => Finding[] | Promise<Finding[]>, usesSince = false): Promise<void> => {
    try { findings.push(...(await fn())); } catch (e) {
      if (usesSince) sinceOk = false;
      const why = errorKind(e);
      logOnce(deps, `rule:${name}:${why}`, `[notify] rule ${name} failed: ${why}`);
    }
  };

  let sites: SiteRef[] = [];
  let sitesOk = false;
  await rule('sites', () => { sites = deps.sites(); sitesOk = true; return []; });
  const certIds = certSiteIds(sites);
  // sites and site certificates that are gone or no longer in use: their state is forgotten, nothing is sent (only after a
  // successful read, never on a failed one)
  if (sitesOk) await rule('forget', () => { forgetSubjects(deps.d, sites.map((s) => s.id), certIds); return []; });
  // container state, with the time each one has been down (kept across ticks)
  let status: Awaited<ReturnType<TickDeps['serviceStatus']>> = { containers: [], error: 'not read' };
  await rule('service', async () => {
    status = await deps.serviceStatus();
    const down = deps.state.downSince;
    if (status.error) {
      if (!down.has(CONTROL_NAME)) down.set(CONTROL_NAME, now);
      const since = down.get(CONTROL_NAME) as number;
      if (now - since < t.serviceSeconds * 1000) return [];
      return [{ event: 'service_down', subject: CONTROL_NAME, active: true, data: { seconds: Math.floor((now - since) / 1000) } }];
    }
    down.delete(CONTROL_NAME);
    const mode = deps.readMode().mode;
    const seen = new Set<string>();
    for (const c of status.containers) {
      seen.add(c.name);
      // nginx stopped on purpose in mode "off" is not down: its time starts when the mode is left
      const offOnPurpose = mode === 'off' && c.name === NGINX_CONTAINER && !c.running;
      const bad = c.exists && (!c.running || c.health === 'unhealthy') && !offOnPurpose;
      if (bad) { if (!down.has(c.name)) down.set(c.name, now); } else down.delete(c.name);
    }
    for (const name of [...down.keys()]) if (name !== CONTROL_NAME && !seen.has(name)) down.delete(name);
    return [
      { event: 'service_down', subject: CONTROL_NAME, active: false, data: {} },
      ...serviceFindings(status, mode, down, t, now),
    ];
  });
  const agentUp = status.error === null;

  if (agentUp) await rule('targets', () => targetFindings(deps.health(), sites, t, now));
  await rule('certs', () => certFindings(deps.certs(certIds), t, now));
  // without the agent's job list the outcome of a manual certificate job is unknown: the window must not move on.
  // Only certificates in use count (the same sites as for expiry).
  await rule('renew', async () => {
    // the same holds when the site list could not be read: every site outcome would be filtered out below
    if (!agentUp || !sitesOk) { sinceOk = false; }
    const inUse = new Set(certIds);
    return renewFindings(agentUp ? await deps.certJobs() : [], deps.renewals(), sinceTs).filter((f) => inUse.has(f.subject ?? ''));
  }, true);
  await rule('spike', () => spikeFinding(deps.d, t, now));
  await rule('mode', () => modeFinding(deps.d, sinceTs), true);
  await rule('secrets', () => secretsFinding(deps.d, sinceTs), true);
  if (deps.tripwires) await rule('tripwire', () => tripwireFindings(deps.d, deps.tripwires!(), sites, sinceTs), true);
  if (agentUp) await rule('update', async () => updateFinding(await deps.updateStatus()));
  if (agentUp) await rule('waf', async () => wafFinding(await deps.updateStatus(), now));
  await rule('newCountry', () => newCountryFindings(deps.d, sinceTs, now, (id) => sites.find((s) => s.id === id)?.domains[0] ?? null), true);
  // webhook paths: read only while a channel wants to know
  if (sitesOk && wanted('hook_new_sender')) await rule('hookSender', async () => {
    await readHookSenders(deps.d, sites, deps.ownAddresses?.() ?? [], now);
    return hookSenderFindings(deps.d, sites, now);
  });
  if (wanted('hook_refused')) await rule('hookRefused', () => {
    if (!sitesOk) throw new Error('sites');
    return hookRefusedFindings(deps.d, sites, sinceTs, deps.readMode().mode);
  }, true);
  if (deps.forward) await rule('forward', () => forwardFinding(deps.forward!(), now));
  await rule('login', () => loginFinding(deps.d, t, now));
  if (deps.attack) await rule('attack', () => attackFinding(deps.attack!()));
  if (deps.failover) await rule('failover', () => failoverFinding(deps.failover!()));
  // works on the stored result of the last check (lib/vulns-run.ts); without the site list nobody knows which targets are in use
  if (sitesOk) await rule('vulnerabilities', () => vulnFindings(deps.d, sites));
  if (agentUp && deps.backup) await rule('backup', async () => backupFinding(await deps.backup!(), now));
  return { findings, sinceOk };
}

/** Sends the due rows, at most MAX_CONCURRENT at a time, starting the next one as soon as a slot frees. Resolves when every
 *  started delivery is done and nothing is left to start, or at the deadline: then nothing more is started (a delivery still
 *  running records its result later). */
function runDeliveries(deps: TickDeps, channels: readonly Channel[], now: number, deadlineMs: number): Promise<void> {
  const { d, state } = deps;
  const byId = new Map(channels.filter((c) => c.enabled).map((c) => [c.id, c]));
  const queue = dueDeliveries(d, now).filter((r) => byId.has(r.channel_id) && !state.inFlight.has(r.id));
  if (!queue.length) return Promise.resolve();
  const finish = (id: number, result: DeliverResult) => {
    try { recordResult(d, id, result, (deps.clock ?? Date.now)()); } catch { /* the database may be closed at shutdown */ }
  };
  return new Promise<void>((resolve) => {
    let running = 0, stopped = false;
    const timer = setTimeout(() => { stopped = true; resolve(); }, deadlineMs);
    const done = () => { clearTimeout(timer); resolve(); };
    const one = async (row: NotificationRow, channel: Channel) => {
      let result: DeliverResult;
      try {
        const msg = JSON.parse(row.payload) as NotifyMessage;
        result = await deps.deliver(channel, deps.secret(channel.id), msg);
      } catch { result = { ok: false, category: 'rejected' }; }
      finally { state.inFlight.delete(row.id); }
      if (!result.ok) logOnce(deps, `deliver:${channel.id}:${result.category}`, `[notify] delivery to "${channel.name}" failed: ${result.category}`);
      finish(row.id, result);
    };
    const pump = () => {
      while (!stopped && queue.length && state.inFlight.size < MAX_CONCURRENT) {
        const row = queue.shift() as NotificationRow;
        if (state.inFlight.has(row.id)) continue;
        state.inFlight.add(row.id);
        running++;
        void one(row, byId.get(row.channel_id) as Channel).catch(() => { /* one() reports its own failures */ }).finally(() => { running--; pump(); });
      }
      // all done, or nothing can start now (every slot taken by deliveries of an earlier tick): the rest waits for the next tick
      if (!stopped && running === 0) { stopped = true; done(); }
    };
    pump();
  });
}

/** one tick; `now` in ms. Never throws. */
export async function runTick(deps: TickDeps, now: number): Promise<void> {
  const { d } = deps;
  try {
    const { channels, thresholds } = deps.config();
    const enabled = channels.filter((c) => c.enabled);
    const stored = Number(readSetting(d, LAST_TICK_KEY));
    // first run ever: now, so that old history is not announced
    const prev = Number.isFinite(stored) && stored > 0 && stored <= now ? stored : now;
    failOrphans(d, channels, deps.state.inFlight);
    let advance = true;
    if (enabled.length) {
      const { findings, sinceOk } = await evaluate(deps, thresholds, now, prev, (e) => enabled.some((c) => c.events.includes(e)));
      advance = sinceOk;
      enqueue(d, bundleNewCountries(bundleVulnerabilities(applyFindings(d, findings, now))), enabled, now);
      flushQuiet(d, enabled, new Date(prev), new Date(now));
    } else deps.state.downSince.clear();
    if (advance) writeSetting(d, LAST_TICK_KEY, String(now));
    if (now - deps.state.lastCleanup >= CLEANUP_EVERY_MS) {
      deps.state.lastCleanup = now;
      d.prepare("DELETE FROM notifications WHERE ts < ? AND result NOT IN ('pending', 'held')").run(now - deps.keepEventsDays() * DAY);
    }
    await runDeliveries(deps, channels, now, deps.deadlineMs ?? TICK_DEADLINE_MS);
  } catch (e) {
    try { logOnce(deps, `tick:${errorKind(e)}`, `[notify] tick failed: ${errorKind(e)}`); } catch { /* never throws */ }
  }
}

// ── the real thing ─────────────────────────────────────────────

/** the dashboard's own HTTPS certificate (the one launch.mjs serves), when one is configured and readable */
export function dashboardCert(env: Record<string, string | undefined> = process.env): { name: string; notAfter: number }[] {
  // launch.mjs serves HTTPS only with MONITOR_HOSTNAME set and the certificate present
  if (!(env.MONITOR_HOSTNAME ?? '').trim()) return [];
  const file = env.MONITOR_TLS_CERT || '/cordon/certs/monitor/fullchain.pem';
  try {
    const notAfter = Date.parse(new crypto.X509Certificate(readRegularFileSync(file, 1024 * 1024)).validTo);
    return Number.isFinite(notAfter) ? [{ name: DASHBOARD_CERT, notAfter }] : [];
  } catch { return []; }
}

function readJson<T>(file: string): T | null {
  try { return JSON.parse(readRegularFileSync(file, 1024 * 1024)) as T; } catch { return null; }
}

type G = { __cordonNotify?: { busy: boolean; timer: ReturnType<typeof setInterval>; state: EngineState } };
const g = globalThis as G;

/** starts the 60 s tick once per process (first run after 30 s); not for demo mode (instrumentation.ts) */
export function startNotifications(): void {
  if (g.__cordonNotify) return;
  const state = newEngineState();
  const tick = async () => {
    const me = g.__cordonNotify;
    if (!me || me.busy) return;
    me.busy = true;
    try {
      const [{ db, setting }, { readConfig, channelSecret }, control, view, paths, settings] = await Promise.all([
        import('../db'), import('./config'), import('../control'), import('../sites-view'), import('../paths'), import('../settings-store'),
      ]);
      const { deliver } = await import('./deliver');
      const failover = await import('../failover-store');
      const { readDetectFile } = await import('../detect-file');
      const { readProtectFile } = await import('../protect-file');
      const forward = await import('../forward-store');
      const { readCerts } = await import('./rules');
      await runTick({
        d: db(), state,
        config: () => readConfig(setting),
        secret: (id) => channelSecret(id),
        health: () => readJson<Health>(path.join(paths.CORDON_CONTROL, 'health.json')),
        renewals: () => readJson<RenewalsFile>(path.join(paths.CORDON_CONTROL, 'renewals.json')),
        certs: (siteIds) => [...readCerts({ main: paths.CORDON_CERTS, sites: paths.CORDON_SITECERTS, siteIds }), ...dashboardCert()],
        sites: () => {
          // a list that could not be read throws: the rule fails and nothing is forgotten
          const list = view.readSitesFileStrict();
          if (!list) throw new Error('sites');
          return list.map((s) => ({ id: s.id, enabled: s.enabled, domains: s.domains, cert: s.cert, hooks: s.special.filter((x) => x.kind === 'webhook').map((x) => x.path) }));
        },
        serviceStatus: () => control.serviceStatus(),
        updateStatus: () => control.updateStatus(),
        readMode: () => control.readMode(),
        certJobs: async () => {
          const r = await control.agent<{ jobs?: CertJobRef[] }>('GET', '/sites/cert-jobs', undefined, 15000);
          if (!r.ok || !Array.isArray(r.data.jobs)) throw new Error('agent');
          return r.data.jobs;
        },
        deliver: (c, secret, msg) => deliver(c, secret, msg),
        attack: () => {
          const v = readProtectFile();
          return v && { on: !!v.attack, auto: v.attack?.auto === true };
        },
        failover: () => {
          const c = failover.readFailoverConfig(db());
          return { enabled: c.enabled, line: failover.readFailoverState(db()).line };
        },
        backup: () => control.backupStatus(),
        tripwires: () => readDetectFile()?.set.tripwires ?? [],
        forward: () => { const { failSince, lastOk } = forward.readForwardState(db()); return { enabled: forward.readForward(db()).enabled, failSince, lastOk }; },
        ownAddresses: () => settings.monitorSettings().ownAddresses,
        keepEventsDays: () => settings.monitorSettings().keepEventsDays,
        log: (l) => console.warn(l),
      }, Date.now());
    } catch (e) {
      console.error('[notify] tick failed:', errorKind(e));
    } finally { me.busy = false; }
  };
  g.__cordonNotify = { busy: false, state, timer: setInterval(() => void tick(), TICK_MS) };
  g.__cordonNotify.timer.unref?.();
  setTimeout(() => void tick(), FIRST_TICK_MS).unref?.();
}
