// Notification rules: one pure function per event, each turning an observation into Finding[] (types in config.ts).
// Pure given their inputs: `now` is a parameter, nothing here reads the clock or the environment; the database
// functions take a DatabaseSync, readCerts is the only function that does file I/O.
//
// CONVENTION (Task 5's state logic relies on it), the same in every function:
//   - active: true   the condition holds now
//   - active: false  the subject is POSITIVELY known to be fine (a recovery may be derived from it)
//   - no finding     the subject cannot be judged (stale or missing health file, state "unknown", container not yet
//                    down long enough, agent unreachable, a job still running, a site that is disabled or gone,
//                    nginx stopped on purpose in mode "off"). "No finding" is NEVER a recovery: the engine must keep
//                    the previous state of that key and only act on explicit findings.
//   - update_available: active carries the newer version as `subject` (each version is its own key); the inactive
//                    finding has subject null and means "no newer version" – it clears every update_available key.
//   - attack_spike has two subjects, 'waf_blocks' and 'new_bans'; the pause after a spike is the engine's job.
//   - mode_changed is a one-off event: every successful switch since sinceTs is returned as active, subject = the
//                    audit row id (each change is its own key); there is no inactive form.
//   - tripwire_hit is momentary: active for every tripwire used since sinceTs; there is no inactive form.
import type { DatabaseSync } from 'node:sqlite';
import crypto from 'node:crypto';
import path from 'node:path';
import { readRegularFileSync } from '../safe-file.ts';
import { newerVersion, newImages, parseVersion, type UpdateStatus } from '../updates.ts';
import { backupOverdue, type BackupStatus } from '../backup.ts';
import { parseWafAuto, wafFailed } from '../waf-auto.ts';
import type { Finding, Thresholds } from './config.ts';
import { RULE_TRIPWIRE } from '../detect-limits.ts';
import { matchName } from '../detect.ts';

const MIN = 60000, DAY = 86400000;
/** health.json older than this is not evidence of anything (the agent writes it every few seconds) */
export const HEALTH_MAX_AGE_MS = 5 * MIN;
/** window of the dashboard sign-in rule (there is no setting for it) */
export const LOGIN_WINDOW_MIN = 15;
/** name of the nginx container: stopped on purpose in mode "off" */
export const NGINX_CONTAINER = 'cordon-nginx';
/** audit action label of a mode switch is "Mode: <Label>" (app/api/control/route.ts); target holds the mode */
const MODE_ACTION_LIKE = 'Mode: %';

export interface HealthEntry { state: 'up' | 'down' | 'unknown'; fails: number; since: string; status: number | null; ms: number | null; checked: string }
export interface Health { version: number; written: string; sites: Record<string, HealthEntry> }
/** a site as the rules need it; `cert` 'own' = the site has its own certificate (absent = the shared one) */
export interface SiteRef { id: string; enabled: boolean; domains: string[]; cert?: 'shared' | 'own';
  /** webhook paths (lib/hook-senders.ts) */
  hooks?: string[] }
/** names of the fixed certificates; they start with "_" because a site id must start with a letter, so they never collide */
export const MAIN_CERT = '_main';
export const DASHBOARD_CERT = '_dashboard';
/** the sites whose own certificate is in use (enabled, cert 'own'): only these are watched for expiry and renewal */
export const certSiteIds = (sites: readonly SiteRef[]): string[] => sites.filter((s) => s.enabled && s.cert === 'own').map((s) => s.id);

/** a timestamp from health.json: a finite ms value no more than 5 minutes old and not in the future, else null */
function freshMs(iso: unknown, now: number): number | null {
  const ms = typeof iso === 'string' ? Date.parse(iso) : NaN;
  return Number.isFinite(ms) && ms <= now && now - ms <= HEALTH_MAX_AGE_MS ? ms : null;
}

/** target_down per enabled site, decided from the agent's count of failed checks in a row: `fails` at the targetFails threshold
 *  or more = active; state "up" (below the threshold) = inactive; anything else (unknown, down below the threshold) = nothing */
export function targetFindings(health: Health | null, sites: readonly SiteRef[], t: Pick<Thresholds, 'targetFails'>, now: number): Finding[] {
  if (!health || health.version !== 1 || !health.sites || typeof health.sites !== 'object' || freshMs(health.written, now) === null) return [];
  const out: Finding[] = [];
  for (const s of sites) {
    if (!s.enabled) continue;
    const e = Object.hasOwn(health.sites, s.id) ? health.sites[s.id] : undefined;
    if (!e || freshMs(e.checked, now) === null) continue;
    const name = s.domains[0] ?? s.id;
    const fails = typeof e.fails === 'number' && Number.isFinite(e.fails) ? e.fails : 0;
    if (fails >= t.targetFails) {
      const since = Date.parse(e.since);
      out.push({ event: 'target_down', subject: s.id, active: true, data: {
        name, fails, since: Number.isFinite(since) ? since : now, ...(typeof e.status === 'number' ? { status: e.status } : {}) } });
    } else if (e.state === 'up') out.push({ event: 'target_down', subject: s.id, active: false, data: { name } });
  }
  return out;
}

/** cert_expiring: active at certDays or fewer left (also when expired); subject = certificate name (MAIN_CERT, DASHBOARD_CERT or a site id) */
export function certFindings(certs: readonly { name: string; notAfter: number }[], t: Thresholds, now: number): Finding[] {
  return certs.map((c) => {
    const left = c.notAfter - now;
    return { event: 'cert_expiring', subject: c.name, active: left <= t.certDays * DAY,
      data: { days: Math.max(0, Math.ceil(left / DAY)), expired: left <= 0 ? 1 : 0 } };
  });
}

/** the leaf certificate's expiry: `main` is the folder with fullchain.pem (name MAIN_CERT), `sites` the folder with one
 *  folder per site id (name = id). Missing, unreadable or invalid files give no entry. */
export function readCerts(dirs: { main?: string; sites?: string; siteIds?: readonly string[] }): { name: string; notAfter: number }[] {
  const out: { name: string; notAfter: number }[] = [];
  const one = (name: string, file: string) => {
    try {
      const notAfter = Date.parse(new crypto.X509Certificate(readRegularFileSync(file, 1024 * 1024)).validTo);
      if (Number.isFinite(notAfter)) out.push({ name, notAfter });
    } catch { /* no entry */ }
  };
  if (dirs.main) one(MAIN_CERT, path.join(dirs.main, 'fullchain.pem'));
  if (dirs.sites) for (const id of dirs.siteIds ?? []) if (/^[a-z][a-z0-9-]{0,30}$/.test(id)) one(id, path.join(dirs.sites, id, 'fullchain.pem'));
  return out;
}

export interface CertJobRef { site: string; state: 'running' | 'ok' | 'failed' | 'timeout'; started: string; finished: string | null }
export interface RenewalsFile { version?: number; certs?: Record<string, { ok?: unknown; at?: unknown; error?: unknown }> }
/** cert_renew_failed from two sources: the agent's certificate jobs (GET /sites/cert-jobs) and control/renewals.json (outcome
 *  of the agent's automatic 12-hourly renewal per certificate, null when missing or unparseable). The newest outcome per
 *  certificate wins: failed/timeout = active, ok = inactive; running, unparseable or older than sinceTs = nothing. */
export function renewFindings(jobs: readonly CertJobRef[], renewals: RenewalsFile | null, sinceTs: number): Finding[] {
  type Outcome = { at: number; ok: boolean };
  const newest = new Map<string, Outcome>();
  const offer = (name: string, o: Outcome) => {
    const cur = newest.get(name);
    if (Number.isFinite(o.at) && (!cur || o.at > cur.at)) newest.set(name, o);
  };
  const running = new Set<string>();
  for (const j of jobs) {
    if (j.state === 'running') { running.add(j.site); continue; }
    offer(j.site, { at: Date.parse(j.finished ?? j.started), ok: j.state === 'ok' });
  }
  const certs = renewals && renewals.version === 1 && renewals.certs && typeof renewals.certs === 'object' ? renewals.certs : {};
  for (const [name, e] of Object.entries(certs)) {
    if (e && typeof e.ok === 'boolean' && typeof e.at === 'string') offer(name, { at: Date.parse(e.at), ok: e.ok });
  }
  const out: Finding[] = [];
  for (const [name, o] of newest) {
    if (running.has(name) || o.at < sinceTs) continue;
    out.push(o.ok ? { event: 'cert_renew_failed', subject: name, active: false, data: { site: name } }
      : { event: 'cert_renew_failed', subject: name, active: true, data: { site: name, at: o.at } });
  }
  return out;
}

export interface ContainerRef { name: string; exists: boolean; running: boolean; health: string | null }
/** service_down per container: not running, or running but unhealthy, for serviceSeconds or more (downSince = ms since it
 *  was first seen in that state, kept by the caller) = active; running and healthy (or without health check) = inactive;
 *  health "starting" = nothing. Not yet long enough, unseen, absent, agent error, nginx stopped in mode off = nothing. */
export function serviceFindings(status: { containers: readonly ContainerRef[]; error: string | null }, mode: string,
  downSince: ReadonlyMap<string, number>, t: Thresholds, now: number): Finding[] {
  if (status.error) return [];
  const out: Finding[] = [];
  for (const c of status.containers) {
    if (!c.exists) continue;
    const unhealthy = c.running && c.health === 'unhealthy';
    if (c.running && !unhealthy) {
      if (c.health !== 'starting') out.push({ event: 'service_down', subject: c.name, active: false, data: {} });
      continue;
    }
    if (!c.running && mode === 'off' && c.name === NGINX_CONTAINER) continue;
    const since = downSince.get(c.name);
    if (since === undefined || now - since < t.serviceSeconds * 1000) continue;
    out.push({ event: 'service_down', subject: c.name, active: true,
      data: { seconds: Math.floor((now - since) / 1000), ...(unhealthy ? { unhealthy: 1 } : {}) } });
  }
  return out;
}

/** attack_spike: requests blocked by the WAF (http_code 403, each request once – as the dashboard counts them) and new
 *  Fail2Ban bans (action 'ban', not 'restore') inside the last spikeMinutes; active at the threshold or more */
export function spikeFinding(d: DatabaseSync, t: Thresholds, now: number): Finding[] {
  const from = now - t.spikeMinutes * MIN;
  const blocks = (d.prepare('SELECT COUNT(DISTINCT CASE WHEN http_code = 403 THEN unique_id END) AS n FROM waf WHERE ts >= ?').get(from) as { n: number }).n;
  const bans = (d.prepare("SELECT COUNT(*) AS n FROM f2b_events WHERE action = 'ban' AND ts >= ?").get(from) as { n: number }).n;
  return [
    { event: 'attack_spike', subject: 'waf_blocks', active: blocks >= t.wafBlocks, data: { count: blocks, minutes: t.spikeMinutes } },
    { event: 'attack_spike', subject: 'new_bans', active: bans >= t.newBans, data: { count: bans, minutes: t.spikeMinutes } },
  ];
}

/** mode_changed: successful mode switches in the audit table since sinceTs (oldest first; with more than 20 the newest ones, the last switch is
 *  the one in force) */
export function modeFinding(d: DatabaseSync, sinceTs: number): Finding[] {
  const rows = d.prepare(`SELECT id, actor, target, reason FROM audit WHERE ts >= ? AND ok = 1 AND action LIKE '${MODE_ACTION_LIKE}'
    ORDER BY ts DESC, id DESC LIMIT 20`).all(sinceTs).reverse() as { id: number; actor: string; target: string | null; reason: string | null }[];
  return rows.map((r) => ({ event: 'mode_changed' as const, subject: String(r.id), active: true,
    data: { mode: r.target ?? '', actor: r.actor, reason: r.reason ?? '' } }));
}

/** secrets_exported: complete exports of the settings since sinceTs, from the action log like mode_changed */
export function secretsFinding(d: DatabaseSync, sinceTs: number): Finding[] {
  const rows = d.prepare("SELECT id, ts, actor FROM audit WHERE ts >= ? AND ok = 1 AND action = 'Settings exported with access data' ORDER BY ts DESC, id DESC LIMIT 20").all(sinceTs).reverse() as { id: number; ts: number; actor: string }[];
  return rows.map((r) => ({ event: 'secrets_exported' as const, subject: String(r.id), active: true, data: { actor: r.actor, at: r.ts } }));
}

/** update_available: the newest tag newer than the running version (subject = version), else newer base images (subject
 *  'images:<sorted names joined by ,>', so each distinct set notifies once), else inactive (see the header). A last check that
 *  failed, or none yet, says nothing. */
export function updateFinding(status: UpdateStatus | null): Finding[] {
  const v = status?.versions;
  if (!v || !v.checkedAt || v.failedAt) return [];
  const newer = parseVersion(v.current) ? newerVersion(v.current, v.tags) : null;
  if (newer) return [{ event: 'update_available', subject: newer, active: true, data: { version: newer } }];
  const images = [...newImages(status)].sort();
  if (images.length) return [{ event: 'update_available', subject: `images:${images.join(',')}`, active: true, data: { images: images.join(',') } }];
  return parseVersion(v.current) ? [{ event: 'update_available', subject: null, active: false, data: {} }] : [];
}

/** dns_failover: the DNS failover record points at the failover line = active, at the main line = inactive. Switched off,
 *  or the record unknown or on neither address: nothing (cannot judge). */
export function failoverFinding(f: { enabled: boolean; line: 'main' | 'failover' | null } | null): Finding[] {
  if (!f || !f.enabled || f.line === null) return [];
  return [{ event: 'dns_failover', subject: null, active: f.line === 'failover', data: {} }];
}

/** attack_mode: on = active, off = inactive; not known (file unreadable): nothing */
export function attackFinding(a: { on: boolean; auto: boolean } | null): Finding[] {
  return a ? [{ event: 'attack_mode', subject: null, active: a.on, data: a.on ? { auto: a.auto ? 1 : 0 } : {} }] : [];
}

/** backup_overdue: set up, but the last good backup (or the setup, when there was none yet) is more than two days ago =
 *  active, a recent one = inactive. Not set up, agent not reachable or a time that cannot be judged: nothing. */
export function backupFinding(s: BackupStatus | null, now: number): Finding[] {
  const late = backupOverdue(s, now);
  return late === null ? [] : [{ event: 'backup_overdue', subject: null, active: late, data: {} }];
}

/** waf_update_failed: the last update of the nginx/WAF image was refused or failed = active, went through = inactive. No result
 *  yet, or no internet and the next try is still to come: nothing. */
export function wafFinding(status: UpdateStatus | null, now: number): Finding[] {
  const w = parseWafAuto(status?.waf);
  const failed = wafFailed(w, now);
  return failed === null ? [] : [{ event: 'waf_update_failed', subject: null, active: failed, data: failed ? { code: w!.result!.code } : {} }];
}

/** login_failures: failed dashboard sign-ins in the last 15 minutes; active at loginFails or more */
export function loginFinding(d: DatabaseSync, t: Thresholds, now: number): Finding[] {
  const n = (d.prepare('SELECT COUNT(*) AS n FROM login_failures WHERE ts >= ?').get(now - LOGIN_WINDOW_MIN * MIN) as { n: number }).n;
  return [{ event: 'login_failures', subject: null, active: n >= t.loginFails, data: { count: n, minutes: LOGIN_WINDOW_MIN } }];
}

/** a line can reach the database a little after the time it carries: hits this much older than the last tick still count
 *  (the engine's pause keeps them from being announced twice) */
export const TRIPWIRE_SLACK_MS = 5 * MIN;
/** tripwire_hit: WAF hits of rule 12101 since sinceTs, one finding per tripwire (subject = its name) with note, site and
 *  number of tries. Only configured names and known site ids get in, nothing of the request. A hit no current tripwire
 *  explains (removed since) has subject null and an empty name. */
export function tripwireFindings(d: DatabaseSync, wires: readonly { name: string; note: string }[], sites: readonly SiteRef[], sinceTs: number): Finding[] {
  const rows = d.prepare('SELECT ts, ip, uri, data, matched FROM waf WHERE rule_id = ? AND ts >= ? ORDER BY ts DESC, id DESC')
    // all of them, one after the other: many tries at one name must not hide a try at another
    .iterate(RULE_TRIPWIRE, sinceTs - TRIPWIRE_SLACK_MS) as Iterable<{ ts: number; ip: string; uri: string | null; data: string | null; matched: string | null }>;
  // the audit log line has no host name: the access log line of the same address, path and moment does
  const host = d.prepare('SELECT host FROM requests WHERE ip = ? AND ts BETWEEN ? AND ? AND uri IS ? LIMIT 1');
  const out = new Map<string | null, Finding>();
  for (const r of rows) {
    const name = matchName(r.data, r.matched, wires.map((w) => w.name));
    const seen = out.get(name);
    if (seen) { seen.data.count = Number(seen.data.count) + 1; continue; }
    const h = (host.get(r.ip, r.ts - 2000, r.ts + 2000, r.uri) as { host: string | null } | undefined)?.host;
    out.set(name, { event: 'tripwire_hit', subject: name, active: true, data: { name: name ?? '', note: wires.find((w) => w.name === name)?.note ?? '',
      site: sites.find((s) => h && s.domains.includes(h))?.id ?? '', count: 1 } });
  }
  return [...out.values()];
}
