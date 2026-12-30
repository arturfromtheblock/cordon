// State of the notification engine: turns findings (rules.ts) into transitions, keeps the queue of messages and the retry
// schedule. Everything takes the database and `now` (ms) explicitly; nothing here reads the clock.
//
// Key of a finding: event + '|' + (subject ?? ''). Rules of rules.ts (header there): active = the condition holds, an
// explicit inactive finding = positively fine, NO finding = cannot judge: never a recovery, the state stays as it was.
//   - target_down, service_down, cert_expiring: raised when they become active, `recovered` on the explicit inactive
//     finding; cert_expiring also gives a `reminder` at most once per 24 hours while active.
//   - cert_renew_failed, update_available: raised once, no recovery message; the state clears silently on inactive so a
//     later occurrence raises again. The inactive update_available finding has no subject and clears all its keys.
//   - attack_spike, login_failures: momentary, rules emit active each time the condition holds. Raised, then not again
//     within 1 hour of the last message even when it clears and recurs (a spike that lasts longer repeats hourly).
//   - tripwire_hit: the same pause, per tripwire.
//   - dns_failover: raised when the record moves to the failover line, `recovered` when it is back on the main line.
//   - attack_mode: raised when the attack mode (Bans › Attack protection) comes on, `recovered` when it is off again.
//   - backup_overdue: raised when the last good backup is older than two days, `recovered` when one worked again.
//   - waf_update_failed: raised when the nginx/WAF update was refused, `recovered` when a later one went through.
//   - app_vulnerability: one key per app and vulnerability, a second one once it is known to be exploited (vuln-rule.ts);
//     raised once, clears silently. New ones of one app are joined into one message (bundleVulnerabilities).
//   - mode_changed: every change has its own key (subject = audit id), raised once and never again; the rows stay
//     (one small row per change) so the same change is not raised twice across ticks or restarts.
//   - secrets_exported: like mode_changed; raised for every complete export of the settings (Settings › Backup).
//   - login_new_country: like mode_changed, one key per finding; several of one site are joined, a flood pauses for an hour
//     (login-rule.ts).
//   - hook_new_sender, hook_refused: the same pause, per site; new senders that come meanwhile are in the next message
//     (lib/hook-senders.ts).
//   - forward_failed: raised after one hour without connection to the log receiver, `recovered` when it works again.
import type { DatabaseSync } from 'node:sqlite';
import { makeT } from '../i18n/index.ts';
import { immediate } from '../tx.ts';
import { URGENT, type Channel, type EventKey, type Finding } from './config.ts';
import type { DeliverResult } from './deliver.ts';
import { buildMessage } from './message.ts';
import { inQuiet } from './quiet.ts';

export interface Transition { finding: Finding; kind: 'raised' | 'recovered' | 'reminder' }
export interface NotificationRow {
  id: number; ts: number; event: string; subject: string | null; channel_id: string; channel_name: string; kind: string;
  recovered: number; attempts: number; next_try: number | null; result: 'pending' | 'sent' | 'failed' | 'held'; error: string | null; payload: string;
}

const HOUR = 3600000, DAY = 24 * HOUR;
export const REMINDER_MS = DAY;
export const PAUSE_MS = HOUR;
/** wait before the 2nd, 3rd and 4th attempt (after the 1st, 2nd and 3rd failure); a 4th failure ends it as `failed` */
export const RETRY_MS = [60000, 5 * 60000, 15 * 60000] as const;
const WITH_RECOVERY: ReadonlySet<EventKey> = new Set(['target_down', 'service_down', 'cert_expiring', 'dns_failover', 'backup_overdue', 'waf_update_failed', 'forward_failed', 'attack_mode']);
/** every finding is its own key: raised once, never again, no recovery */
const ONE_OFF: ReadonlySet<EventKey> = new Set(['mode_changed', 'login_new_country', 'secrets_exported']);
const PAUSED: ReadonlySet<EventKey> = new Set(['attack_spike', 'login_failures', 'tripwire_hit', 'hook_new_sender', 'hook_refused']);

export const stateKey = (f: Pick<Finding, 'event' | 'subject'>): string => `${f.event}|${f.subject ?? ''}`;

interface StateRow { key: string; active: number; since: number; last_sent: number | null; data: string }

/** Applies findings to alert_state in one transaction and returns what must be announced. */
export function applyFindings(d: DatabaseSync, findings: readonly Finding[], now: number): Transition[] {
  return immediate(d, () => {
    const out: Transition[] = [];
    const get = d.prepare('SELECT key, active, since, last_sent, data FROM alert_state WHERE key = ?');
    const put = d.prepare(`INSERT INTO alert_state(key, event, subject, active, since, last_sent, data) VALUES (?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(key) DO UPDATE SET active = excluded.active, since = excluded.since, last_sent = excluded.last_sent, data = excluded.data`);
    const setActive = d.prepare('UPDATE alert_state SET active = 0 WHERE key = ?');
    const touch = d.prepare('UPDATE alert_state SET data = ?, last_sent = ? WHERE key = ?');
    for (const f of findings) {
      const key = stateKey(f);
      const row = get.get(key) as StateRow | undefined;
      const data = JSON.stringify(f.data);
      if (f.active) {
        if (ONE_OFF.has(f.event)) {
          if (!row) { put.run(key, f.event, f.subject, 1, now, now, data); out.push({ finding: f, kind: 'raised' }); }
        } else if (PAUSED.has(f.event)) {
          if (!row || row.last_sent === null || now - row.last_sent >= PAUSE_MS) {
            put.run(key, f.event, f.subject, 1, row?.active ? row.since : now, now, data);
            out.push({ finding: f, kind: 'raised' });
          } else put.run(key, f.event, f.subject, 1, row.active ? row.since : now, row.last_sent, data);
        } else if (!row || !row.active) {
          put.run(key, f.event, f.subject, 1, now, now, data);
          out.push({ finding: f, kind: 'raised' });
        } else if (f.event === 'cert_expiring' && now - (row.last_sent ?? row.since) >= REMINDER_MS) {
          touch.run(data, now, key);
          out.push({ finding: f, kind: 'reminder' });
        } else touch.run(data, row.last_sent, key);
        continue;
      }
      // explicit inactive finding: positively known fine
      if (f.event === 'update_available' && f.subject === null) {
        d.prepare("UPDATE alert_state SET active = 0 WHERE event = 'update_available' AND active = 1").run();
        continue;
      }
      if (!row || !row.active || ONE_OFF.has(f.event)) continue;
      // one row per vulnerability and version of an app: gone ones would pile up, and without a row a relapse is raised as well
      if (f.event === 'app_vulnerability') { d.prepare('DELETE FROM alert_state WHERE key = ?').run(key); continue; }
      setActive.run(key);
      if (WITH_RECOVERY.has(f.event)) {
        let before: Finding['data'] = {};
        try { before = JSON.parse(row.data) as Finding['data']; } catch { /* the recovery then carries only the new data */ }
        out.push({ finding: { ...f, data: { ...before, ...f.data } }, kind: 'recovered' });
      }
    }
    return out;
  });
}

/** One notifications row per transition and per enabled channel that listens to the event. The message is built now, in the
 *  channel's language, and stored in `payload` so that every retry sends exactly the same content. Inside the channel's quiet
 *  window non-urgent events are stored as `held` (see quiet.ts), urgent ones are sent. */
export function enqueue(d: DatabaseSync, transitions: readonly Transition[], channels: readonly Channel[], now: number): void {
  if (!transitions.length) return;
  const at = new Date(now);
  const insert = d.prepare(`INSERT INTO notifications(ts, event, subject, channel_id, channel_name, kind, recovered, attempts, next_try, result, error, payload)
    VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, ?, NULL, ?)`);
  immediate(d, () => {
    for (const c of channels) {
      if (!c.enabled) continue;
      const { t } = makeT(c.lang);
      const quiet = inQuiet(c.quiet, at);
      for (const tr of transitions) {
        const ev = tr.finding.event;
        if (!c.events.includes(ev)) continue;
        const held = quiet && !URGENT.has(ev);
        insert.run(now, ev, tr.finding.subject, c.id, c.name, c.kind, tr.kind === 'recovered' ? 1 : 0,
          held ? null : now, held ? 'held' : 'pending', JSON.stringify(buildMessage(t, tr, now)));
      }
    }
  });
}

/** pending rows whose time has come: urgent events first (URGENT), then oldest first */
export function dueDeliveries(d: DatabaseSync, now: number): NotificationRow[] {
  const urgent = [...URGENT];
  return d.prepare(`SELECT * FROM notifications WHERE result = 'pending' AND (next_try IS NULL OR next_try <= ?)
    ORDER BY CASE WHEN event IN (${urgent.map(() => '?').join(', ')}) THEN 0 ELSE 1 END, id`).all(now, ...urgent) as unknown as NotificationRow[];
}

/** Forgets the state of subjects that no longer exist, without any message: target_down of a site id that is not in `siteIds`,
 *  cert_expiring and cert_renew_failed of a site certificate not in `certIds` (site gone, disabled or using the shared
 *  certificate). The fixed certificates (names starting with "_") are kept. Call only after the site list was read. */
export function forgetSubjects(d: DatabaseSync, siteIds: readonly string[], certIds: readonly string[]): void {
  immediate(d, () => {
    const sites = new Set(siteIds), certs = new Set(certIds);
    const rows = d.prepare("SELECT key, event, subject FROM alert_state WHERE event IN ('target_down', 'cert_expiring', 'cert_renew_failed')")
      .all() as { key: string; event: string; subject: string | null }[];
    const del = d.prepare('DELETE FROM alert_state WHERE key = ?');
    for (const r of rows) {
      const s = r.subject ?? '';
      const gone = r.event === 'target_down' ? !sites.has(s) : !s.startsWith('_') && !certs.has(s);
      if (gone) del.run(r.key);
    }
  });
}

/** Records the outcome of one attempt on a pending row: ok = sent; a failure schedules the next attempt after 1, 5 and
 *  15 minutes, the fourth failure ends as `failed`; `blocked` and `not_configured` are permanent and end as `failed` at once. The error is the category of the failure only. Finished rows stay as they are. */
export function recordResult(d: DatabaseSync, id: number, result: DeliverResult, now: number): void {
  immediate(d, () => {
    const row = d.prepare("SELECT attempts FROM notifications WHERE id = ? AND result = 'pending'").get(id) as { attempts: number } | undefined;
    if (!row) return;
    const attempts = row.attempts + 1;
    if (result.ok) {
      d.prepare("UPDATE notifications SET result = 'sent', attempts = ?, next_try = NULL, error = NULL WHERE id = ?").run(attempts, id);
    } else if (attempts > RETRY_MS.length || result.category === 'blocked' || result.category === 'not_configured') {
      d.prepare("UPDATE notifications SET result = 'failed', attempts = ?, next_try = NULL, error = ? WHERE id = ?").run(attempts, result.category, id);
    } else {
      d.prepare("UPDATE notifications SET attempts = ?, next_try = ?, error = ? WHERE id = ?").run(attempts, now + RETRY_MS[attempts - 1], result.category, id);
    }
  });
}
