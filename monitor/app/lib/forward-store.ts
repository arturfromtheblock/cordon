// Stored parts of the log forwarding: the settings (forward:config), the state (forward:state: position per source, last
// success, failure and next try) and how a database row becomes a syslog entry. The position is the id of the last row the
// receiver has taken, so an outage or a restart loses nothing as long as the rows exist (retention: Settings › System ›
// Monitor). Functions take a DatabaseSync. Tested in test/forward.test.ts.
import net from 'node:net';
import type { DatabaseSync } from 'node:sqlite';
import { requireActiveAdmin } from './admin-rules.ts';
import { RULE_DECOY_NAME, RULE_TRIPWIRE } from './detect-limits.ts';
import { emailOk } from './email.ts';
import { DEFAULT_FORWARD, FORWARD_KINDS, checkForward, maskSegment, pathOnly, sourcesOf, type Entry, type ForwardConfig, type ForwardError, type ForwardKind, type ForwardSource } from './forward.ts';
import { immediate } from './tx.ts';

const CONFIG_KEY = 'forward:config', STATE_KEY = 'forward:state';
export interface ForwardState {
  cursors: Partial<Record<ForwardSource, number>>;
  lastOk: number | null; error: ForwardError | null; errorAt: number | null;
  /** first failure since the last success */
  failSince: number | null; failures: number; retryAt: number | null;
  /** entries per batch, once a receiver turned out to be too slow for a full one (lib/forward-run.ts) */
  size?: number;
}
const EMPTY: ForwardState = { cursors: {}, lastOk: null, error: null, errorAt: null, failSince: null, failures: 0, retryAt: null };

export const TABLE: Record<ForwardSource, string> = { bans: 'f2b_events', waf: 'waf', signins: 'site_signins', audit: 'audit' };

const get = (d: DatabaseSync, key: string) => (d.prepare('SELECT value FROM settings WHERE key = ?').get(key) as { value: string } | undefined)?.value ?? null;
const put = (d: DatabaseSync, key: string, value: string) =>
  d.prepare('INSERT INTO settings(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value').run(key, value);
function json(raw: string | null): Record<string, unknown> {
  try { const v: unknown = JSON.parse(raw ?? ''); return v && typeof v === 'object' && !Array.isArray(v) ? v as Record<string, unknown> : {}; } catch { return {}; }
}

/** stored settings; whatever no longer passes the checks means off */
export function readForward(d: DatabaseSync): ForwardConfig {
  const r = checkForward(json(get(d, CONFIG_KEY)));
  return 'config' in r ? r.config : DEFAULT_FORWARD;
}
/** changes with every save: a result that belongs to older settings is not recorded */
export const forwardRev = (d: DatabaseSync): number => Number(json(get(d, CONFIG_KEY)).rev) || 0;
export function readForwardState(d: DatabaseSync): ForwardState {
  const s = json(get(d, STATE_KEY)) as Partial<ForwardState>;
  return { ...EMPTY, ...s, cursors: { ...(s.cursors ?? {}) } };
}
export const writeForwardState = (d: DatabaseSync, s: ForwardState): void => { put(d, STATE_KEY, JSON.stringify(s)); };

const maxId = (d: DatabaseSync, s: ForwardSource) => (d.prepare(`SELECT COALESCE(MAX(id), 0) AS n FROM ${TABLE[s]}`).get() as { n: number }).n;

/** something is no longer sent, and with the action log off the receiver does not read about it either */
export const hearsLess = (a: ForwardConfig, b: ForwardConfig): boolean => !b.kinds.actions && FORWARD_KINDS.some((k) => a.kinds[k] && !b.kinds[k]);

/** true when the lines go somewhere else than before */
export const movedTarget = (a: ForwardConfig, b: ForwardConfig) => a.host !== b.host || a.port !== b.port || a.transport !== b.transport || a.ca !== b.ca;

/** Saves checked settings; the actor must still be an active admin inside the same transaction. Switched on (or a kind added):
 *  starts with what happens from now on. A new target takes over what is still waiting. Returns the settings before. */
export function saveForward(d: DatabaseSync, actorId: number, c: ForwardConfig): ForwardConfig {
  return immediate(d, () => {
    requireActiveAdmin(d, actorId);
    const before = readForward(d), s = readForwardState(d);
    put(d, CONFIG_KEY, JSON.stringify({ ...c, rev: forwardRev(d) + 1 }));
    const cursors: ForwardState['cursors'] = {};
    if (c.enabled) for (const src of sourcesOf(c)) cursors[src] = (before.enabled ? s.cursors[src] : undefined) ?? maxId(d, src);
    const again = !c.enabled || !before.enabled || movedTarget(before, c);
    writeForwardState(d, again ? { ...EMPTY, cursors, lastOk: movedTarget(before, c) ? null : s.lastOk } : { ...s, cursors });
    // a raised "receiver not reachable" ends with the switch, not with a message that it works again
    if (!c.enabled) d.prepare("DELETE FROM alert_state WHERE event = 'forward_failed'").run();
    return before;
  });
}

/** SQLite gives the id of a deleted last row to the next one. Called right after rows were deleted (same turn, nothing can be
 *  added in between): a position beyond the last row goes back to it, so the next rows are not taken for sent ones. */
export function clampCursors(d: DatabaseSync): void {
  const s = readForwardState(d);
  let changed = false;
  for (const [src, pos] of Object.entries(s.cursors) as [ForwardSource, number][]) {
    const max = maxId(d, src);
    if (pos > max) { s.cursors[src] = max; changed = true; }
  }
  if (changed) writeForwardState(d, s);
}

const SIGN_IN = /^(?:Signed in|Sign-in |Passkey sign-in)/;
const auditWhere = (k: ForwardConfig['kinds']) => (k.actions ? '' : " AND (action LIKE 'Signed in%' OR action LIKE 'Sign-in %' OR action LIKE 'Passkey sign-in%')");

/** entries still waiting for the receiver */
export function backlog(d: DatabaseSync): number {
  const c = readForward(d), s = readForwardState(d);
  if (!c.enabled) return 0;
  let n = 0;
  for (const src of sourcesOf(c)) {
    const more = src === 'bans' ? " AND action IN ('ban', 'unban')" : src === 'audit' ? auditWhere(c.kinds) : '';
    n += (d.prepare(`SELECT COUNT(*) AS n FROM ${TABLE[src]} WHERE id > ?${more}`).get(s.cursors[src] ?? 0) as { n: number }).n;
  }
  return n;
}

const text = (v: unknown): string | null => (typeof v === 'string' && v !== '' ? v : null);
const ipOf = (...v: unknown[]): string | null => (v.find((x) => typeof x === 'string' && net.isIP(x) !== 0) as string | undefined) ?? null;
/** free text of the action log: what follows a "?" within a word is cut out, long random path segments are masked */
const noQuery = (v: unknown) => text(v)?.replace(/(?:\?|%3f)[^\s,;]+/gi, '?…').replace(/(?<=\/)[^\s/,;?#]+/g, maskSegment) ?? null;
/** changes to the traps of Bans › Detection: the target is the secret name, and an error of the agent can quote it */
const TRAP_ACTION = /^(?:Tripwire|Decoy names?)\b/i;
const TRAP_RULES: ReadonlySet<string> = new Set([RULE_DECOY_NAME, RULE_TRIPWIRE]);
const say = (...x: (string | null | false)[]) => x.filter(Boolean).join(' ');

/** one row → one entry; null = not forwarded (kinds decide for the action log) */
export function rowLine(src: ForwardSource, r: Record<string, unknown>, kinds: Pick<Record<ForwardKind, boolean>, 'signins' | 'actions'> = { signins: true, actions: true }): Entry | null {
  const ts = Number(r.ts), ip = ipOf(r.ip), cc = text(r.cc);
  if (src === 'bans') {
    if (r.action !== 'ban' && r.action !== 'unban') return null;
    const ban = r.action === 'ban';
    return { ts, sev: ban ? 4 : 6, msgid: ban ? 'BAN' : 'UNBAN', p: { id: `ban-${r.id}`, ip, country: cc, jail: text(r.jail) }, msg: say(ban ? 'banned' : 'ban ended', ip, `by ${text(r.jail)}`) };
  }
  if (src === 'waf') {
    // a hit of a trap: whoever reads the log must not learn the name, wherever the request carried it
    const blocked = r.http_code === 403, path = TRAP_RULES.has(String(r.rule_id)) ? null : pathOnly(r.uri);
    return { ts, sev: blocked ? 4 : 5, msgid: 'WAF',
      p: { id: `waf-${r.id}`, ip, country: cc, rule: text(r.rule_id), result: blocked ? 'blocked' : 'logged', status: r.http_code === null ? null : String(r.http_code), method: text(r.method), path, text: text(r.msg)?.slice(0, 200), severity: text(r.severity)?.slice(0, 16), request: text(r.unique_id) },
      msg: say(`firewall rule ${text(r.rule_id)?.slice(0, 20)}`, blocked ? 'blocked' : 'logged', ip) };
  }
  if (src === 'signins') {
    const ok = r.ok === 1;
    return { ts, sev: ok ? 6 : 4, msgid: 'SIGNIN', p: { id: `signin-${r.id}`, ip, country: cc, site: text(r.site), host: text(r.host), result: ok ? 'ok' : 'failed', status: String(r.status) },
      msg: say(ok ? 'signed in to' : 'sign-in failed at', text(r.site), ip && `from ${ip}`) };
  }
  const action = text(r.action) ?? '', signIn = SIGN_IN.test(action), ok = r.ok === 1;
  if (signIn ? !kinds.signins && !kinds.actions : !kinds.actions) return null;
  // the name typed at a failed sign-in can be anything, even a password in the wrong field: only an address is passed on
  const actor = signIn && !emailOk(r.actor) ? null : text(r.actor);
  const from = signIn ? ipOf(r.target, r.detail) : null, trap = TRAP_ACTION.test(action);
  const free = (v: unknown) => (trap || v === from ? null : noQuery(v));
  return { ts, sev: ok ? (signIn ? 6 : 5) : 4, msgid: signIn ? 'SIGNIN' : 'ACTION',
    p: { id: `action-${r.id}`, ip: from, ...(signIn ? { site: 'dashboard' } : {}), actor, action, result: ok ? 'ok' : 'failed', target: free(r.target), reason: free(r.reason), detail: free(r.detail) },
    msg: say(action.slice(0, 100), actor && `by ${actor.slice(0, 200)}`, from && `from ${from}`, !ok && '(failed)') };
}
