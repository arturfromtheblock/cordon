// Notification channels and thresholds (database-backed, settings keys notify_channels and notify_thresholds).
// Pure rules plus a thin store: readConfig takes a `get` function, saveConfig a DatabaseSync. Secrets (webhook header
// value, ntfy token) are sealed with MONITOR_SECRET and never leave the server: readConfig returns only hasSecret.
// URL rules live in lib/notify/dest.ts (urlProblem); the reachable-address check happens at send time (deliver.ts).
import { randomUUID } from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import { setting } from '../db.ts';
import { emailOk } from '../email.ts';
import { KeyedError } from '../messages.ts';
import { open, seal, secretKeyOk } from '../secret-box.ts';
import { requireActiveAdmin } from '../admin-rules.ts';
import { immediate } from '../tx.ts';
import { urlProblem } from './dest.ts';

export const EVENTS = ['target_down', 'cert_expiring', 'cert_renew_failed', 'service_down',
  'attack_spike', 'mode_changed', 'update_available', 'login_failures', 'dns_failover', 'backup_overdue', 'waf_update_failed', 'app_vulnerability', 'tripwire_hit',
  'login_new_country', 'forward_failed', 'hook_new_sender', 'hook_refused', 'attack_mode', 'secrets_exported'] as const;
export type EventKey = (typeof EVENTS)[number];
export const URGENT: ReadonlySet<EventKey> = new Set(['target_down', 'service_down', 'cert_renew_failed', 'dns_failover', 'tripwire_hit', 'attack_mode', 'secrets_exported']);
export type ChannelKind = 'email' | 'webhook' | 'ntfy';
export interface Channel { id: string; kind: ChannelKind; name: string; enabled: boolean; lang: 'en' | 'de';
  events: EventKey[]; quiet: { from: string; to: string } | null;      // 'HH:MM', host time zone
  email?: { to: string[] }; webhook?: { url: string; headerName: string | null; hasSecret: boolean };
  ntfy?: { url: string; topic: string; hasToken: boolean } }
export interface Thresholds { targetFails: number; certDays: number; serviceSeconds: number;
  wafBlocks: number; newBans: number; spikeMinutes: number; loginFails: number }
export interface Finding { event: EventKey; subject: string | null;      // site id, container or cert name
  active: boolean; data: Record<string, string | number> }

/** a channel as the browser sends it: secrets are optional plain strings (absent or empty = keep, null = remove) */
export interface ChannelInput { id?: string; kind: ChannelKind; name: string; enabled: boolean; lang: 'en' | 'de';
  events: EventKey[]; quiet: { from: string; to: string } | null;
  email?: { to: string[] }; webhook?: { url: string; headerName: string | null; secret?: string | null };
  ntfy?: { url: string; topic: string; token?: string | null } }

export const CHANNELS_KEY = 'notify_channels';
export const THRESHOLDS_KEY = 'notify_thresholds';
export const MAX_CHANNELS = 10;
export const MAX_RECIPIENTS = 10;

export const DEFAULT_THRESHOLDS: Thresholds = { targetFails: 3, certDays: 14, serviceSeconds: 120,
  wafBlocks: 50, newBans: 20, spikeMinutes: 10, loginFails: 10 };
export const THRESHOLD_LIMITS: Record<keyof Thresholds, { min: number; max: number }> = {
  targetFails: { min: 2, max: 10 }, certDays: { min: 1, max: 60 }, serviceSeconds: { min: 60, max: 3600 },
  wafBlocks: { min: 5, max: 10000 }, newBans: { min: 2, max: 10000 }, spikeMinutes: { min: 5, max: 60 },
  loginFails: { min: 3, max: 100 },
};
const THRESHOLD_KEYS = Object.keys(DEFAULT_THRESHOLDS) as (keyof Thresholds)[];

const FORBIDDEN_HEADERS = new Set(['host', 'content-length', 'content-type', 'transfer-encoding', 'connection']);
const TOKEN_RE = /^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,64}$/;
const TOPIC_RE = /^[A-Za-z0-9_-]{1,64}$/;
const TIME_RE = /^([01]\d|2[0-3]):[0-5]\d$/;
const ID_RE = /^[A-Za-z0-9-]{1,64}$/;
const SECRET_MAX = 500;

const isObj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v);

function urlOk(v: unknown): string {
  const problem = typeof v === 'string' ? urlProblem(v) : 'err.notify.url';
  if (problem) throw new KeyedError(problem);
  return v as string;
}

/** undefined/'' = keep, null = remove, otherwise a single-line string up to 500 characters */
function secretIn(v: unknown): string | null | undefined {
  if (v === undefined || v === '') return undefined;
  if (v === null) return null;
  if (typeof v !== 'string' || v.length > SECRET_MAX || /[\r\n\0]/.test(v)) throw new KeyedError('err.notify.secret');
  return v;
}

/** checks and cleans one channel from the browser: unknown keys and sections of other kinds are dropped */
export function checkChannel(input: unknown): ChannelInput {
  if (!isObj(input)) throw new KeyedError('err.notify.channel');
  const kind = input.kind;
  if (kind !== 'email' && kind !== 'webhook' && kind !== 'ntfy') throw new KeyedError('err.notify.kind');
  let id: string | undefined;
  if (input.id !== undefined && input.id !== null && input.id !== '') {
    if (typeof input.id !== 'string' || !ID_RE.test(input.id)) throw new KeyedError('err.notify.channel');
    id = input.id;
  }
  const name = typeof input.name === 'string' ? input.name.trim() : '';
  if (name.length < 1 || name.length > 60 || /[\r\n\0]/.test(name)) throw new KeyedError('err.notify.name');
  if (input.enabled !== undefined && typeof input.enabled !== 'boolean') throw new KeyedError('err.notify.channel');
  if (input.lang !== 'en' && input.lang !== 'de') throw new KeyedError('err.notify.lang');
  if (!Array.isArray(input.events)) throw new KeyedError('err.notify.events');
  const events = EVENTS.filter((e) => (input.events as unknown[]).includes(e));  // unknown keys dropped, order fixed
  let quiet: ChannelInput['quiet'] = null;
  if (input.quiet !== null && input.quiet !== undefined) {
    const q = input.quiet;
    if (!isObj(q) || typeof q.from !== 'string' || typeof q.to !== 'string' || !TIME_RE.test(q.from) || !TIME_RE.test(q.to) || q.from === q.to) {
      throw new KeyedError('err.notify.quiet');
    }
    quiet = { from: q.from, to: q.to };
  }
  const out: ChannelInput = { ...(id ? { id } : {}), kind, name, enabled: input.enabled !== false, lang: input.lang, events, quiet };
  if (kind === 'email') {
    const e = input.email;
    if (!isObj(e) || !Array.isArray(e.to) || e.to.length < 1 || e.to.length > MAX_RECIPIENTS) {
      throw new KeyedError('err.notify.recipients', { max: MAX_RECIPIENTS });
    }
    const to: string[] = [];
    for (const a of e.to) {
      const addr = typeof a === 'string' ? a.trim() : a;
      if (!emailOk(addr)) throw new KeyedError('err.notify.address');
      if (!to.includes(addr)) to.push(addr);
    }
    out.email = { to };
  } else if (kind === 'webhook') {
    const w = input.webhook;
    if (!isObj(w)) throw new KeyedError('err.notify.channel');
    const url = urlOk(w.url);
    let headerName: string | null = null;
    if (w.headerName !== null && w.headerName !== undefined && w.headerName !== '') {
      if (typeof w.headerName !== 'string' || !TOKEN_RE.test(w.headerName) || FORBIDDEN_HEADERS.has(w.headerName.toLowerCase())) {
        throw new KeyedError('err.notify.header');
      }
      headerName = w.headerName;
    }
    const secret = secretIn(w.secret);
    if (typeof secret === 'string' && headerName === null) throw new KeyedError('err.notify.headerSecret');   // a value needs a name
    out.webhook = { url, headerName, ...(secret !== undefined ? { secret } : {}) };
  } else {
    const n = input.ntfy;
    if (!isObj(n)) throw new KeyedError('err.notify.channel');
    const url = urlOk(n.url);
    if (typeof n.topic !== 'string' || !TOPIC_RE.test(n.topic)) throw new KeyedError('err.notify.topic');
    const token = secretIn(n.token);
    out.ntfy = { url, topic: n.topic, ...(token !== undefined ? { token } : {}) };
  }
  return out;
}

/** a channel as stored: the public Channel plus the sealed secret (never leaves this module) */
type Stored = Channel & { secret_enc: string | null };

function parseStored(raw: string | null): Stored[] {
  if (!raw) return [];
  let list: unknown;
  try { list = JSON.parse(raw); } catch { return []; }
  if (!Array.isArray(list)) return [];
  const out: Stored[] = [];
  for (const item of list.slice(0, MAX_CHANNELS)) {
    try {
      const c = checkChannel(item);
      if (!c.id || out.some((o) => o.id === c.id)) continue;
      const enc = isObj(item) && typeof item.secret_enc === 'string' ? item.secret_enc : null;
      out.push(publicOf(c as ChannelInput & { id: string }, enc));
    } catch { /* an entry that no longer passes the checks is ignored */ }
  }
  return out;
}

function publicOf(c: ChannelInput & { id: string }, enc: string | null): Stored {
  const ch: Stored = { id: c.id, kind: c.kind, name: c.name, enabled: c.enabled, lang: c.lang, events: c.events, quiet: c.quiet, secret_enc: enc };
  if (c.email) ch.email = { to: c.email.to };
  if (c.webhook) ch.webhook = { url: c.webhook.url, headerName: c.webhook.headerName, hasSecret: !!enc && c.webhook.headerName !== null };
  if (c.ntfy) ch.ntfy = { url: c.ntfy.url, topic: c.ntfy.topic, hasToken: !!enc };
  return ch;
}

function parseThresholds(raw: string | null): Thresholds {
  let stored: unknown = null;
  try { stored = raw ? JSON.parse(raw) : null; } catch { /* defaults */ }
  const out = { ...DEFAULT_THRESHOLDS };
  if (!isObj(stored)) return out;
  for (const k of THRESHOLD_KEYS) {
    const v = stored[k];
    const { min, max } = THRESHOLD_LIMITS[k];
    if (typeof v === 'number' && Number.isInteger(v) && v >= min && v <= max) out[k] = v;
  }
  return out;
}

/** channels (without secrets) and thresholds; stored values that no longer pass the checks fall back */
export function readConfig(get: (key: string) => string | null): { channels: Channel[]; thresholds: Thresholds } {
  const channels = parseStored(get(CHANNELS_KEY)).map(({ secret_enc: _drop, ...c }) => c);
  return { channels, thresholds: parseThresholds(get(THRESHOLDS_KEY)) };
}

function checkThresholds(input: unknown, base: Thresholds): Thresholds {
  if (!isObj(input)) throw new KeyedError('err.notify.input');
  const out = { ...base };
  for (const k of THRESHOLD_KEYS) {
    if (!Object.hasOwn(input, k)) continue;
    const v = input[k];
    const { min, max } = THRESHOLD_LIMITS[k];
    if (typeof v !== 'number' || !Number.isInteger(v) || v < min || v > max) throw new KeyedError('err.notify.threshold', { field: k, min, max });
    out[k] = v;
  }
  return out;
}

/** true when the destination of a channel changed: webhook url or header name, ntfy url or topic */
function movedAway(before: Stored, c: ChannelInput): boolean {
  if (c.webhook && before.webhook) return c.webhook.url !== before.webhook.url || c.webhook.headerName !== before.webhook.headerName;
  if (c.ntfy && before.ntfy) return c.ntfy.url !== before.ntfy.url || c.ntfy.topic !== before.ntfy.topic;
  return false;
}

/**
 * Writes channels and/or thresholds from the browser (`{ channels?, thresholds? }`; thresholds may be partial).
 * Everything is checked before anything is written; the actor must still be an active admin inside the transaction.
 * A channel without a new secret keeps its sealed one (null removes it), unless its destination changed (webhook url or
 * header name, ntfy url or topic): then the stored secret is dropped. The kind of an existing id cannot change.
 */
export function saveConfig(d: DatabaseSync, actorId: number, input: unknown): { channels: Channel[]; thresholds: Thresholds } {
  if (!isObj(input)) throw new KeyedError('err.notify.input');
  const get = (k: string) => (d.prepare('SELECT value FROM settings WHERE key = ?').get(k) as { value: string } | undefined)?.value ?? null;
  const put = (k: string, v: string) => d.prepare('INSERT INTO settings(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value').run(k, v);
  immediate(d, () => {
    requireActiveAdmin(d, actorId);
    let channels: string | null = null;
    let thresholds: string | null = null;
    if (input.channels !== undefined) {
      if (!Array.isArray(input.channels)) throw new KeyedError('err.notify.input');
      if (input.channels.length > MAX_CHANNELS) throw new KeyedError('err.notify.tooMany', { max: MAX_CHANNELS });
      const old = parseStored(get(CHANNELS_KEY));
      const next: Stored[] = [];
      for (const raw of input.channels) {
        const c = checkChannel(raw);
        const id = c.id ?? randomUUID();
        if (next.some((n) => n.id === id)) throw new KeyedError('err.notify.duplicate');
        const before = old.find((o) => o.id === id);
        if (before && before.kind !== c.kind) throw new KeyedError('err.notify.kindChange');
        const sent = c.webhook ? c.webhook.secret : c.ntfy ? c.ntfy.token : undefined;
        let enc = before?.secret_enc ?? null;
        if (typeof sent === 'string') {
          if (!secretKeyOk()) throw new KeyedError('err.notify.secretStore');
          enc = seal(sent);
        } else if (sent === null) enc = null;
        // a stored secret belongs to its destination: a new address, header name or topic without a new secret drops it
        if (sent === undefined && before && movedAway(before, c)) enc = null;
        if (c.webhook && c.webhook.headerName === null) enc = null;   // a value without a header name has no use
        next.push(publicOf({ ...c, id }, enc));
      }
      channels = JSON.stringify(next);
    }
    if (input.thresholds !== undefined) thresholds = JSON.stringify(checkThresholds(input.thresholds, parseThresholds(get(THRESHOLDS_KEY))));
    if (channels !== null) put(CHANNELS_KEY, channels);
    if (thresholds !== null) put(THRESHOLDS_KEY, thresholds);
  });
  return readConfig(get);
}

/** the decrypted webhook header value or ntfy token of a channel, for sending (server only); null when none or unreadable */
export function channelSecret(id: string, get: (key: string) => string | null = setting): string | null {
  const c = parseStored(get(CHANNELS_KEY)).find((s) => s.id === id);
  if (!c?.secret_enc || !secretKeyOk()) return null;
  try { return open(c.secret_enc); } catch { return null; }
}
