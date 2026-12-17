// Stored parts of the DNS failover (settings table): failover:config (JSON), failover:token (sealed with MONITOR_SECRET,
// write-only – it never leaves the server) and failover:state (JSON, written by every run). Takes a DatabaseSync, so the
// tests use a database in memory. Tested in test/failover-store.test.ts.
import type { DatabaseSync } from 'node:sqlite';
import { requireActiveAdmin } from './admin-rules.ts';
import { immediate } from './tx.ts';
import { open, seal } from './secret-box.ts';
import { EMPTY_STATE, parseConfig, parseState, type FailoverConfig, type FailoverError, type FailoverState } from './failover.ts';

export const CONFIG_KEY = 'failover:config';
export const TOKEN_KEY = 'failover:token';
export const STATE_KEY = 'failover:state';

const get = (d: DatabaseSync, key: string): string | null =>
  (d.prepare('SELECT value FROM settings WHERE key = ?').get(key) as { value: string } | undefined)?.value ?? null;
const put = (d: DatabaseSync, key: string, value: string): void => {
  d.prepare('INSERT INTO settings(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value').run(key, value);
};

export const readFailoverConfig = (d: DatabaseSync): FailoverConfig => parseConfig(get(d, CONFIG_KEY));
export const readFailoverState = (d: DatabaseSync): FailoverState => parseState(get(d, STATE_KEY));
export const hasFailoverToken = (d: DatabaseSync): boolean => get(d, TOKEN_KEY) !== null;

/** the token, or why there is none to use (no_token: never stored; no_secret: MONITOR_SECRET missing or changed) */
export function failoverToken(d: DatabaseSync, key: string | undefined = process.env.MONITOR_SECRET): string | { error: FailoverError } {
  const sealed = get(d, TOKEN_KEY);
  if (sealed === null) return { error: 'no_token' };
  try { return open(sealed, key); } catch { return { error: 'no_secret' }; }
}

export function writeFailoverState(d: DatabaseSync, s: FailoverState): void {
  put(d, STATE_KEY, JSON.stringify(s));
}

/**
 * Saves a checked config (and a new token when given); the actor must still be an active admin inside the same
 * transaction. A new zone, record name or address makes the stored state unknown again (the record is read back).
 * Returns the config before, for the action log.
 */
export function saveFailover(d: DatabaseSync, actorId: number, c: FailoverConfig, token: string | undefined, key: string | undefined = process.env.MONITOR_SECRET): FailoverConfig {
  return immediate(d, () => {
    requireActiveAdmin(d, actorId);
    const before = readFailoverConfig(d);
    put(d, CONFIG_KEY, JSON.stringify(c));
    if (token !== undefined) put(d, TOKEN_KEY, seal(token, key));
    const moved = before.domain !== c.domain || before.subname !== c.subname || before.mainIp !== c.mainIp || before.failoverIp !== c.failoverIp;
    if (moved || token !== undefined) {
      const s = readFailoverState(d);
      writeFailoverState(d, { ...EMPTY_STATE, lastSwitch: moved ? null : s.lastSwitch });
    }
    return before;
  });
}
