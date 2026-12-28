// forward_failed: log forwarding (lib/forward-run.ts) has not reached its receiver for one hour = active, it has taken
// something since = inactive. After a change of the receiver there is neither a failure nor a success yet: nothing. Switched off, or failing for less than an hour: nothing (cannot judge yet).
import type { Finding } from './config.ts';

export const FORWARD_FAILED_MS = 3600000;
export function forwardFinding(f: { enabled: boolean; failSince: number | null; lastOk: number | null } | null, now: number): Finding[] {
  if (!f || !f.enabled) return [];
  if (f.failSince === null) return f.lastOk === null ? [] : [{ event: 'forward_failed', subject: null, active: false, data: {} }];
  return now - f.failSince >= FORWARD_FAILED_MS ? [{ event: 'forward_failed', subject: null, active: true, data: { since: f.failSince } }] : [];
}
