// First start of the dashboard and the state of the setup assistant (/setup). A database without any account and without a
// saved state is a new installation: the parts of the dashboard that are on by default are switched off (the assistant
// offers them) and the assistant is open for admins. Every other database – an update, a restored backup – never gets here.
// The agent's part of "everything off" are files written by setup.sh (first_start_off). Tested in test/setup-state.test.ts.
import type { DatabaseSync } from 'node:sqlite';
import { requireActiveAdmin } from './admin-rules.ts';
import { LOGIN_COUNTRY_KEY } from './login-country.ts';
import { SETUP_STEPS, type SetupStep } from './setup-steps.ts';
import { immediate } from './tx.ts';
import { VULN_ENABLED_KEY } from './vulns-store.ts';

/** open = shown instead of the overview; later = put aside; done = finished */
export type SetupState = 'open' | 'later' | 'done';
const STATE_KEY = 'setup:state', STEP_KEY = 'setup:step';

const get = (d: DatabaseSync, key: string): string | null => (d.prepare('SELECT value FROM settings WHERE key = ?').get(key) as { value: string } | undefined)?.value ?? null;
const put = (d: DatabaseSync, key: string, value: string) =>
  d.prepare('INSERT INTO settings(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value').run(key, value);

/** once, before the first account is created and before anything runs in the background; true = this was a new installation */
export function firstStart(d: DatabaseSync): boolean {
  return immediate(d, () => {
    if ((d.prepare('SELECT COUNT(*) AS n FROM users').get() as { n: number }).n > 0 || get(d, STATE_KEY) !== null) return false;
    put(d, STATE_KEY, 'open');
    put(d, LOGIN_COUNTRY_KEY, '0');
    put(d, VULN_ENABLED_KEY, '0');
    d.exec('UPDATE threat_lists SET enabled = 0'); // the Tor exit nodes, added by the schema
    return true;
  });
}

/** state null = an installation from before the assistant (or a restored one): nothing about it is shown */
export function readSetup(d: DatabaseSync): { state: SetupState | null; step: SetupStep } {
  const s = get(d, STATE_KEY), p = get(d, STEP_KEY);
  return { state: s === 'open' || s === 'later' || s === 'done' ? s : null, step: SETUP_STEPS.find((x) => x === p) ?? SETUP_STEPS[0] };
}

/** what the assistant saves by itself: the step last seen, put aside, finished. Opened again after it was finished (or on an
 *  installation from before it), it leaves no trace: the state stays as it is. */
export function saveSetup(d: DatabaseSync, actorId: number, c: { step?: SetupStep; state?: 'later' | 'done' }): void {
  immediate(d, () => {
    requireActiveAdmin(d, actorId);
    const { state } = readSetup(d);
    if (state === null || state === 'done') return;
    if (c.step) put(d, STEP_KEY, c.step);
    if (c.state) put(d, STATE_KEY, c.state);
  });
}
