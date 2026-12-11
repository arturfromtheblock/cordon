// Password prompt per area, stored in the settings table (lib/stepup.ts has the rules). Read at use time – a change
// applies to the next request.
import type { DatabaseSync } from 'node:sqlite';
import { setting } from './db.ts';
import { passwordOk } from './auth.ts';
import { requireActiveAdmin } from './admin-rules.ts';
import { immediate } from './tx.ts';
import { parseStepUpSkip, STEPUP_KEY, type StepUpArea } from './stepup.ts';

/** the areas whose changes go through without the password */
export function stepUpSkip(): StepUpArea[] {
  try { return parseStepUpSkip(setting(STEPUP_KEY)); } catch { return []; }
}

/** the password check of an area: always true where the prompt is off, else the person's password (lib/auth passwordOk) */
export function passwordFor(area: StepUpArea): (userId: number, pw: string) => boolean {
  return (userId, pw) => stepUpSkip().includes(area) || passwordOk(userId, pw);
}

/** stores the list; the actor must still be an active admin inside the same transaction */
export function saveStepUpSkip(d: DatabaseSync, actorId: number, skip: StepUpArea[]): void {
  immediate(d, () => {
    requireActiveAdmin(d, actorId);
    if (skip.length) d.prepare('INSERT INTO settings(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value').run(STEPUP_KEY, JSON.stringify(skip));
    else d.prepare('DELETE FROM settings WHERE key = ?').run(STEPUP_KEY);
  });
}
