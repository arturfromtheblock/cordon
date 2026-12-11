// Keeps demo data and real data apart. A data folder seeded by the demo carries a marker (settings `demo:seeded`):
//  • DEMO_MODE=1 on a database with real data (people or requests, no marker): the demo does not seed, does not add
//    live traffic and nobody can sign in – the invented edge folders and the refused writes would only confuse.
//  • no DEMO_MODE on a database with the marker: nobody can sign in either – the demo account and its published
//    password must never become a real admin. Use a fresh DATA_DIR for a real install.
// Pure apart from the database handle passed in – tested in test/demo.test.ts.
import type { DatabaseSync } from 'node:sqlite';
import { isDemo } from './demo-flag.ts';

export const DEMO_MARKER = 'demo:seeded';
export type DemoConflict = 'real-data-in-demo' | 'demo-data-without-demo' | null;

export function hasDemoMarker(d: DatabaseSync): boolean {
  return !!d.prepare('SELECT 1 FROM settings WHERE key = ?').get(DEMO_MARKER);
}
/** no people and no requests yet (a fresh data folder) */
export function isEmptyDb(d: DatabaseSync): boolean {
  return !d.prepare('SELECT 1 FROM users LIMIT 1').get() && !d.prepare('SELECT 1 FROM requests LIMIT 1').get();
}

export function demoConflict(d: DatabaseSync, env: Record<string, string | undefined> = process.env): DemoConflict {
  const marked = hasDemoMarker(d);
  if (isDemo(env)) return marked || isEmptyDb(d) ? null : 'real-data-in-demo';
  return marked ? 'demo-data-without-demo' : null;
}

export const DEMO_CONFLICT_LOG: Record<Exclude<DemoConflict, null>, string> = {
  'real-data-in-demo': '[demo] DEMO_MODE=1 but this data folder holds real data – demo refused: nothing is seeded, no sign-in. Remove DEMO_MODE or use a fresh DATA_DIR for the demo.',
  'demo-data-without-demo': '[auth] demo database – use a fresh DATA_DIR: this data folder was seeded by the demo mode, every sign-in is refused without DEMO_MODE=1.',
};

const g = globalThis as { __cordonDemoConflictLogged?: Set<string> };
/** the conflict of the shared database, logged once per kind */
export function checkDemoConflict(d: DatabaseSync): DemoConflict {
  const c = demoConflict(d);
  if (c) {
    const seen = (g.__cordonDemoConflictLogged ??= new Set());
    if (!seen.has(c)) { seen.add(c); console.error(DEMO_CONFLICT_LOG[c]); }
  }
  return c;
}
