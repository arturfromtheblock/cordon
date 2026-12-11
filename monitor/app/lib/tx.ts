// Shared transaction helper for pure modules that take the database handle first.
import type { DatabaseSync } from 'node:sqlite';

/** Runs fn in one BEGIN IMMEDIATE transaction; rolls back (keeping the original error) when fn throws */
export function immediate<T>(d: DatabaseSync, fn: () => T): T {
  d.exec('BEGIN IMMEDIATE');
  try {
    const r = fn();
    d.exec('COMMIT');
    return r;
  } catch (e) {
    try { d.exec('ROLLBACK'); } catch { /* keep the original error */ }
    throw e;
  }
}
