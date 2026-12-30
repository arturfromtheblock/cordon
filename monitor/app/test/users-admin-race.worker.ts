// Worker for the users-admin race test: opens its own handle on the shared file, reports ready, waits at the gate,
// then demotes.
import { parentPort, workerData } from 'node:worker_threads';
import { DatabaseSync } from 'node:sqlite';
import { ROLE_VIEWER } from '../lib/schema.ts';
import { AdminRuleError, setRole } from '../lib/users-admin.ts';

const { file, actor, target, gate } = workerData as { file: string; actor: number; target: number; gate: Int32Array };
const d = new DatabaseSync(file);
// busy_timeout first: both threads open the file at once, and switching to WAL would fail with "database is locked"
d.exec('PRAGMA busy_timeout = 5000; PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON;');
parentPort!.postMessage('ready');
Atomics.wait(gate, 0, 0); // returns at once if the gate was opened before we got here
let result: string;
try {
  setRole(d, actor, target, ROLE_VIEWER);
  result = 'ok';
} catch (e) {
  result = e instanceof AdminRuleError ? e.code : `error: ${(e as Error).message}`;
}
d.close();
parentPort!.postMessage(result);
