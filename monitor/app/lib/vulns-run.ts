// One run of the vulnerability check, everything it needs injected (test/vulns.test.ts); the timer is vulns-tick.ts.
//  - what is installed is asked once an hour, so an updated app is compared again soon;
//  - it is compared with OSV.dev every 6 hours, and at once when something installed has changed;
//  - CISA's list of exploited vulnerabilities is loaded once a day;
//  - agent or source not reachable: the last result stays with its time, next try after 10 or 30 minutes.
// Apps are compared one by one, so an app whose list the source refuses cannot stop the check of the others.
import crypto from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import { applyUploads, changedAt } from './vulns-upload.ts';
import { findingsFor, osQueriesOf, queriesOf, queryKey, type AppSoftware, type Entry, type Finding, type OsSoftware, type Query } from './vulns.ts';
import { loadEntries, loadKev, MAX_IDS, MAX_OS_IDS, queryAll, type Fetch } from './vulns-osv.ts';
import { cachedEntry, pruneEntries, readKev, readState, saveFindings, saveInventory, saveOsFindings, storeEntry, writeKev, writeState, type CheckState } from './vulns-store.ts';

const MIN = 60000, HOUR = 60 * MIN;
export const INVENTORY_MS = HOUR;
export const COMPARE_MS = 6 * HOUR;
export const KEV_MS = 24 * HOUR;
const AGENT_RETRY_MS = 10 * MIN;
const SOURCE_RETRY_MS = 30 * MIN;

/** at least `ms` since `at` (a time in the future – the clock was set back – counts as long ago) */
const since = (at: number | null, ms: number, now: number): boolean => at === null || at > now || now - at >= ms;

export function inventoryDue(s: CheckState, now: number): boolean {
  if (s.error === 'source' && since(s.triedAt, SOURCE_RETRY_MS, now)) return true;
  return since(s.inventoryAt, s.error === 'agent' ? AGENT_RETRY_MS : INVENTORY_MS, now);
}
export function compareDue(s: CheckState, hash: string, now: number): boolean {
  if (s.error === 'source' && !since(s.triedAt, SOURCE_RETRY_MS, now)) return false;
  return s.error === 'source' || s.hash !== hash || since(s.okAt, COMPARE_MS, now);
}

/** what is installed, as one value: apps that could not be read do not count */
export function fingerprint(apps: readonly AppSoftware[]): string {
  const lines = apps.filter((a) => a.status === 'ok').map((a) => `${a.app}\t${a.skipped}\t${a.excluded}\t${a.partial}\t${(a.missing ?? []).join()}\t${queriesOf(a).map(queryKey).sort().join('\t')}`).sort();
  for (const a of apps) if (a.os) lines.push(`${a.app}\tos\t${a.os.state}\t${osQueriesOf(a.os).map(queryKey).sort().join('\t')}`);
  return crypto.createHash('sha256').update(lines.join('\n')).digest('hex');
}

export interface RunDeps {
  d: DatabaseSync;
  /** GET /software of the agent, parsed; null = no usable answer */
  software: () => Promise<AppSoftware[] | null>;
  fetch: Fetch;
  log: (line: string) => void;
}

export async function runCheck(deps: RunDeps, now: number): Promise<'idle' | 'agent' | 'source' | 'unchanged' | 'ok'> {
  const { d } = deps;
  const s = readState(d);
  // an uploaded or removed lockfile counts at once
  const upload = changedAt(d);
  if (!(upload !== null && upload <= now && (s.inventoryAt === null || upload >= s.inventoryAt)) && !inventoryDue(s, now)) return 'idle';
  const read = await deps.software();
  if (!read) {
    // a pending "source" error stays pending: it is what must be repeated
    writeState(d, { ...s, inventoryAt: now, error: 'agent' });
    return 'agent';
  }
  const apps = applyUploads(d, read, now);
  saveInventory(d, apps, now);
  const seen: CheckState = { ...s, inventoryAt: now, error: s.error === 'agent' ? null : s.error };
  const hash = fingerprint(apps);
  if (!compareDue(seen, hash, now)) { writeState(d, seen); return 'unchanged'; }

  let failed = 0;
  const kev = readKev(d);
  let ids = kev?.ids ?? [];
  if (since(kev?.at ?? null, KEV_MS, now)) {
    try { ids = await loadKev(deps.fetch); writeKev(d, now, ids); } catch (e) { failed++; deps.log(`[vulns] list of exploited vulnerabilities not loaded: ${kind(e)}`); }
  }
  const exploited = new Set(ids);
  const used = new Set<string>();
  const compare = async (queries: readonly Query[], max: number): Promise<Finding[]> => {
    const refs = await queryAll(deps.fetch, queries);
    const entries = await loadEntries(deps.fetch, refs.flat(), (r) => cachedEntry(d, r.id, r.modified), (r, e) => storeEntry(d, e, r.modified, now), max);
    for (const id of entries.keys()) used.add(id);
    return queries.flatMap((q, i) => findingsFor(q, refs[i].map((r) => entries.get(r.id)).filter((e): e is Entry => !!e), exploited));
  };
  const attempt = async (work: () => Promise<void>) => {
    try { await work(); } catch (e) { failed++; deps.log(`[vulns] check failed: ${kind(e)}`); }
  };
  for (const a of apps) if (a.status === 'ok') await attempt(async () => saveFindings(d, a.app, await compare(queriesOf(a), MAX_IDS), now, a));
  // the systems afterwards: their many entries must not keep the packages of the apps waiting. Apps often share a base image
  const systems = new Map<string, { os: OsSoftware; apps: string[] }>();
  for (const a of apps) {
    const queries = osQueriesOf(a.os);
    if (!a.os || !queries.length) continue;
    const key = queries.map(queryKey).join('\n'), known = systems.get(key);
    if (known) known.apps.push(a.app); else systems.set(key, { os: a.os, apps: [a.app] });
  }
  for (const { os, apps: of } of systems.values()) {
    await attempt(async () => { const found = await compare(osQueriesOf(os), MAX_OS_IDS); for (const app of of) saveOsFindings(d, app, os, found, now); });
  }
  pruneEntries(d, used, now);
  writeState(d, failed ? { ...seen, triedAt: now, error: 'source' } : { inventoryAt: now, okAt: now, triedAt: now, error: null, hash });
  return failed ? 'source' : 'ok';
}

/** a short text without addresses or content of the answer */
function kind(e: unknown): string {
  if (!(e instanceof Error)) return 'error';
  if (e instanceof SyntaxError) return 'answer is not JSON';
  return e.message.replace(/[\p{Cc}\p{Zl}\p{Zp}]/gu, ' ').slice(0, 120);
}
