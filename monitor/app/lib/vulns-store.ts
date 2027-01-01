// Stored results of the vulnerability check: vuln_apps (one row per target and one for the dashboard itself),
// vuln_findings (what is known now, with the time it was first seen), vuln_entries (details of OSV.dev, reused while their change
// date stays the same) and the state of the check in `settings`. Takes a DatabaseSync – test/vulns.test.ts.
import type { DatabaseSync } from 'node:sqlite';
import { requireActiveAdmin } from './admin-rules.ts';
import { immediate } from './tx.ts';
import { bySeverity, nameOk, parseLockInfo, parseOsInfo, REASONS, SEVERITIES, type AppSoftware, type Entry, type Finding, type LockInfo, type OsInfo, type OsSoftware, type Reason, type Severity, type UploadInfo } from './vulns.ts';

/** created by schema step 13; safe to run twice, unknown to older versions */
export const VULN_SCHEMA = `
CREATE TABLE IF NOT EXISTS vuln_apps (
  app TEXT PRIMARY KEY,              -- target host:port, '_cordon' = the dashboard itself
  sites TEXT NOT NULL,               -- JSON array of site ids
  container TEXT,
  status TEXT NOT NULL,              -- ok | unknown
  reason TEXT,                       -- why unknown (lib/vulns.ts REASONS)
  node TEXT,
  packages INTEGER NOT NULL,         -- of the last complete comparison, like node: how many were read,
  skipped INTEGER NOT NULL,          -- could not be read,
  excluded INTEGER NOT NULL,         -- were left out (not from npm)
  partial INTEGER NOT NULL,          -- 1 = not one package of the app was read
  checked_at INTEGER                 -- last complete comparison (ms); NULL = none yet
);
CREATE TABLE IF NOT EXISTS vuln_findings (
  app TEXT NOT NULL,
  package TEXT NOT NULL,
  vuln TEXT NOT NULL,                -- id at osv.dev
  version TEXT NOT NULL,
  fixed TEXT,
  safe TEXT,                         -- version that fixes everything fixable in this package
  severity TEXT NOT NULL,
  exploited INTEGER NOT NULL,
  cve TEXT,
  summary TEXT NOT NULL,
  first_seen INTEGER NOT NULL,
  PRIMARY KEY (app, package, vuln)
);
CREATE TABLE IF NOT EXISTS vuln_entries (
  id TEXT PRIMARY KEY,
  modified TEXT NOT NULL,
  data TEXT NOT NULL,
  used_at INTEGER NOT NULL
);
`;

/** schema step 17: what a lockfile adds. The findings table is written anew, because the same package can now be there in
 *  several versions. Every new column has a default: an older version can go on with the tables. */
export function addLockColumns(d: DatabaseSync): void {
  const has = (table: string, col: string) => (d.prepare(`PRAGMA table_info(${table})`).all() as { name: string }[]).some((c) => c.name === col);
  if (!has('vuln_apps', 'indirect')) d.exec(`
ALTER TABLE vuln_apps ADD COLUMN indirect INTEGER NOT NULL DEFAULT 0;   -- how many indirect ones were compared
ALTER TABLE vuln_apps ADD COLUMN missing TEXT NOT NULL DEFAULT '[]';    -- JSON: names of direct ones without a version
ALTER TABLE vuln_apps ADD COLUMN lock TEXT;                             -- JSON: LockInfo (lib/vulns.ts)
ALTER TABLE vuln_apps ADD COLUMN upload TEXT;                           -- JSON: UploadInfo`);
  if (!has('vuln_findings', 'via')) d.exec(`
CREATE TABLE vuln_findings_new (
  app TEXT NOT NULL, package TEXT NOT NULL, vuln TEXT NOT NULL, version TEXT NOT NULL, fixed TEXT, safe TEXT, severity TEXT NOT NULL,
  exploited INTEGER NOT NULL, cve TEXT, summary TEXT NOT NULL, first_seen INTEGER NOT NULL,
  via TEXT,                          -- NULL = direct dependency, else the one that brings it along
  PRIMARY KEY (app, package, vuln, version)
);
INSERT INTO vuln_findings_new(app, package, vuln, version, fixed, safe, severity, exploited, cve, summary, first_seen)
  SELECT app, package, vuln, version, fixed, safe, severity, exploited, cve, summary, first_seen FROM vuln_findings;
DROP TABLE vuln_findings;
ALTER TABLE vuln_findings_new RENAME TO vuln_findings;`);
}

/** Schema step 21: the operating system in the container. Its findings have a table of their own, which an older version does
 *  not know: it would announce them as packages of the app. */
export function addOsTables(d: DatabaseSync): void {
  if (!(d.prepare('PRAGMA table_info(vuln_apps)').all() as { name: string }[]).some((c) => c.name === 'os')) d.exec(`
ALTER TABLE vuln_apps ADD COLUMN os TEXT;                               -- JSON: OsRow; NULL = none`);
  d.exec(`
CREATE TABLE IF NOT EXISTS vuln_os (
  app TEXT NOT NULL, package TEXT NOT NULL, vuln TEXT NOT NULL, version TEXT NOT NULL, fixed TEXT, safe TEXT, severity TEXT NOT NULL,
  exploited INTEGER NOT NULL, cve TEXT, summary TEXT NOT NULL, first_seen INTEGER NOT NULL,
  PRIMARY KEY (app, package, vuln, version)
);`);
}

const DAY = 86400000;
export const STATE_KEY = 'vulns:state';
export const KEV_KEY = 'vulns:kev';
export const VULN_ENABLED_KEY = 'vulns:enabled';

export interface CheckState {
  /** last answer of the agent, last comparison without an error, last attempt of one (ms) */
  inventoryAt: number | null; okAt: number | null; triedAt: number | null;
  error: 'agent' | 'source' | null;
  /** fingerprint of what was installed at the last comparison without an error */
  hash: string | null;
}
const EMPTY: CheckState = { inventoryAt: null, okAt: null, triedAt: null, error: null, hash: null };

const get = (d: DatabaseSync, key: string): string | null => (d.prepare('SELECT value FROM settings WHERE key = ?').get(key) as { value: string } | undefined)?.value ?? null;
const put = (d: DatabaseSync, key: string, value: string): void => {
  d.prepare('INSERT INTO settings(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value').run(key, value);
};
/** the check with OSV.dev runs unless switched off (a new installation starts with it off, lib/setup-state.ts) */
export const vulnCheckOn = (d: DatabaseSync): boolean => get(d, VULN_ENABLED_KEY) !== '0';
export function saveVulnCheck(d: DatabaseSync, actorId: number, on: boolean): void {
  immediate(d, () => { requireActiveAdmin(d, actorId); put(d, VULN_ENABLED_KEY, on ? '1' : '0'); });
}

/** the system of an app: how many packages were compared and when (null = not yet); the last comparison's values while a newer
 *  state of the app was not compared */
export interface OsRow extends OsInfo { packages: number; at: number | null }
function parseOsRow(v: unknown): OsRow | null {
  const o = parseOsInfo(v), r = v as { packages?: unknown; at?: unknown };
  return o ? { ...o, packages: typeof r.packages === 'number' ? r.packages : 0, at: time(r.at) } : null;
}
const json = (v: unknown): unknown => { try { return JSON.parse(String(v)); } catch { return null; } };

const time = (v: unknown): number | null => (typeof v === 'number' && Number.isFinite(v) ? v : null);

export function readState(d: DatabaseSync): CheckState {
  try {
    const j = JSON.parse(get(d, STATE_KEY) ?? 'null') as Record<string, unknown> | null;
    if (!j || typeof j !== 'object') return { ...EMPTY };
    return { inventoryAt: time(j.inventoryAt), okAt: time(j.okAt), triedAt: time(j.triedAt), error: j.error === 'agent' || j.error === 'source' ? j.error : null, hash: typeof j.hash === 'string' ? j.hash : null };
  } catch { return { ...EMPTY }; }
}
export const writeState = (d: DatabaseSync, s: CheckState): void => put(d, STATE_KEY, JSON.stringify(s));

/** the stored list of exploited CVE numbers; null = never loaded */
export function readKev(d: DatabaseSync): { at: number; ids: string[] } | null {
  try {
    const j = JSON.parse(get(d, KEV_KEY) ?? 'null') as { at?: unknown; ids?: unknown } | null;
    const at = time(j?.at);
    return at !== null && Array.isArray(j?.ids) ? { at, ids: j.ids.filter((x): x is string => typeof x === 'string') } : null;
  } catch { return null; }
}
export const writeKev = (d: DatabaseSync, at: number, ids: readonly string[]): void => put(d, KEV_KEY, JSON.stringify({ at, ids }));

export function cachedEntry(d: DatabaseSync, id: string, modified: string): Entry | null {
  const r = d.prepare('SELECT data FROM vuln_entries WHERE id = ? AND modified = ?').get(id, modified) as { data: string } | undefined;
  if (!r) return null;
  try { return JSON.parse(r.data) as Entry; } catch { return null; }
}
export function storeEntry(d: DatabaseSync, e: Entry, modified: string, now: number): void {
  d.prepare('INSERT INTO vuln_entries(id, modified, data, used_at) VALUES (?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET modified = excluded.modified, data = excluded.data, used_at = excluded.used_at')
    .run(e.id, modified, JSON.stringify(e), now);
}
/** marks entries as still in use and drops those nobody needed for 30 days */
export function pruneEntries(d: DatabaseSync, used: Iterable<string>, now: number): void {
  immediate(d, () => {
    const touch = d.prepare('UPDATE vuln_entries SET used_at = ? WHERE id = ?');
    for (const id of used) touch.run(now, id);
    d.prepare('DELETE FROM vuln_entries WHERE used_at < ?').run(now - 30 * DAY);
  });
}

/**
 * What the agent reported, before anything is compared (what is installed is only stored with the outcome of its comparison, so the
 * page never says "checked" about a version nobody compared): apps that are gone lose their rows; an app that cannot be read now
 * keeps its last findings for 7 days (a container being replaced is missing for a moment), one that is no Node app has none.
 */
export function saveInventory(d: DatabaseSync, apps: readonly AppSoftware[], now: number): void {
  immediate(d, () => {
    const keep = new Set(apps.map((a) => a.app));
    const drop = d.prepare('DELETE FROM vuln_findings WHERE app = ?'), dropOs = d.prepare('DELETE FROM vuln_os WHERE app = ?');
    // also what an older version left behind when it dropped an app
    for (const { app } of d.prepare('SELECT DISTINCT app FROM vuln_os').all() as { app: string }[]) if (!keep.has(app)) dropOs.run(app);
    const old = new Map((d.prepare('SELECT app, checked_at FROM vuln_apps').all() as { app: string; checked_at: number | null }[]).map((r) => [r.app, r.checked_at]));
    for (const app of old.keys()) if (!keep.has(app)) { drop.run(app); d.prepare('DELETE FROM vuln_apps WHERE app = ?').run(app); }
    const save = d.prepare(`INSERT INTO vuln_apps(app, sites, container, status, reason, node, packages, skipped, excluded, partial, checked_at, lock, upload) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?)
      ON CONFLICT(app) DO UPDATE SET sites = excluded.sites, container = COALESCE(excluded.container, container), status = excluded.status, reason = excluded.reason, lock = excluded.lock, upload = excluded.upload`);
    for (const a of apps) {
      save.run(a.app, JSON.stringify(a.sites), a.container, a.status, a.reason, a.node, a.packages.length, a.skipped, a.excluded, a.partial ? 1 : 0, a.lock ? JSON.stringify(a.lock) : null, a.upload ? JSON.stringify(a.upload) : null);
      if (a.status === 'unknown' && (a.reason === 'not_node' || (old.get(a.app) ?? now) < now - 7 * DAY)) {
        drop.run(a.app);
        d.prepare('UPDATE vuln_apps SET checked_at = NULL WHERE app = ?').run(a.app);
      }
      const had = parseOsRow(json((d.prepare('SELECT os FROM vuln_apps WHERE app = ?').get(a.app) as { os: string | null }).os));
      const os = nextOs(had, a.os, now);
      if (os !== had) d.prepare('UPDATE vuln_apps SET os = ? WHERE app = ?').run(os ? JSON.stringify(os) : null, a.app);
      if (os?.at == null) dropOs.run(a.app);
    }
  });
}

/** the system after a new look at the app, before the comparison */
function nextOs(had: OsRow | null, os: OsSoftware | null | undefined, now: number): OsRow | null {
  if (os === undefined) return had && had.at !== null && had.at >= now - 7 * DAY ? had : null; // no answer: as for the app itself
  if (os === null) return null;
  if (os.state === 'ok' && had?.state === 'ok' && had.at !== null) return had;
  return { id: os.id, version: os.version, name: os.name, state: os.state, packages: os.packages.length, at: null };
}

/** the outcome of a complete comparison of the system in an app's container */
export function saveOsFindings(d: DatabaseSync, app: string, os: OsSoftware, findings: readonly Finding[], now: number): void {
  immediate(d, () => {
    const seen = new Map((d.prepare('SELECT package, vuln, first_seen FROM vuln_os WHERE app = ?').all(app) as { package: string; vuln: string; first_seen: number }[]).map((r) => [`${r.package}\n${r.vuln}`, r.first_seen]));
    d.prepare('DELETE FROM vuln_os WHERE app = ?').run(app);
    const add = d.prepare('INSERT OR IGNORE INTO vuln_os(app, package, vuln, version, fixed, safe, severity, exploited, cve, summary, first_seen) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)');
    for (const f of findings) add.run(app, f.package, f.id, f.version, f.fixed, f.safe, f.severity, f.exploited ? 1 : 0, f.cve, f.summary, seen.get(`${f.package}\n${f.id}`) ?? now);
    const row: OsRow = { id: os.id, version: os.version, name: os.name, state: 'ok', packages: os.packages.length, at: now };
    d.prepare('UPDATE vuln_apps SET os = ? WHERE app = ?').run(JSON.stringify(row), app);
  });
}

/** the outcome of a complete comparison of one app; findings already known keep the time they were first seen */
export function saveFindings(d: DatabaseSync, app: string, findings: readonly Finding[], now: number, compared?: AppSoftware): void {
  immediate(d, () => {
    const key = (p: string, v: string) => `${p}\n${v}`;
    const seen = new Map((d.prepare('SELECT package, vuln, first_seen FROM vuln_findings WHERE app = ?').all(app) as { package: string; vuln: string; first_seen: number }[])
      .map((r) => [key(r.package, r.vuln), r.first_seen]));
    d.prepare('DELETE FROM vuln_findings WHERE app = ?').run(app);
    const add = d.prepare('INSERT OR IGNORE INTO vuln_findings(app, package, vuln, version, fixed, safe, severity, exploited, cve, summary, first_seen, via) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)');
    // the same version can be there under two names: the worse finding stays
    for (const f of [...findings].sort(bySeverity)) add.run(app, f.package, f.id, f.version, f.fixed, f.safe, f.severity, f.exploited ? 1 : 0, f.cve, f.summary, seen.get(key(f.package, f.id)) ?? now, f.via ?? null);
    d.prepare('UPDATE vuln_apps SET checked_at = ? WHERE app = ?').run(now, app);
    if (compared) d.prepare('UPDATE vuln_apps SET node = ?, packages = ?, skipped = ?, excluded = ?, partial = ?, indirect = ?, missing = ? WHERE app = ?').run(compared.node, compared.packages.length, compared.skipped, compared.excluded, compared.partial ? 1 : 0, compared.indirect?.length ?? 0, JSON.stringify(compared.missing ?? []), app);
  });
}

export interface AppRow { app: string; sites: string[]; container: string | null; status: 'ok' | 'unknown'; reason: Reason | null; node: string | null; packages: number; skipped: number; excluded: number; partial: boolean; checkedAt: number | null;
  indirect: number; missing: string[]; lock: LockInfo | null; upload: UploadInfo | null;
  findings: (Finding & { firstSeen: number })[]; os: OsRow | null; osFindings: (Finding & { firstSeen: number })[] }

/** every app with its findings, worst first */
export function readApps(d: DatabaseSync): AppRow[] {
  const load = (table: 'vuln_findings' | 'vuln_os') => {
    const byApp = new Map<string, AppRow['findings']>();
    for (const r of d.prepare(`SELECT * FROM ${table}`).all() as Record<string, string | number | null>[]) {
      const f = {
        id: String(r.vuln), cve: r.cve as string | null, package: String(r.package), version: String(r.version), fixed: r.fixed as string | null, safe: r.safe as string | null,
        severity: SEVERITIES.find((s) => s === r.severity) ?? ('unknown' as Severity), exploited: r.exploited === 1, summary: String(r.summary), firstSeen: Number(r.first_seen), ...(typeof r.via === 'string' ? { via: r.via } : {}),
      };
      const l = byApp.get(String(r.app));
      if (l) l.push(f); else byApp.set(String(r.app), [f]);
    }
    return byApp;
  };
  const byApp = load('vuln_findings'), byOs = load('vuln_os');
  return (d.prepare('SELECT * FROM vuln_apps ORDER BY app').all() as Record<string, string | number | null>[]).map((r) => {
    const sites = json(r.sites), missing = json(r.missing), up = json(r.upload) as UploadInfo | null;
    return {
      app: String(r.app), sites: Array.isArray(sites) ? sites.filter((s): s is string => typeof s === 'string') : [], container: r.container as string | null,
      status: r.status === 'ok' ? 'ok' : 'unknown', reason: r.status === 'ok' ? null : REASONS.find((x) => x === r.reason) ?? 'unreadable', node: r.node as string | null,
      packages: Number(r.packages), skipped: Number(r.skipped), excluded: Number(r.excluded), partial: r.partial === 1, checkedAt: r.checked_at as number | null,
      indirect: Number(r.indirect), missing: Array.isArray(missing) ? missing.filter(nameOk) : [], lock: parseLockInfo(json(r.lock)),
      upload: up && typeof up === 'object' && time(up.at) !== null ? up : null, findings: (byApp.get(String(r.app)) ?? []).sort(bySeverity),
      os: parseOsRow(json(r.os)), osFindings: (byOs.get(String(r.app)) ?? []).sort(bySeverity),
    };
  });
}
