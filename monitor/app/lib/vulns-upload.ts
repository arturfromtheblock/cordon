// Lockfiles uploaded for a site, for apps whose container does not show every version (lib/vulns.ts, POST /api/software).
// The control agent reads the file (monitor/control/lockfile.mjs); kept are names, versions and the date, never the file.
// What is read from the container always comes first: the upload only fills in what is missing there, and one that does not
// agree with the container belongs to another state of the app and is not used. Takes a DatabaseSync – test/vulns-upload.test.ts.
import type { DatabaseSync } from 'node:sqlite';
import { immediate } from './tx.ts';
import { MAX_PACKAGES, nameOk, parseIndirect, versionOk, type AppSoftware, type IndirectPkg } from './vulns.ts';

export const UPLOAD_SCHEMA = `
CREATE TABLE IF NOT EXISTS vuln_uploads (
  app TEXT PRIMARY KEY,              -- target host:port
  at INTEGER NOT NULL,               -- uploaded (ms)
  file TEXT NOT NULL,                -- name of the file
  data TEXT NOT NULL,                -- JSON: direct, indirect, open, secret
  stale INTEGER NOT NULL DEFAULT 0,  -- 1 = did not agree with the container
  seen_at INTEGER NOT NULL           -- a site last had this target (ms)
);
`;
const DAY = 86400000;
/** without a container to compare with, the page asks for a new file after this time */
export const UPLOAD_OLD = 30 * DAY;
/** kept this long when no site has the target any more (a site switched to another target and back) */
const UPLOAD_KEEP = 30 * DAY;
/** time of the last upload or removal: the next look at the apps does not wait for its hour */
export const CHANGED_KEY = 'vulns:changed';

export const UPLOAD_FILES = ['package-lock.json', 'npm-shrinkwrap.json', 'pnpm-lock.yaml', 'yarn.lock', 'package.json'] as const;
/** both files together, as text */
export const MAX_UPLOAD = 8 * 1024 * 1024;
/** what the agent answers for a file that cannot be used */
export const UPLOAD_ERRORS = ['files', 'tooLarge', 'malformed', 'unsupported', 'empty', 'needsPackage'] as const;
export type UploadError = (typeof UPLOAD_ERRORS)[number];

export interface UploadData {
  file: string;
  /** dep: the name in package.json, name: the package behind it */
  direct: { dep: string; name: string; version: string }[];
  indirect: IndirectPkg[];
  /** direct ones without a version in the file */
  open: string[];
  /** not from the public npm registry: never named to the outside */
  secret: string[];
}
export interface Upload extends UploadData { at: number; stale: boolean }

const isObj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v);
const names = (v: unknown, max: number): string[] => (Array.isArray(v) ? v.filter(nameOk).slice(0, max) : []);

/** the agent's answer (or the stored one), checked again; null when it is not such an answer */
export function parseUploadData(j: unknown): UploadData | null {
  if (!isObj(j) || !UPLOAD_FILES.some((f) => f === j.file) || !Array.isArray(j.direct)) return null;
  const direct = j.direct.slice(0, 1000).flatMap((p: unknown) => (isObj(p) && nameOk(p.dep) && nameOk(p.name) && versionOk(p.version) ? [{ dep: p.dep, name: p.name, version: p.version }] : []));
  return direct.length ? { file: String(j.file), direct, indirect: parseIndirect(j.indirect), open: names(j.open, 1000), secret: names(j.secret, 6000) } : null;
}

const changed = (d: DatabaseSync, now: number) => d.prepare('INSERT INTO settings(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value').run(CHANGED_KEY, String(now));
export function changedAt(d: DatabaseSync): number | null {
  const v = Number((d.prepare('SELECT value FROM settings WHERE key = ?').get(CHANGED_KEY) as { value: string } | undefined)?.value);
  return Number.isFinite(v) && v > 0 ? v : null;
}

export function saveUpload(d: DatabaseSync, app: string, u: UploadData, now: number): void {
  immediate(d, () => {
    d.prepare('INSERT OR REPLACE INTO vuln_uploads(app, at, file, data, stale, seen_at) VALUES (?, ?, ?, ?, 0, ?)')
      .run(app, now, u.file, JSON.stringify(u), now);
    changed(d, now);
  });
}
export function removeUpload(d: DatabaseSync, app: string, now: number): boolean {
  let gone = false;
  immediate(d, () => {
    gone = d.prepare('DELETE FROM vuln_uploads WHERE app = ?').run(app).changes > 0;
    if (gone) changed(d, now);
  });
  return gone;
}
export function readUploads(d: DatabaseSync): Map<string, Upload> {
  const out = new Map<string, Upload>();
  for (const r of d.prepare('SELECT app, at, data, stale FROM vuln_uploads').all() as { app: string; at: number; data: string; stale: number }[]) {
    let u: UploadData | null = null;
    try { u = parseUploadData(JSON.parse(r.data)); } catch { /* unreadable: as if there were none */ }
    if (u) out.set(r.app, { ...u, at: r.at, stale: r.stale === 1 });
  }
  return out;
}

/** Does the file belong to what runs? Every version read from the container has to be in it, and it has to know every
 *  package that could not be read. null = the container shows nothing to compare with. */
export function fits(u: UploadData, a: AppSoftware): boolean | null {
  if (a.status !== 'ok' || (!a.packages.length && !a.missing?.length)) return null;
  const secret = new Set(u.secret);
  if (!a.packages.every((p) => secret.has(p.name) || u.direct.some((x) => x.name === p.name && x.version === p.version))) return false;
  const known = new Set([...u.direct.map((p) => p.dep), ...u.open, ...u.secret]);
  if (!(a.missing ?? []).every((n) => known.has(n))) return false;
  return a.packages.length ? true : null;
}

/** one app with its upload; `stale` is what to remember about the file (unchanged when there was nothing to compare) */
export function withUpload(a: AppSoftware, u: Upload): { app: AppSoftware; stale: boolean } {
  if (a.lock?.state === 'ok') return { app: { ...a, upload: { state: 'unneeded', at: u.at, checked: false } }, stale: u.stale };
  const ok = fits(u, a);
  const stale = ok === null ? u.stale : !ok;
  const state = (s: NonNullable<AppSoftware['upload']>['state']) => ({ state: s, at: u.at, checked: ok !== null });
  // what the file knows to be from another registry is not named to the outside, not even when the file is old
  const secret = new Set(u.secret);
  const named = a.packages.filter((p) => !secret.has(p.name));
  a = { ...a, packages: named, excluded: a.excluded + a.packages.length - named.length };
  if (stale) return { app: { ...a, upload: state('stale') }, stale };
  if (a.status !== 'ok') {
    // the app runs elsewhere or is not one Cordon can read; Docker failing for a moment is no reason to change the source
    if (a.reason !== 'not_found' && a.reason !== 'not_node' && a.reason !== 'unreadable') return { app: { ...a, upload: state('waiting') }, stale };
    const packages = u.direct.slice(0, MAX_PACKAGES).map(({ name, version }) => ({ name, version }));
    return { stale, app: { ...a, status: 'ok', reason: null, packages, indirect: u.indirect, missing: u.open.slice(0, MAX_PACKAGES), skipped: u.open.length + u.direct.length - packages.length, excluded: u.secret.length, partial: false, upload: state('used') } };
  }
  const byDep = new Map(u.direct.map((p) => [p.dep, p]));
  const missing = a.missing ?? [];
  const filled = missing.flatMap((n) => byDep.get(n) ?? []).map(({ name, version }) => ({ name, version }));
  const hidden = missing.filter((n) => secret.has(n)).length;
  const packages = [...a.packages, ...filled].slice(0, MAX_PACKAGES);
  // direct ones the container has but did not name were left out there on purpose
  const never = new Set(u.direct.filter((p) => !packages.some((x) => x.name === p.name) && !missing.includes(p.dep)).map((p) => p.name));
  const has = new Set(packages.map((p) => `${p.name}@${p.version}`));
  const indirect = u.indirect.filter((p) => !never.has(p.name) && !has.has(`${p.name}@${p.version}`)).map((p) => (never.has(p.via) ? { ...p, via: '' } : p));
  return { stale, app: { ...a, packages, indirect, missing: missing.filter((n) => !byDep.has(n) && !secret.has(n)), skipped: Math.max(0, a.skipped - filled.length - hidden), excluded: a.excluded + hidden,
    partial: a.partial && !packages.length, upload: state('used') } };
}

/** the apps as the agent reported them, completed with the uploads; remembers which files no longer agree */
export function applyUploads(d: DatabaseSync, apps: readonly AppSoftware[], now: number): AppSoftware[] {
  const uploads = readUploads(d);
  if (!uploads.size) return [...apps];
  return immediate(d, () => {
    const mark = d.prepare('UPDATE vuln_uploads SET stale = ?, seen_at = ? WHERE app = ? AND at = ?');
    const out = apps.map((a) => {
      const u = uploads.get(a.app);
      if (!u) return a;
      const r = withUpload(a, u);
      mark.run(r.stale ? 1 : 0, now, a.app, u.at); // a newer file that came in meanwhile keeps its own state
      return r.app;
    });
    d.prepare('DELETE FROM vuln_uploads WHERE seen_at < ?').run(now - UPLOAD_KEEP);
    return out;
  });
}
