// Outcome of the automatic certificate renewals (the 12-hourly acme.sh --cron per site cert home), kept in
// control/renewals.json for the dashboard's notifications: { version: 1, written, certs: { [siteId]: { ok, at, error } } }.
// `error` is a short fixed category, never command output. Pure parts here; server.mjs calls them. Written like health.json
// (exclusive temp file without following links, then rename).
import fs from 'node:fs/promises';
import { constants as FS } from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';

/** fixed error categories: acme.sh output is never copied */
export const RENEW_ERRORS = ['failed', 'timeout', 'unreachable'];

/** category of a failed run: no exit code = the agent could not run or wait for it, 124/137 = killed by a time limit */
export function renewError(exitCode, err) {
  if (exitCode === null || exitCode === undefined) return /time/i.test(String(err ?? '')) ? 'timeout' : 'unreachable';
  return exitCode === 124 || exitCode === 137 ? 'timeout' : 'failed';
}

/** map with the outcome of one run merged in (a new object); exitCode 0 = ok */
export function recordRenewal(map, name, exitCode, now, err) {
  const ok = exitCode === 0;
  return { ...map, [name]: { ok, at: new Date(now).toISOString(), error: ok ? null : renewError(exitCode, err) } };
}

/** entries of certificates that no longer renew on their own (site gone or not own-cert any more) are dropped */
export function pruneRenewals(map, names) {
  const keep = new Set(names);
  return Object.fromEntries(Object.entries(map).filter(([k]) => keep.has(k)));
}

export const serializeRenewals = (map, now = Date.now()) => JSON.stringify({ version: 1, written: new Date(now).toISOString(), certs: map }, null, 2) + '\n';

export async function writeRenewals(dir, map) {
  const file = path.join(dir, 'renewals.json');
  const tmp = path.join(dir, `.renewals.json.${crypto.randomBytes(8).toString('hex')}.tmp`);
  const h = await fs.open(tmp, FS.O_WRONLY | FS.O_CREAT | FS.O_EXCL | FS.O_NOFOLLOW, 0o644);
  try {
    try { await h.writeFile(serializeRenewals(map)); } finally { await h.close(); }
    await fs.rename(tmp, file);
  } catch (e) {
    await fs.rm(tmp, { force: true }).catch(() => {});
    throw e;
  }
}
