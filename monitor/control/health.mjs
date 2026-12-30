// Health of the sites' targets: the agent asks every enabled site's target with one HTTP request from inside the nginx
// container (the edge reaches the target from there, so this tests the same path) and keeps the outcome in
// control/health.json, which the dashboard reads. Pure (no Docker, no timers) – server.mjs runs the probes and calls
// writeHealth; the checks and the state machine live here so tests can load them.
//
// Probe tool: the nginx image (owasp/modsecurity-crs:nginx-alpine) ships BusyBox wget v1.37.0 (no curl). Flags, checked
// against that image:
//   -q       no progress output        -S   server answer on stderr ("  HTTP/1.1 200 OK", one block per hop)
//   -T 5     5 s network timeout       -O /dev/null   body discarded
// Observed: 200/404/500 print their status line; 4xx and 5xx make wget exit 1 ("server returned error"), so the status is
// read from the output, not the exit code. BusyBox follows redirects: the 302 block is printed, then the target's. The first
// status line counts – a redirect is an answer, whatever it leads to (it may be a host the edge cannot reach). A refused
// connection ("can't connect"), an unknown name ("bad address") and a hanging listener ("download timed out" after 5 s)
// print no status line and exit 1. The target comes from a validated site (host:port, healthPath) and is passed as one
// element of an argument array, never through a shell.
import fs from 'node:fs/promises';
import { constants as FS } from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { LOGIN_SOCKET } from './site-login.mjs';
import { DASH_SOCKET } from './site-dashboard.mjs';

/** failed probes in a row before a target counts as down */
export const HEALTH_FAILS = 3;
export const PROBE_TIMEOUT_S = 5;
/** total deadline of one probe inside the container: wget's -T is per read, so a trickling answer or a redirect chain with a
 *  slow second hop could run on for ever. BusyBox `timeout -k 2 10 PROG` (checked in the image) sends TERM after 10 s and KILL 2 s
 *  later – no wget outlives its probe. */
export const PROBE_DEADLINE_S = 10;
export const PROBE_KILL_S = 2;
/** at most this much of a probe's output is read: a target flooding its answer headers cannot grow the agent's memory; the
 *  status line comes first, so a capped probe is judged from what arrived */
export const PROBE_MAX_BYTES = 64 * 1024;
/** how long the agent waits for the exec call: longer than deadline + kill, so the in-container limit always strikes first */
export const PROBE_EXEC_MS = 15000;

/** wget argument list for one (checked) site; the URL is exactly http://<target><healthPath> */
export function probeArgs(site) {
  // a login address has no target: the sign-in service answers on a socket, which only curl can ask
  if (site.kind === 'login') return ['timeout', '-k', String(PROBE_KILL_S), String(PROBE_DEADLINE_S), 'curl', '-s', '-m', String(PROBE_TIMEOUT_S), '-D', '-', '-o', '/dev/null', '--unix-socket', LOGIN_SOCKET, 'http://login/api/health'];
  // the dashboard's own address: its front door answers on a socket too, for this name only
  if (site.kind === 'dashboard') return ['timeout', '-k', String(PROBE_KILL_S), String(PROBE_DEADLINE_S), 'curl', '-s', '-m', String(PROBE_TIMEOUT_S), '-D', '-', '-o', '/dev/null', '--unix-socket', DASH_SOCKET, `http://${site.domains[0]}/api/health`];
  return ['timeout', '-k', String(PROBE_KILL_S), String(PROBE_DEADLINE_S), 'wget', '-q', '-S', '-T', String(PROBE_TIMEOUT_S), '-O', '/dev/null', `http://${site.upstream}${site.healthPath ?? '/'}`];
}

const STATUS_LINE = /^\s*HTTP\/\d(?:\.\d)?\s+(\d{3})(?:\s|$)/m;
/** output of the probe → { up, status, ms }: any answer below 500 means the target is up, 5xx or no answer at all means down */
export function parseProbe(exitCode, output, ms) {
  const m = STATUS_LINE.exec(typeof output === 'string' ? output : '');
  const status = m ? Number(m[1]) : null;
  return { up: status !== null && status >= 100 && status < 500, status, ms };
}

/** exec call that threw → the probe result, or null when the probe could not run at all. Only the agent's own wait running out
 *  (the long exec/start call) counts as a failed probe; a Docker or connection error says nothing about the target. */
export function probeFromError(err, ms) {
  const waited = ms >= PROBE_EXEC_MS - 1000 && /timeout/i.test(String(err?.message ?? ''));
  return waited ? { up: false, status: null, ms } : null;
}

const iso = (now) => (now instanceof Date ? now : new Date(now)).toISOString();

/** previous entry (or undefined) + one probe result → the new entry. Down only after HEALTH_FAILS failures in a row, up again
 *  on the first success; `since` is the time of the last change of state. A target that was never seen up stays unknown. */
export function nextHealth(prev, result, now) {
  const checked = iso(now);
  const before = prev?.state ?? 'unknown';
  let state, fails;
  if (result.up) { state = 'up'; fails = 0; } else {
    fails = (prev?.fails ?? 0) + 1;
    state = fails >= HEALTH_FAILS ? 'down' : before;
  }
  const since = prev && state === before && prev.since ? prev.since : checked;
  return { state, fails, since, status: result.status, ms: result.ms, checked };
}

/** no probe was possible (the edge is stopped): unknown, count reset */
export function unknownHealth(prev, now) {
  const checked = iso(now);
  return { state: 'unknown', fails: 0, since: prev?.state === 'unknown' && prev.since ? prev.since : checked, status: null, ms: null, checked };
}

/** health.json in `dir` (a folder shared with the dashboard): temp file with a random name created exclusively (never through
 *  a planted link), then rename – readers see the old or the new file, never half of one; no temp file is left behind. */
export async function writeHealth(dir, map) {
  const file = path.join(dir, 'health.json');
  const tmp = path.join(dir, `.health.json.${crypto.randomBytes(8).toString('hex')}.tmp`);
  const body = JSON.stringify({ version: 1, written: new Date().toISOString(), sites: map }, null, 2) + '\n';
  const h = await fs.open(tmp, FS.O_WRONLY | FS.O_CREAT | FS.O_EXCL | FS.O_NOFOLLOW, 0o644);
  try {
    try { await h.writeFile(body); } finally { await h.close(); }
    await fs.rename(tmp, file);
  } catch (e) {
    await fs.rm(tmp, { force: true }).catch(() => {});
    throw e;
  }
}
