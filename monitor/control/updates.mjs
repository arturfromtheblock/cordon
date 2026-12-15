// Updates from the dashboard (Control › Updates): the agent starts a short-lived helper container that runs the
// stack's own deploy.sh on the host – exactly what `sudo ./deploy.sh …` does by hand (backup, build, health checks,
// automatic rollback). The helper is privileged and shares the host's PID namespace so `nsenter -t 1` reaches the
// host; only three fixed jobs exist and the only input is a version tag that was checked twice and must be in the list
// fetched from GitHub. The job survives a restart of the dashboard and of this agent (deploy.sh recreates both): its
// state lives in files of the agent folder and in the helper container, and is reconciled on every status call.
// Pure helpers are exported for tests (control/test/updates.test.mjs).
import path from 'node:path';

export const UPDATER = 'cordon-updater';
export const TAG_RE = /^v\d{1,3}\.\d{1,3}\.\d{1,3}$/;
export const JOBS = { check: '--check', install: null, pull: '--pull' };
/** base images the check reports on (deploy.sh --check) */
export const IMAGE_NAMES = ['nginx', 'fail2ban', 'acme', 'node'];
const SAFE_PATH = /^\/(?:[A-Za-z0-9._@+-]+\/)*[A-Za-z0-9._@+-]+$/;
const LOG_TAIL = 64 * 1024;

/** host path from a mount source; null when it is not a plain absolute path */
export function safeHostPath(p) {
  if (typeof p !== 'string' || !SAFE_PATH.test(p) || p.split('/').some((s) => s === '.' || s === '..')) return null;
  return p;
}

/** the stack folder and the agent folder on the host, from this agent's own mounts */
export function hostPaths(self, { agentDir, jailDir }) {
  const mounts = Array.isArray(self?.Mounts) ? self.Mounts : [];
  const src = (dest) => safeHostPath(mounts.find((m) => m?.Destination === dest)?.Source);
  const agent = src(agentDir);
  const jail = src(jailDir); // <edge>/fail2ban/jail.d
  if (!agent || !jail || !jail.endsWith('/fail2ban/jail.d')) return null;
  const edge = path.posix.dirname(path.posix.dirname(jail));
  return safeHostPath(edge) ? { edge, agent } : null;
}

/** the helper container: deploy.sh with one fixed argument, output into the agent folder (update.log; the daily
 *  version check writes update-check.log, so it never replaces the log of the last install) */
export function helperSpec({ image, edge, agent, arg, logName = 'update.log' }) {
  return {
    Image: image,
    // no shell string is built from input: the values are positional arguments of a fixed script
    Cmd: ['nsenter', '-t', '1', '-m', '-u', '-n', '-i', '--', '/bin/sh', '-c',
      'cd "$1" && exec ./deploy.sh "$2" > "$3" 2>&1', 'cordon-update', edge, arg, `${agent}/${logName}`],
    Env: ['HOME=/root', 'LANG=C.UTF-8', 'PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin'],
    Labels: { 'cordon.role': 'updater' },
    HostConfig: { Privileged: true, PidMode: 'host', NetworkMode: 'none', AutoRemove: false },
  };
}

/** deploy.sh --check → { current, tags, images, imageVersions } (only well-formed lines; at most 30 tags; images: name →
 *  new|current|error; imageVersions: name → { running, latest } – each a version or null when unknown) */
export function parseTags(out) {
  let current = null;
  const tags = [];
  const images = {};
  const imageVersions = {};
  const ver = (v) => (v === '-' ? null : v);
  for (const line of String(out ?? '').split('\n')) {
    const m = line.match(/^CURRENT ([A-Za-z0-9._-]{1,64})$/);
    if (m) current = m[1];
    const t = line.match(/^TAG (v\d{1,3}\.\d{1,3}\.\d{1,3})$/);
    if (t && tags.length < 30 && !tags.includes(t[1])) tags.push(t[1]);
    const im = line.match(/^IMAGE ([a-z0-9]{1,20}) (new|current|error)(?: ([A-Za-z0-9._+-]{1,40}) ([A-Za-z0-9._+-]{1,40}))?$/);
    if (im && IMAGE_NAMES.includes(im[1])) {
      images[im[1]] = im[2];
      if (im[3]) imageVersions[im[1]] = { running: ver(im[3]), latest: ver(im[4]) };
    }
  }
  return { current, tags, images, imageVersions };
}

/** the end of the log for the dashboard: colour codes and other control characters removed */
export function cleanLog(raw) {
  const s = String(raw ?? '');
  const tail = s.length > LOG_TAIL ? s.slice(-LOG_TAIL) : s;
  // eslint-disable-next-line no-control-regex
  return tail.replace(/\x1b\[[0-9;?]*[A-Za-z]/g, '').replace(/\r(?!\n)/g, '\n').replace(/[\x00-\x08\x0b-\x1f\x7f]/g, '');
}

/** is tag (vX.Y.Z) newer than the running version ("v0.8.0", "v0.8.0-3-gabc", "0.8.0")? unknown running version → false */
export function parseRef(v) {
  const m = typeof v === 'string' ? v.match(/^v?(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?:$|[-+])/) : null;
  return m ? m.slice(1, 4).map(Number) : null;
}
export function newerThan(tag, current) {
  const a = parseRef(tag), b = parseRef(current);
  if (!a || !b || !TAG_RE.test(tag)) return false;
  return a[0] - b[0] > 0 || (a[0] === b[0] && (a[1] - b[1] > 0 || (a[1] === b[1] && a[2] > b[2])));
}
