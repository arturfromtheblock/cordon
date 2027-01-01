// Installed software of the apps behind the sites (GET /software): for every target the running container in Cordon's
// networks is looked up and its package.json files are read through Docker's archive API – a read by the Docker daemon,
// nothing runs in the app and nothing is written. The dashboard compares the versions with the public vulnerability
// databases (the agent has no internet access). Pure apart from the injected `docker` call – test/software.test.mjs.
//
// App containers are untrusted: every answer is one small tar archive with a byte cap and a time limit; links,
// directories and anything else than a plain file are refused, and only names that follow npm's rules and versions that
// are semantic versions leave this module. An app that cannot be judged is "unknown" with a reason, never "nothing found".
import path from 'node:path';
import { exactVersion, fromNpm, nameOk, parsePackage, PUBLIC_REGISTRY, versionOk } from './package-rules.mjs';
import { readOs } from './os-packages.mjs';
import { LOCK_FILES, lockFits, MAX_LOCK, parseLock } from './lockfile.mjs';

export { exactVersion, fromNpm, MAX_LOCK, nameOk, parsePackage, versionOk };

export const MAX_PACKAGES = 200;
/** package.json of the app or of a package: larger ones are not read */
export const MAX_FILE = 512 * 1024;
/** tar around it: header, padding, end blocks and a possible extended header */
export const MAX_TAR = MAX_FILE + 8192;
export const READ_MS = 10_000;
/** one app may take this long in total */
export const APP_MS = 45_000;
/** the whole report: below the time the dashboard waits for it (lib/vulns-tick.ts); what is not read by then is "timeout" */
export const REPORT_MS = 150_000;
export const CACHE_MS = 5 * 60_000;
const PARALLEL = 4;
const MAX_CONTAINERS = 200;
/** how far up package.json and node_modules are looked for */
const MAX_UP = 4;

export const CONTAINER_ID = /^[a-f0-9]{12,64}$/;

const isObj = (v) => !!v && typeof v === 'object' && !Array.isArray(v);
const fail = (code) => Object.assign(new Error(`software: ${code}`), { code });

/** an octal field of a tar header; null when it is anything else (also the base-256 form for huge files) */
function octal(buf) {
  const s = buf.toString('latin1').replace(/[\0 ]+$/, '').trim();
  return /^[0-7]{1,11}$/.test(s) ? parseInt(s, 8) : null;
}

/** The one regular file `name` a tar answer of the archive API holds. Throws with `code`: link, not_file, too_large,
 *  malformed (also for an answer that was cut off at the cap). */
export function fileFromTar(buf, name, max = MAX_FILE) {
  let at = 0;
  // extended headers (long names, times with fractions) may come first; more than a few are not normal
  for (let n = 0; n < 4; n++) {
    const h = buf.subarray(at, at + 512);
    if (h.length < 512) throw fail('malformed');
    const sum = octal(h.subarray(148, 156));
    let real = 0;
    for (let i = 0; i < 512; i++) real += i >= 148 && i < 156 ? 32 : h[i];
    if (sum === null || sum !== real) throw fail('malformed');
    const type = String.fromCharCode(h[156]);
    if (type === '1' || type === '2') throw fail('link');
    const size = octal(h.subarray(124, 136));
    if (type === 'x' || type === 'g' || type === 'L') {
      if (size === null || size > 4096) throw fail('malformed');
      const ext = buf.subarray(at + 512, at + 512 + size).toString('latin1');
      if (type !== 'L' && /(?:^|\n)\d+ (?:size|linkpath)=/.test(ext)) throw fail('malformed');
      at += 512 + Math.ceil(size / 512) * 512;
      continue;
    }
    if (type !== '0' && type !== '\0') throw fail('not_file');
    if (size === null) throw fail('malformed');
    if (size > max) throw fail('too_large');
    const own = h.subarray(0, 100).toString('latin1').replace(/\0.*$/s, '');
    if (path.posix.basename(own) !== name) throw fail('malformed');
    const data = buf.subarray(at + 512, at + 512 + size);
    if (data.length < size) throw fail('malformed');
    return data;
  }
  throw fail('malformed');
}

/** The plain files of a tar answer for a whole folder, as { name, data }. Links, long names and anything else are passed
 *  over; a broken or cut-off archive throws. */
export function* filesFromTar(buf, max) {
  let at = 0, skip = false;
  for (let n = 0; n < max; n++) {
    const h = buf.subarray(at, at + 512);
    if (h.length < 512) throw fail('malformed');
    if (h.every((b) => b === 0)) return; // end of the archive
    const size = octal(h.subarray(124, 136));
    if (size === null || at + 512 + size > buf.length) throw fail('malformed');
    const type = String.fromCharCode(h[156]), end = at + 512 + Math.ceil(size / 512) * 512;
    // after an extended header or a long name the next header does not tell the real name
    if (type === 'x' || type === 'L') skip = true;
    else if (type === '0' || type === '\0') {
      if (!skip) yield { name: h.subarray(0, 100).toString('latin1').replace(/\0.*$/s, ''), data: buf.subarray(at + 512, at + 512 + size) };
      skip = false;
    } else skip = false;
    at = end;
  }
  throw fail('too_large');
}

/** npm's list of a node_modules folder → may this package be named? false for links (workspaces) and other registries */
export function lockAllows(lock, dep) {
  const e = isObj(lock?.packages) && Object.hasOwn(lock.packages, `node_modules/${dep}`) ? lock.packages[`node_modules/${dep}`] : null;
  return !isObj(e) || (e.link !== true && (typeof e.resolved !== 'string' || PUBLIC_REGISTRY.test(e.resolved)));
}

/** folder and its parents, nearest first */
function upwards(dir, max = MAX_UP) {
  const out = [];
  for (let d = dir; out.length < max; d = path.posix.dirname(d)) { out.push(d); if (d === '/') break; }
  return out;
}

/** the folders whose package.json may be the app's: the working folder, then the one of the started script and its parents */
export function appDirs(config) {
  const wd = typeof config?.WorkingDir === 'string' && config.WorkingDir.startsWith('/') && !config.WorkingDir.includes('\0') && config.WorkingDir.length <= 500
    ? path.posix.normalize(config.WorkingDir).replace(/(.)\/$/, '$1') : '/';
  const out = [wd];
  const args = [config?.Entrypoint, config?.Cmd].flatMap((x) => (Array.isArray(x) ? x : [])).filter((x) => typeof x === 'string' && x.length <= 2000);
  const script = args.flatMap((a) => a.split(/[\s"';&|]+/)).find((a) => /^[\w@./-]{1,500}\.[cm]?js$/.test(a));
  if (script) for (const d of upwards(path.posix.dirname(path.posix.resolve(wd, script)))) if (!out.includes(d)) out.push(d);
  return out;
}

/** runs `fn` over `items`, at most `n` at a time, results in order */
async function pool(items, n, fn) {
  const out = new Array(items.length);
  let next = 0;
  await Promise.all(Array.from({ length: Math.min(n, items.length) }, async () => {
    while (next < items.length) { const i = next++; out[i] = await fn(items[i]); }
  }));
  return out;
}

/** the plain file `file` of the container; null = not there. Throws for everything that is there but not readable. */
export async function readFile(docker, id, file, signal, max = MAX_FILE) {
  let buf;
  try {
    buf = await docker('GET', `/containers/${id}/archive?path=${encodeURIComponent(file)}`, undefined, { raw: true, timeout: READ_MS, maxBytes: max + 8192, signal });
  } catch (e) {
    if (signal.aborted) throw fail('timeout');
    if (e?.status === 404) return null;
    throw fail(e?.status >= 400 && e.status < 500 ? 'unreadable' : 'docker');
  }
  return fileFromTar(buf, path.posix.basename(file), max);
}
/** a whole folder as the tar Docker answers with; null = not there */
async function readFolder(docker, id, dir, signal, max) {
  let buf;
  try {
    buf = await docker('GET', `/containers/${id}/archive?path=${encodeURIComponent(dir)}`, undefined, { raw: true, timeout: READ_MS, maxBytes: max, signal });
  } catch (e) {
    if (signal.aborted) throw fail('timeout');
    if (e?.status === 404) return null;
    throw fail(e?.status >= 400 && e.status < 500 ? 'unreadable' : 'docker');
  }
  return buf;
}
async function readPackage(docker, id, file, signal) {
  const buf = await readFile(docker, id, file, signal);
  if (!buf) return null;
  const p = parsePackage(buf);
  if (!p) throw fail('malformed');
  return p;
}

export const nameOf = (c) => { const name = String(c?.Name ?? '').replace(/^\//, ''); return /^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/.test(name) ? name : null; };
const nothing = { packages: [], indirect: [], missing: [], lock: null, skipped: 0, excluded: 0, partial: false };
const unknown = (reason, container = null) => ({ container, status: 'unknown', reason, node: null, ...nothing });

/** The app's lockfile: npm's list of what is installed, else the first lockfile beside package.json or above it. null = none,
 *  { code } = Docker gone or out of time, else { file, data } with data null for one that cannot be used. */
async function readLock(docker, id, roots, app, lockOf, signal) {
  const hasRegistry = (l) => isObj(l?.packages) && Object.keys(l.packages).length > 0;
  for (const root of roots) {
    const list = await lockOf(root);
    if (hasRegistry(list)) {
      try { return { file: '.package-lock.json', data: parseLock('package-lock.json', JSON.stringify(list), app) }; } catch { /* the file itself may do */ }
    }
  }
  for (const root of roots) for (const file of LOCK_FILES) {
    let buf;
    try { buf = await readFile(docker, id, path.posix.join(root, file), signal, MAX_LOCK); } catch (e) {
      return e.code === 'timeout' || e.code === 'docker' ? { code: e.code } : { file, data: null };
    }
    if (!buf) continue;
    try { return { file, data: parseLock(file, buf, app) }; } catch { return { file, data: null }; }
  }
  return null;
}

/** Docker answers 404 for a missing file and for a container that was replaced meanwhile: only a second look tells them apart */
async function gone(docker, id) {
  const now = await docker('GET', `/containers/${id}/json`, undefined, { timeout: READ_MS }).catch(() => null);
  return !now || now.State?.Running === false;
}

/** What runs in one container (its inspect answer): Node version and the direct dependencies with their installed version.
 *  What a build has bundled (its folder is gone) comes from the lockfile, when the image has one that fits the packages read.
 *  indirect = what the direct ones bring along (from the lockfile), missing = names of direct ones without a version,
 *  lock = { file, state: ok | stale | unreadable }, skipped = could not be read, excluded = left out on purpose (not from
 *  npm), partial = not one package of the app read. */
export async function readContainer(docker, c, limits = {}) {
  const container = nameOf(c);
  const id = String(c?.Id ?? '');
  if (!CONTAINER_ID.test(id)) return unknown('docker', container);
  const signal = AbortSignal.timeout(limits.ms ?? APP_MS);
  const env = (Array.isArray(c.Config?.Env) ? c.Config.Env : []).find((x) => typeof x === 'string' && x.startsWith('NODE_VERSION='))?.slice(13).replace(/^v/, '');
  const node = versionOk(env) ? env : null;
  let app = null, dir = null;
  try {
    for (const d of appDirs(c.Config)) {
      app = await readPackage(docker, id, path.posix.join(d, 'package.json'), signal);
      if (app) { dir = d; break; }
    }
  } catch (e) { return unknown(e.code === 'timeout' || e.code === 'docker' ? e.code : 'unreadable', container); }
  if (!app) {
    if (await gone(docker, id)) return unknown('not_found', container);
    return node ? { container, status: 'ok', reason: null, node, ...nothing, partial: true } : unknown('not_node', container);
  }

  const roots = upwards(dir);
  const locks = new Map();
  const lockOf = (root) => {
    if (!locks.has(root)) locks.set(root, readFile(docker, id, path.posix.join(root, 'node_modules/.package-lock.json'), signal, limits.lock ?? MAX_LOCK).then((b) => (b ? JSON.parse(b.toString('utf8')) : null)).catch(() => null));
    return locks.get(root);
  };
  let installed = 0, stop = null;
  const wanted = app.deps.slice(0, MAX_PACKAGES);
  // per dependency: { name, version }, 'excluded', or null (no version found)
  const found = await pool(wanted, PARALLEL, async ([dep, spec]) => {
    if (stop || !nameOk(dep)) return null;
    if (!fromNpm(spec)) return 'excluded';
    for (const root of roots) {
      let p;
      try { p = await readPackage(docker, id, path.posix.join(root, 'node_modules', dep, 'package.json'), signal); } catch (e) {
        if (e.code === 'timeout' || e.code === 'docker') stop ??= e.code;
        return null;
      }
      if (!p) continue;
      installed++;
      // the installed name counts ("x": "npm:y@1" installs y in the folder x)
      if (p.private || !lockAllows(await lockOf(root), dep)) return 'excluded';
      return p.version ? { name: p.name ?? dep, version: p.version } : null;
    }
    const v = exactVersion(spec); // bundled into the build: the folder is gone, an exact version still tells which one
    return v ? { name: dep, version: v } : null;
  });
  let lock = null, indirect = [];
  if (!stop && wanted.length) {
    const r = await readLock(docker, id, roots, app, lockOf, signal);
    if (r?.code) stop = r.code;
    else if (r) {
      lock = { file: r.file, state: r.data ? 'ok' : 'unreadable' };
      if (r.data && !lockFits(r.data, found.filter((p) => p && p !== 'excluded'))) lock.state = 'stale';
      // the file knows the registry of a package whose folder does not tell; an old file does too
      const secret = new Set(r.data?.secret);
      wanted.forEach(([dep], i) => { if (secret.has(dep) || secret.has(found[i]?.name)) found[i] = 'excluded'; });
      if (lock.state === 'ok') {
        const never = new Set(wanted.filter((_, i) => found[i] === 'excluded').map(([d]) => d));
        const byDep = new Map(r.data.direct.map((p) => [p.dep, p]));
        wanted.forEach(([dep], i) => { const p = byDep.get(dep); if (!found[i] && p) found[i] = { name: p.name, version: p.version }; });
        indirect = r.data.indirect.filter((p) => !never.has(p.name)).map((p) => (never.has(p.via) ? { ...p, via: '' } : p));
      }
    }
  }
  // an answer that is only half there would read as "nothing found": better none at all
  if (stop) return unknown(stop, container);
  if (await gone(docker, id)) return unknown('not_found', container);
  // a package.json alone does not make a Node app (build tools of a PHP or Python app have one too)
  if (!node && !installed) return unknown('not_node', container);
  const known = found.filter((p) => p && p !== 'excluded');
  const excluded = found.filter((p) => p === 'excluded').length;
  const packages = new Map(known.map((p) => [`${p.name}@${p.version}`, p]));
  return { container, status: 'ok', reason: null, node, packages: [...packages.values()], indirect: indirect.filter((p) => !packages.has(`${p.name}@${p.version}`)),
    missing: app.deps.filter(([d], i) => nameOk(d) && !found[i]).map(([d]) => d).slice(0, MAX_PACKAGES), lock,
    skipped: app.deps.length - known.length - excluded, excluded, partial: app.deps.length > 0 && !packages.size };
}

/** readContainer and the packages of the operating system (os-packages.mjs). Those also say something about an app that is
 *  no Node app. `os` is missing when there was no answer, null when the image has no system (see readOs). */
export async function readSoftware(docker, c, limits = {}) {
  const end = performance.now() + (limits.ms ?? APP_MS);
  const r = await readContainer(docker, c, limits);
  const left = Math.floor(end - performance.now()), id = String(c?.Id ?? '');
  if (r.reason === 'not_found' || r.reason === 'docker' || r.reason === 'timeout' || left <= 0) return r;
  const signal = AbortSignal.timeout(left);
  try {
    const os = await readOs({ read: (f, max) => readFile(docker, id, f, signal, max), readDir: (f, max) => readFolder(docker, id, f, signal, max), files: filesFromTar });
    // missing files of a container that was replaced meanwhile say nothing
    return os?.state !== 'ok' && await gone(docker, id) ? r : { ...r, os };
  } catch { return r; }
}

/** the container a target name or address means: container name, alias or DNS name first, then host name, then address */
export function findContainer(host, containers, networks) {
  const h = host.toLowerCase();
  const rank = (c) => {
    const nets = Object.entries(isObj(c.NetworkSettings?.Networks) ? c.NetworkSettings.Networks : {}).filter(([n]) => networks.has(n)).map(([, v]) => v ?? {});
    if (!nets.length) return 0;
    const same = (v) => typeof v === 'string' && v.toLowerCase() === h;
    if (same(String(c.Name ?? '').replace(/^\//, ''))) return 4;
    if (nets.some((n) => [...(n.Aliases ?? []), ...(n.DNSNames ?? [])].some(same))) return 3;
    if (same(c.Config?.Hostname)) return 2;
    return nets.some((n) => same(n.IPAddress) || same(n.GlobalIPv6Address)) ? 1 : 0;
  };
  let best = null, top = 0;
  for (const c of containers) { const r = rank(c); if (r > top) { best = c; top = r; } }
  return best;
}

/**
 * The report of GET /software. `sites`: checked sites (id, upstream); `nginx`: container whose networks count besides
 * `network`; `self`: the dashboard's container, reported with self: true (left out when null). `read` and `none` say what
 * is read from a container and what stands for one that cannot be judged (routes.mjs reads the routes the same way).
 */
export async function softwareReport({ docker, sites, nginx, self, network = 'cordon', now = Date.now(), ms = REPORT_MS, read: readOne = readSoftware, none = unknown }) {
  const end = performance.now() + ms;
  const inspect = (id) => docker('GET', `/containers/${encodeURIComponent(id)}/json`, undefined, { timeout: READ_MS }).catch(() => null);
  const targets = new Map();
  for (const s of sites) {
    if (!s.upstream || s.kind) continue; // the address of the sign-in service or of the dashboard: no application behind it
    if (!targets.has(s.upstream)) targets.set(s.upstream, []);
    targets.get(s.upstream).push(s.id);
  }
  const networks = new Set([network]);
  let list = [], dockerOk = true;
  if (targets.size) {
    const edge = await inspect(nginx);
    for (const n of Object.keys(isObj(edge?.NetworkSettings?.Networks) ? edge.NetworkSettings.Networks : {})) networks.add(n);
    for (const n of ['host', 'none', 'bridge']) networks.delete(n);
    const running = await docker('GET', '/containers/json', undefined, { timeout: READ_MS }).catch(() => null);
    dockerOk = Array.isArray(running);
    const near = (dockerOk ? running : []).filter((c) => CONTAINER_ID.test(String(c?.Id)) && Object.keys(c.NetworkSettings?.Networks ?? {}).some((n) => networks.has(n)));
    list = (await pool(near.slice(0, MAX_CONTAINERS), PARALLEL, (c) => inspect(c.Id))).filter(Boolean);
  }
  const one = (c) => { const left = Math.floor(end - performance.now()); return left > 0 ? readOne(docker, c, { ms: Math.min(APP_MS, left) }) : none('timeout', nameOf(c)); };
  const read = new Map(); // one container behind several targets is read once
  const of = (c) => { if (!read.has(c.Id)) read.set(c.Id, one(c)); return read.get(c.Id); };
  const own = self ? await inspect(self) : null;
  const mine = own ? await one(own) : none('docker');
  const apps = await pool([...targets], 2, async ([upstream, ids]) => {
    const host = upstream.slice(0, upstream.lastIndexOf(':')).replace(/^\[|\]$/g, '');
    const c = findContainer(host, list, networks);
    return { upstream, self: false, sites: ids, ...(c ? await of(c) : none(dockerOk ? 'not_found' : 'docker')) };
  });
  if (self) apps.push({ upstream: null, self: true, sites: [], ...mine });
  return { checkedAt: new Date(now).toISOString(), apps };
}

/** one run at a time and its answer for CACHE_MS, so page views can never turn into load on Docker */
export function cached(run, ms = CACHE_MS, clock = Date.now) {
  let last = null, going = null;
  return () => {
    if (last && clock() - last.at < ms && clock() >= last.at) return Promise.resolve(last.value);
    going ??= run().then((value) => { last = { at: clock(), value }; return value; }).finally(() => { going = null; });
    return going;
  };
}
