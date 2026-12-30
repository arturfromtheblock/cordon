// ─────────────────────────────────────────────────────────────
// cordon-control – control agent for Cordon
//
// The only container with access to the Docker socket. Reachable ONLY through the internal Docker network
// "cordon-monitor-internal" (no internet, no LAN) and only with the shared key CONTROL_TOKEN.
// Fixed allow list: only the three edge containers, only these actions. No dependencies (Node only).
// Also renders the sites (sites.json → nginx server blocks), the API ingest hosts and own certificates per site, and
// keeps pending stack settings (agent/stack.env) for setup.sh --apply.
// ─────────────────────────────────────────────────────────────
import http from 'node:http';
import { execFile } from 'node:child_process';
import net from 'node:net';
import fs from 'node:fs/promises';
import { constants as FS } from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { UPDATER, TAG_RE, JOBS, REPLACES, hostPaths, helperSpec, newerThan, parseRef, parseTags, cleanLog as cleanUpdateLog } from './updates.mjs';
import { backupDue, checkTarget, formatConf, parseConf, parseFailed, parseKeygen, parseOk } from './backup.mjs';
import { EXIT_BUSY, checkWafConf, parseWafNote, wafConf, wafDue } from './waf-auto.mjs';
import { autoCheckConf, autoCheckRuns, checkAutoCheck } from './update-check.mjs';
import { recordRenewal, pruneRenewals, writeRenewals } from './renewals.mjs';
import { probeArgs, parseProbe, probeFromError, PROBE_EXEC_MS, PROBE_MAX_BYTES, nextHealth, unknownHealth, writeHealth } from './health.mjs';
import { readCapped } from './read-capped.mjs';
import { cached, softwareReport } from './software.mjs';
import { parseUpload } from './lockfile.mjs';
import { noRoutes, readRoutes } from './routes.mjs';
import { checkUaRules, renderUaRules } from './ua-rules.mjs';
import { checkBanPaths, defaultBanPaths, renderBanPaths, storedBanPaths } from './ban-paths.mjs';
import { checkFront, checkRanges, defaultFront, frontNets, renderFront, storedFront } from './front.mjs';
import { attackOn, checkMinutes, checkProtect, defaultProtect, DROP_CONTAINER, dropFigures, dropNow, dropSpec, keepList, openHooks, startAttack, stopAttack, storedProtect } from './protect.mjs';
import { BOT_COUNTS, checkDetect, defaultDetect, renderBotList, siteDetect, storedDetect, withPaths } from './detect.mjs';
import { appliedState, checkLocalNets, parseLocalNets, renderLocalNets } from './local-nets.mjs';
import { HOOK_SCRIPT, SECURE_CMD, SYNC_SCRIPT, USE_CMD, dnsRefused, domainArgs, formatDns, isProvider, maskSecrets, nextDns, parseDns, parseUse, planOf, publicDns, secretsOf, syncEnv, withoutAccess } from './dns-providers.mjs';
import { checkLoginSites, createLogin, loginErr } from './login.mjs';
import { loginAddresses } from './site-login.mjs';
import { createDevices } from './devices.mjs';
import { storedSites, checkSite, checkStack, checkStackMerged, checkStackValue, checkIngestToken, emailOk as emailRule, forbiddenTarget, normHost, normUpstream, renderEnvAllow, renderIngest, renderSite, siteErr, stackKeyFits, STACK_KEYS } from './sites.mjs';

const PORT = Number(process.env.PORT || 7070);
const TOKEN = process.env.CONTROL_TOKEN || '';
const SOCKET = process.env.DOCKER_SOCKET || '/var/run/docker.sock';
const CONTROL_DIR = process.env.CONTROL_DIR || '/cordon/control';
const BLOCKLIST_DIR = process.env.BLOCKLIST_DIR || '/cordon/blocklist';
const NGINX = process.env.NGINX_CONTAINER || 'cordon-nginx';
const F2B = process.env.F2B_CONTAINER || 'cordon-fail2ban';
const ACME = process.env.ACME_CONTAINER || 'cordon-acme';
const CONTAINERS = [NGINX, F2B, ACME];
// sign-in in front of apps (login.mjs): only there while it is switched on
const LOGIN = process.env.LOGIN_CONTAINER || 'cordon-login';
const LOGIN_DIR = process.env.LOGIN_DIR || '/cordon/login';
const MODES = ['normal', 'lockdown', 'maintenance', 'off'];
const MODE_FILE = path.join(CONTROL_DIR, 'mode.conf');
const STATE_FILE = path.join(CONTROL_DIR, 'state.json');
const F2B_JAIL_DIR = process.env.F2B_JAIL_DIR || '/cordon/f2b-jail';
const POLICY_JAIL = path.join(F2B_JAIL_DIR, 'zz-policy.local');
const POLICY_FILE = path.join(CONTROL_DIR, 'f2b-policy.json');
const THREAT_SRC = process.env.THREAT_SRC || '/monitor-threat/threat.conf';
const GEO_POLICY_FILE = path.join(CONTROL_DIR, 'geo.policy');
const JAILS = ['cordon-probe', 'cordon-notfound', 'cordon-limit', 'cordon-auth', 'cordon-modsec', 'cordon-trap'];
// v1.2.0: the jails of the detection – no twin *-xs (nginx writes no line for a request sent for another site)
const DECOY_JAILS = ['cordon-decoy', 'cordon-decoy-br'];
const POLICY_JAILS = [...JAILS, ...DECOY_JAILS];
// the same jails for requests a browser sent for another site (xs=1 in the log, fail2ban/filter.d/cordon-*-xs.conf): they
// follow the rule of the jail without "-xs" and are not shown on their own in the ban rules
const XS_JAILS = JAILS.map((j) => `${j}-xs`);
// v0.22.0: a policy saved before the jail existed has no entry for it – it gets the values of fail2ban/jail.d/cordon.local
const JAIL_DEFAULTS = {
  'cordon-trap': { enabled: true, maxretry: 2, findtime: 10 },
  'cordon-decoy': { enabled: true, maxretry: 1, findtime: 10 },
  'cordon-decoy-br': { enabled: true, maxretry: 2, findtime: 10 },
};
// jails younger than the first version: a policy file left behind after a rollback must not switch on a jail the older
// stack has no filter for (renderPolicy)
const LATE_JAILS = Object.keys(JAIL_DEFAULTS);

if (TOKEN.length < 32) {
  console.error('[cordon-control] CONTROL_TOKEN missing or too short (min. 32 characters) – exiting');
  process.exit(1);
}
const log = (...a) => console.log(new Date().toISOString(), '[cordon-control]', ...a);
const by = (m) => (m.by ? `by ${m.by}` : '');

// ── Docker Engine API via the Unix socket ─────────────────────
function docker(method, url, body, { raw = false, timeout = 60000, signal, maxBytes = Infinity } = {}) {
  return new Promise((resolve, reject) => {
    const data = body === undefined ? undefined : Buffer.from(JSON.stringify(body));
    const req = http.request({
      socketPath: SOCKET, method, path: url, timeout, signal,
      headers: data ? { 'Content-Type': 'application/json', 'Content-Length': data.length } : {},
    }, (res) => {
      // with a byte cap the request is destroyed once the cap is reached; what arrived until then is the answer
      readCapped(res, maxBytes, () => req.destroy()).then(({ buf }) => {
        if (res.statusCode >= 400) {
          let msg = buf.toString('utf8');
          try { msg = JSON.parse(msg).message || msg; } catch {}
          return reject(Object.assign(new Error(msg), { status: res.statusCode }));
        }
        if (raw) return resolve(buf);
        if (!buf.length) return resolve(null);
        try { resolve(JSON.parse(buf.toString('utf8'))); } catch { resolve(buf.toString('utf8')); }
      }, reject);
    });
    req.on('timeout', () => req.destroy(new Error('Docker does not respond (timeout)')));
    req.on('error', reject);
    if (data) req.write(data);
    req.end();
  });
}

// Docker output without TTY is split into frames with an 8-byte header
function demux(buf) {
  let out = '', i = 0;
  while (i + 8 <= buf.length) {
    const len = buf.readUInt32BE(i + 4);
    out += buf.subarray(i + 8, i + 8 + len).toString('utf8');
    i += 8 + len;
  }
  return out || buf.toString('utf8');
}

/** `maxBytes` caps what is read of the command's output (the attach stream is closed at the cap); a capped output keeps its
 *  beginning (`maxOut` characters), an uncapped one its end. `env` = extra environment of this command (secrets go this way,
 *  never into `cmd`), `mask` is applied to the output before anything is cut off */
async function exec(container, cmd, timeout = 60000, maxOut = 8000, signal = undefined, maxBytes = Infinity, { env, mask } = {}) {
  const Env = env && Object.keys(env).length ? Object.entries(env).map(([k, v]) => `${k}=${v}`) : undefined;
  const { Id } = await docker('POST', `/containers/${container}/exec`, { AttachStdout: true, AttachStderr: true, Tty: false, Cmd: cmd, Env }, { signal });
  const raw = await docker('POST', `/exec/${Id}/start`, { Detach: false, Tty: false }, { raw: true, timeout, signal, maxBytes });
  const capped = raw.length >= maxBytes;
  const info = await docker('GET', `/exec/${Id}/json`);
  const out = (mask ? mask(demux(raw)) : demux(raw)).trim();
  return { exitCode: info?.ExitCode ?? null, output: capped ? out.slice(0, maxOut) : out.slice(-maxOut), truncated: capped || out.length > maxOut };
}

/** a command in the acme.sh container under its own `timeout` (GNU coreutils in the image): when the agent gives up
 *  waiting, acme.sh (and the curl/sleep it started – timeout signals its whole process group) is stopped too, so a
 *  timed-out job never keeps running behind a released lock. TERM a few seconds before the agent's limit, KILL at it.
 *  The access to a DNS provider is taken out of the output here, so it reaches no log and no answer. */
async function acmeExec(cmd, ms = 60000, maxOut = 8000, signal = undefined, env = undefined) {
  const secs = Math.max(1, Math.floor(ms / 1000) - 5);
  const secrets = [...secretsOf(await readDns()), envOf(await inspectContainer(ACME)).DEDYN_TOKEN];
  return exec(ACME, ['timeout', '-k', '4', String(secs), ...cmd], ms, maxOut, signal, Infinity, { env, mask: (out) => maskSecrets(out, secrets) });
}

function cpuPercent(s) {
  const cpu = s?.cpu_stats, pre = s?.precpu_stats;
  if (!cpu || !pre) return null;
  const d = (cpu.cpu_usage?.total_usage ?? 0) - (pre.cpu_usage?.total_usage ?? 0);
  const sys = (cpu.system_cpu_usage ?? 0) - (pre.system_cpu_usage ?? 0);
  const n = cpu.online_cpus || cpu.cpu_usage?.percpu_usage?.length || 1;
  return sys > 0 && d >= 0 ? Math.round((d / sys) * n * 1000) / 10 : null;
}

// Load figures (CPU, memory) are sampled in the background: Docker's stats call waits for a second sample (1–2 s per
// container), so /status – and with it every dashboard page – must never wait for it. Every STATS_TICK_MS (15 s;
// tests may shorten it, never below 1 s) for the stack's containers; a figure older than four ticks is not shown.
const STATS_TICK_MS = Math.min(60000, Math.max(1000, Number(process.env.STATS_TICK_MS) || 15000));
const loadCache = new Map();
let sampling = false;
async function sampleLoad() {
  if (sampling) return;
  sampling = true;
  try {
    await Promise.all([...CONTAINERS, LOGIN, ...SELF].map(async (name) => {
      try {
        const s = await docker('GET', `/containers/${name}/stats?stream=false`, undefined, { timeout: 8000 });
        const cache = s?.memory_stats?.stats?.inactive_file ?? s?.memory_stats?.stats?.cache ?? 0;
        const memory = s?.memory_stats?.usage != null ? Math.max(0, s.memory_stats.usage - cache) : null;
        loadCache.set(name, { cpu: cpuPercent(s), memory, at: Date.now() });
      } catch { loadCache.delete(name); }
    }));
  } finally { sampling = false; }
}
function cachedLoad(name) {
  const l = loadCache.get(name);
  return l && Date.now() - l.at < STATS_TICK_MS * 4 ? l : { cpu: null, memory: null };
}

async function containerStatus(name) {
  try {
    const c = await docker('GET', `/containers/${name}/json`, undefined, { timeout: 8000 });
    const running = !!c.State?.Running;
    const { cpu, memory } = running ? cachedLoad(name) : { cpu: null, memory: null };
    return {
      name, exists: true, status: c.State?.Status, running,
      health: c.State?.Health?.Status ?? null, startedAt: c.State?.StartedAt ?? null,
      restartCount: c.RestartCount ?? 0, image: c.Config?.Image ?? null, cpu, memory,
    };
  } catch (e) {
    return { name, exists: false, status: 'missing', running: false, error: e.message };
  }
}

// ── Operating mode ────────────────────────────────────────────
async function readState() {
  try { return JSON.parse(await fs.readFile(STATE_FILE, 'utf8')); } catch { return { mode: 'normal', since: null }; }
}
// The block-list folder is shared with the Fail2Ban container – never follow links planted there:
// the temporary file gets a random name and is created exclusively (O_EXCL does not follow symlinks),
// rename() replaces a link instead of writing through it.
async function writeAtomic(file, content, mode = 0o644) {
  const tmp = path.join(path.dirname(file), `.${path.basename(file)}.${crypto.randomBytes(8).toString('hex')}.tmp`);
  const h = await fs.open(tmp, FS.O_WRONLY | FS.O_CREAT | FS.O_EXCL | FS.O_NOFOLLOW, mode);
  try {
    try { await h.writeFile(content); } finally { await h.close(); }
    await fs.rename(tmp, file);
  } catch (e) {
    await fs.rm(tmp, { force: true }).catch(() => {}); // no leftovers (one in fail2ban/jail.d would block deploy.sh)
    throw e;
  }
}
// All changes to block lists, mode and policy run one after another – two parallel requests would otherwise both
// read the old file and the later rename would silently drop the other change.
let queue = Promise.resolve();
function serial(fn) {
  const p = queue.then(fn, fn);
  queue = p.catch(() => {});
  return p;
}
const modeOf = (conf) => (/^0 444;/m.test(conf ?? '') ? 'lockdown' : /^0 503;/m.test(conf ?? '') ? 'maintenance' : 'normal');
/**
 * Reads a regular file without following a symlink (null when missing). One open with O_NOFOLLOW|O_NONBLOCK, then
 * fstat and read on that same handle: an lstat followed by a read by path could be raced (a link or FIFO swapped in
 * between by another container writing the folder), and a FIFO would block the serial queue forever.
 */
async function readRegular(file) {
  const h = await fs.open(file, FS.O_RDONLY | FS.O_NOFOLLOW | FS.O_NONBLOCK).catch((e) => {
    if (e.code === 'ENOENT') return null;
    throw Object.assign(new Error(`${path.basename(file)} is not a regular file – refusing to touch it`), { status: 409 });
  });
  if (!h) return null;
  try {
    const st = await h.stat();
    if (!st.isFile()) throw Object.assign(new Error(`${path.basename(file)} is not a regular file – refusing to touch it`), { status: 409 });
    if (st.size > 64 * 1024 * 1024) throw Object.assign(new Error(`${path.basename(file)} is too large`), { status: 413 });
    return await h.readFile('utf8');
  } finally { await h.close(); }
}
const MODE_CONF = {
  normal: '# normal operation (set by Cordon)\n',
  lockdown: '# lockdown – LAN/VPN only (set by Cordon)\n0 444;\n',
  maintenance: '# maintenance – external clients see the maintenance page (set by Cordon)\n0 503;\n',
};

async function setMode(mode, meta) {
  if (!MODES.includes(mode)) throw Object.assign(new Error('unknown mode'), { status: 400 });
  const steps = [];
  if (mode === 'off') {
    await docker('POST', `/containers/${NGINX}/stop?t=10`).catch((e) => { if (e.status !== 304) throw e; });
    steps.push(`${NGINX} stopped`);
  } else {
    const before = await readRegular(MODE_FILE);
    await writeAtomic(MODE_FILE, MODE_CONF[mode]);
    steps.push(`mode.conf → ${mode}`);
    try {
      const st = await containerStatus(NGINX);
      if (!st.running) {
        await docker('POST', `/containers/${NGINX}/start`).catch((e) => { if (e.status !== 304) throw e; });
        steps.push(`${NGINX} started`);
      } else {
        // the watcher reloads within 5 s – check and reload right away so the mode applies immediately
        const t = await exec(NGINX, ['nginx', '-t', '-q']);
        if (t.exitCode !== 0) throw Object.assign(new Error(`nginx check failed: ${t.output}`), { status: 500 });
        const r = await exec(NGINX, ['nginx', '-s', 'reload']);
        if (r.exitCode !== 0) throw Object.assign(new Error(`nginx reload failed: ${r.output}`), { status: 500 });
        steps.push('nginx reloaded');
      }
    } catch (e) {
      // keep mode.conf and state.json in step: the previous mode stays in force
      await writeAtomic(MODE_FILE, before ?? MODE_CONF.normal).catch(() => {});
      throw e;
    }
  }
  const state = { mode, since: new Date().toISOString(), by: meta.by || null, reason: meta.reason || null };
  await writeAtomic(STATE_FILE, JSON.stringify(state, null, 2));
  log(`mode ${mode}`, by(meta), meta.reason ? `– ${meta.reason}` : '');
  return { state, steps };
}

// ── User-agent rules (control/ua-rules.json → control/ua-rules.conf, included by every site's map) ──────────────
// The dashboard sends the whole set; it is checked again here (ua-rules.mjs, same cases as the dashboard), rendered,
// tested with nginx -t and reloaded. A rejected file is put back, so nginx never keeps a set it could not load.
const UA_JSON = path.join(CONTROL_DIR, 'ua-rules.json');
const UA_CONF = path.join(CONTROL_DIR, 'ua-rules.conf');
const uaFail = (status, message) => Object.assign(new Error(message), { status, uaRules: true });
async function getUaRules() {
  const t = await readRegular(UA_JSON);
  if (t === null) return { blockEmpty: false, rules: [] };
  return checkUaRules(JSON.parse(t));
}
async function writeUaConf(text) {
  const before = await readRegular(UA_CONF);
  if (before === text) return false;
  await writeAtomic(UA_CONF, text);
  const restore = async () => { if (before === null) await fs.rm(UA_CONF, { force: true }); else await writeAtomic(UA_CONF, before); };
  let t;
  try { t = await testNginx(); } catch (e) { await restore(); throw e; }
  if (!t.ok) {
    await restore();
    log('user-agent rules: nginx rejected the file –', String(t.output ?? '').slice(-300));
    throw uaFail(409, 'nginx rejected the rules – nothing changed');
  }
  if (!t.skipped) {
    // the watcher would reload within 5 s – reload right away so the rules apply when the dashboard says "saved"
    const r = await exec(NGINX, ['nginx', '-s', 'reload']).catch((e) => ({ exitCode: null, output: e.message }));
    if (r.exitCode !== 0) {
      await restore();
      log('user-agent rules: nginx reload failed –', String(r.output ?? '').slice(-300));
      throw uaFail(500, 'nginx did not reload – nothing changed');
    }
  }
  return true;
}
async function applyUaRules(raw, meta) {
  const set = checkUaRules(raw);
  await writeUaConf(renderUaRules(set));
  await writeAtomic(UA_JSON, JSON.stringify({ version: 1, ...set, savedAt: new Date().toISOString(), by: meta.by || null }, null, 2) + '\n');
  log(`user-agent rules: ${set.rules.filter((r) => r.action === 'block').length} block, ${set.rules.filter((r) => r.action === 'check').length} check, empty ${set.blockEmpty ? 'blocked' : 'allowed'}`, by(meta));
  return set;
}
/** after a start: the rendered file follows ua-rules.json (restored backup, file removed by hand) */
async function syncUaRules() {
  if ((await readRegular(UA_JSON)) === null) return;
  if (await writeUaConf(renderUaRules(await getUaRules()))) log('user-agent rules: rendered file brought in line with ua-rules.json');
}

// ── Ban paths (control/ban-paths.json → control/ban-paths.conf, included by every site's map) ─────────────────────
// Same flow as the user-agent rules: the dashboard sends the whole set, it is checked again here (ban-paths.mjs, same
// cases as the dashboard), rendered, tested with nginx -t and reloaded; a rejected file is put back. An installation
// that never saved ban paths starts with the default set (version control and secret files).
const BP_JSON = path.join(CONTROL_DIR, 'ban-paths.json');
const BP_CONF = path.join(CONTROL_DIR, 'ban-paths.conf');
const bpFail = (status, message) => Object.assign(new Error(message), { status, banPaths: true });
async function getBanPaths() {
  const t = await readRegular(BP_JSON);
  if (t === null) return defaultBanPaths();
  // a rule an older version saved that the checks no longer accept is left out (and named in the log), not the whole set
  const { set, dropped } = storedBanPaths(JSON.parse(t));
  for (const d of dropped) log(`ban paths: saved rule left out – ${d}`);
  return set;
}
async function writeBpConf(text) {
  const before = await readRegular(BP_CONF);
  if (before === text) return false;
  await writeAtomic(BP_CONF, text);
  const restore = async () => { if (before === null) await fs.rm(BP_CONF, { force: true }); else await writeAtomic(BP_CONF, before); };
  let t;
  try { t = await testNginx(); } catch (e) { await restore(); throw e; }
  if (!t.ok) {
    await restore();
    log('ban paths: nginx rejected the file –', String(t.output ?? '').slice(-300));
    throw bpFail(409, 'nginx rejected the rules – nothing changed');
  }
  if (!t.skipped) {
    const r = await exec(NGINX, ['nginx', '-s', 'reload']).catch((e) => ({ exitCode: null, output: e.message }));
    if (r.exitCode !== 0) {
      await restore();
      log('ban paths: nginx reload failed –', String(r.output ?? '').slice(-300));
      throw bpFail(500, 'nginx did not reload – nothing changed');
    }
  }
  return true;
}
async function saveBanPaths(set, by) {
  await writeAtomic(BP_JSON, JSON.stringify({ version: 1, ...set, savedAt: new Date().toISOString(), by }, null, 2) + '\n');
}
async function applyBanPaths(raw, meta) {
  const set = checkBanPaths(raw);
  await writeBpConf(renderBanPaths(set));
  await saveBanPaths(set, meta.by || null);
  log(`ban paths: ${set.rules.length} rules`, by(meta));
  return set;
}
/** after a start: the rendered file follows ban-paths.json; without that file the default set is put in force once */
async function syncBanPaths() {
  if ((await readRegular(BP_JSON)) === null) {
    const set = defaultBanPaths();
    await writeBpConf(renderBanPaths(set));
    await saveBanPaths(set, null);
    log(`ban paths: default set in force (${set.rules.length} rules)`);
    return;
  }
  if (await writeBpConf(renderBanPaths(await getBanPaths()))) log('ban paths: rendered file brought in line with ban-paths.json');
}

// ── Detection (control/detect.json) ───────────────────────────────────────────────────────────────────────────────
// Same flow as the ban paths. The setting ends in two places: the shipped user-agent list as ua-rules.list.conf (every
// site's map reads ua-rules*.conf), and the decoy path, decoy names, tripwires and watch level inside the site files
// (renderAll). Both are written, tested and – when nginx rejects them – put back together (applySites).
const DETECT_JSON = path.join(CONTROL_DIR, 'detect.json');
const BOT_LIST_CONF = path.join(CONTROL_DIR, 'ua-rules.list.conf');
const detectFail = (status, message) => Object.assign(new Error(message), { status, detect: true });
const detectJson = (d) => JSON.stringify({ version: 1, ...d }, null, 2) + '\n';
async function getDetect() {
  const t = await readRegular(DETECT_JSON);
  return t === null ? defaultDetect() : storedDetect(JSON.parse(t));
}
/** the setting for these sites: a site without a decoy path gets one, which is stored before it is rendered (stable) */
async function detectFor(sites, given = null) {
  const d = given ?? await getDetect();
  const paths = withPaths(d.paths, sites.map((s) => s.id));
  if (paths === d.paths) return d;
  const next = { ...d, paths };
  if (!given) await writeAtomic(DETECT_JSON, detectJson(next));
  return next;
}
let detectProblem = null;
/** for rendering the sites: an unreadable detect.json must not stop a site from being saved or served */
async function detectLenient(sites) {
  try { const d = await detectFor(sites); detectProblem = null; return d; } catch (e) {
    if (detectProblem !== e.message) log(`ERROR detection: detect.json cannot be used (${e.message}) – sites are served without decoys and watch level`);
    detectProblem = e.message;
    return null;
  }
}
async function siteList() {
  return (await readSitesRaw()) === null ? null : (await loadSites(await siteCtx())).sites;
}
/** what the dashboard gets: the setting, the decoy path per site and how many entries each group of the list has */
async function detectView() {
  const sites = await siteList().catch(() => null) ?? [];
  const { paths, ...d } = await detectFor(sites);
  return { ...d, decoyPaths: Object.fromEntries(sites.map((s) => [s.id, paths[s.id]])), botCounts: BOT_COUNTS };
}
async function applyDetect(raw, meta) {
  const set = checkDetect(raw);
  // an unreadable file is replaced: saving again is the way out of it
  const before = await getDetect().catch(() => defaultDetect());
  const sites = await siteList();
  const next = await detectFor(sites ?? [], { ...set, updated: new Date().toISOString(), updatedBy: meta.by || null, paths: before.paths });
  await putDetect(sites, next, meta);
  log(`detection: list ${Object.keys(set.bots).filter((g) => set.bots[g]).join(' ') || 'off'}, decoy path ${set.decoyPath ? 'on' : 'off'}, ${set.decoyNames.length} decoy names, ${set.tripwires.length} tripwires, watch level ${set.watch ? 'on' : 'off'}`, by(meta));
  return detectView();
}
/** detect.json, the list and the site files in one go; without sites managed here only the list */
async function putDetect(sites, d, meta) {
  const list = renderBotList(d.bots);
  if (sites) {
    await applySites(sites, { quiet: true, meta, detect: d, extra: [{ file: BOT_LIST_CONF, content: list, nginx: true }, { file: DETECT_JSON, content: detectJson(d) }] });
    return;
  }
  const before = await readRegular(BOT_LIST_CONF);
  if (before !== list) {
    await writeAtomic(BOT_LIST_CONF, list);
    const restore = async () => { if (before === null) await fs.rm(BOT_LIST_CONF, { force: true }); else await writeAtomic(BOT_LIST_CONF, before); };
    let t;
    try { t = await testNginx(); } catch (e) { await restore(); throw e; }
    if (!t.ok) {
      await restore();
      log('detection: nginx rejected the list –', String(t.output ?? '').slice(-300));
      throw detectFail(409, 'nginx rejected the rules – nothing changed');
    }
    if (!t.skipped) {
      const r = await exec(NGINX, ['nginx', '-s', 'reload']).catch((e) => ({ exitCode: null, output: e.message }));
      if (r.exitCode !== 0) {
        await restore();
        log('detection: nginx reload failed –', String(r.output ?? '').slice(-300));
        throw detectFail(500, 'nginx did not reload – nothing changed');
      }
    }
  }
  await writeAtomic(DETECT_JSON, detectJson(d));
}
/** after a start and with every tick of the sites: the files follow detect.json (restored backup, a longer list in a new
 *  version, an attempt nginx refused before); without it the defaults are put in force once */
async function syncDetect() {
  const first = (await readRegular(DETECT_JSON)) === null;
  const d = await getDetect();
  if (!first && (await readRegular(BOT_LIST_CONF)) === renderBotList(d.bots)) { detectSyncError = null; return; } // the site files: syncSites
  const sites = await siteList().catch(() => null);
  await putDetect(sites, await detectFor(sites ?? [], d), { by: null });
  log(first ? 'detection: defaults in force' : 'detection: files brought in line with detect.json');
  detectSyncError = null;
}
let detectSyncError = null;
/** the same failure is logged once, not every minute */
function detectSyncFailed(e) {
  if (e.message === detectSyncError) return;
  detectSyncError = e.message;
  log(`ERROR detection: list not applied, tried again every minute – ${e.message}`);
}

// ── Attack protection (control/protect.json) ──────────────────────────────────────────────────────────────────────
// The attack mode stands in the site files (renderAll → renderSite with `attack`), so switching it writes, tests and – when
// nginx rejects it – puts them back like every other change. It ends by itself (`until`), also when the dashboard is gone.
// The early drop runs in a container of its own (nginx/scripts/drop.py), which exists only while it is switched on;
// control/drop.txt says "on" and is written again every minute, so without this agent it stops within ten minutes.
const PROTECT_JSON = path.join(CONTROL_DIR, 'protect.json');
const DROP_TXT = path.join(CONTROL_DIR, 'drop.txt');
const DROP_KEEP = path.join(CONTROL_DIR, 'drop-keep.txt');
const protectJson = (p) => JSON.stringify({ version: 1, ...p }, null, 2) + '\n';
async function getProtect() {
  const t = await readRegular(PROTECT_JSON);
  return t === null ? defaultProtect() : storedProtect(JSON.parse(t));
}
let protectProblem = null;
/** for rendering the sites: an unreadable protect.json means no attack mode, it must not stop a site from being served */
async function protectLenient() {
  try { const p = await getProtect(); protectProblem = null; return p; } catch (e) {
    if (protectProblem !== e.message) log(`ERROR attack protection: protect.json cannot be used (${e.message}) – switched off`);
    protectProblem = e.message;
    return defaultProtect();
  }
}
/** protect.json and the site files in one go */
async function putProtect(p, meta) {
  const sites = await siteList();
  if (sites) await applySites(sites, { quiet: true, meta, protect: p, extra: [{ file: PROTECT_JSON, content: protectJson(p) }] });
  else await writeAtomic(PROTECT_JSON, protectJson(p));
  await syncDrop(p, sites);
}
let dropState = { running: false, error: null };
/** brings the container that drops, its switch and the list of addresses to keep in line with the setting. A failure is
 *  kept for the dashboard and tried again every minute; nginx closes banned addresses itself in any case. */
async function syncDrop(p, sites, front = null) {
  let c;
  try {
    c = await docker('GET', `/containers/${DROP_CONTAINER}/json`, undefined, { timeout: 10000 }).catch((e) => (e.status === 404 ? null : Promise.reject(e)));
    const remove = async () => { await docker('POST', `/containers/${DROP_CONTAINER}/stop?t=10`).catch(() => {}); await docker('DELETE', `/containers/${DROP_CONTAINER}?force=true`).catch((e) => { if (e.status !== 404) throw e; }); };
    if (c && c.Config?.Labels?.['cordon.role'] !== 'drop') c = null; // not ours: left alone (creating one fails with a message)
    if (p.drop === 'off') {
      if (c || (await readRegular(DROP_TXT)) !== null) { await writeAtomic(DROP_TXT, 'off\n'); if (c) await remove(); await fs.rm(DROP_TXT, { force: true }); await fs.rm(DROP_KEEP, { force: true }); log('early drop: off'); }
      dropState = { running: false, error: null };
      return;
    }
    const nginx = await inspectContainer(NGINX);
    const f = front ?? await getFront(); // unreadable: nothing is dropped, rather than everybody behind the service
    // targets given as a name: their addresses must stay reachable as well, whoever got them onto a list
    const named = [...new Set((sites ?? []).filter((s) => s.enabled && s.upstream).map((s) => s.upstream))];
    const ups = nginx?.State?.Running ? (await Promise.all(named.map(resolveInNginx))).flat() : [];
    await writeAtomic(DROP_KEEP, keepList(sites, nginx?.HostConfig?.Dns, [...(f.enabled ? frontNets(f) : []), ...ups]).join('\n') + '\n');
    await writeAtomic(DROP_TXT, dropNow(p, sites, Date.now()) ? 'on\n' : 'off\n'); // a new file each time: its age is the sign of life
    if (!nginx?.State?.Running) { if (c) await remove(); dropState = { running: false, error: 'nginx' }; return; }
    const spec = dropSpec(nginx, await inspectContainer(F2B), process.env.APP_VERSION || 'dev');
    if (!spec) throw new Error('the containers of nginx and Fail2Ban do not look as expected');
    if (!c?.State?.Running || c.Config?.Labels?.['cordon.for'] !== spec.Labels['cordon.for']) {
      if (c) await remove();
      await docker('POST', `/containers/create?name=${DROP_CONTAINER}`, spec);
      await docker('POST', `/containers/${DROP_CONTAINER}/start`);
      log('early drop: container started');
    }
    dropState = { running: true, error: null };
  } catch (e) {
    if (dropState.error !== e.message) log(`ERROR early drop: ${e.message} – tried again every minute`);
    dropState = { running: false, error: e.message };
  }
}
async function protectView() {
  const p = await getProtect();
  const now = Date.now();
  const sites = await siteList().catch(() => null);
  let figures = null, running = false;
  if (p.drop !== 'off') {
    const c = await inspectContainer(DROP_CONTAINER);
    running = !!c?.State?.Running && c.Config?.Labels?.['cordon.role'] === 'drop';
    if (running) figures = dropFigures(demux(await docker('GET', `/containers/${DROP_CONTAINER}/logs?stdout=1&stderr=1&tail=100`, undefined, { raw: true, timeout: 5000, maxBytes: 65536 }).catch(() => Buffer.alloc(0))));
  }
  return { auto: p.auto, perMinute: p.perMinute, skipSites: p.skipSites, drop: p.drop, updated: p.updated, updatedBy: p.updatedBy,
    attack: attackOn(p, now) ? p.attack : null, pausedUntil: p.pausedUntil && Date.parse(p.pausedUntil) > now ? p.pausedUntil : null,
    dropping: { on: dropNow(p, sites, now), running, failed: p.drop !== 'off' && !running, held: p.drop === 'always' && openHooks(sites), figures } };
}
async function saveProtect(raw, meta) {
  const set = checkProtect(raw);
  // an unreadable file is replaced: saving again is the way out of it
  const cur = await getProtect().catch(() => defaultProtect());
  const next = { ...cur, ...set, pausedUntil: set.auto ? cur.pausedUntil : null, updated: new Date().toISOString(), updatedBy: meta.by || null };
  await putProtect(next, meta);
  log(`attack protection: automatic ${set.auto ? `from ${set.perMinute} requests a minute` : 'off'}, early drop ${set.drop}, ${set.skipSites.length} sites left out`, by(meta));
  return protectView();
}
async function switchAttack(body, meta) {
  if (typeof body.on !== 'boolean' || (body.auto !== undefined && typeof body.auto !== 'boolean')) throw Object.assign(new Error('Invalid setting'), { status: 422, protect: true });
  const p = await getProtect(), now = Date.now(), was = attackOn(p, now);
  const next = body.on ? startAttack(p, { minutes: checkMinutes(body.minutes), auto: body.auto === true, by: meta.by || null }, now) : stopAttack(p, now);
  if (next !== p) await putProtect(next, meta);
  const is = attackOn(next, now);
  if (is !== was) log(`attack mode ${is ? 'on' : 'off'}${is && next.attack.auto ? ' (automatic)' : ''}`, by(meta));
  return { ...(await protectView()), switched: is !== was };
}
/** every minute and after a start: the attack mode ends when its time is up; the container and its switch follow */
async function syncProtect() {
  const p = await protectLenient();
  if (p.attack && !attackOn(p, Date.now())) {
    await putProtect({ ...p, attack: null }, { by: null });
    log('attack mode off – its time is up');
    return;
  }
  await syncDrop(p, await siteList().catch(() => null));
}
let protectSyncError = null;
const protectTick = () => serial(syncProtect).then(() => { protectSyncError = null; }, (e) => {
  if (e.message !== protectSyncError) log(`ERROR attack protection: ${e.message} – tried again every minute`);
  protectSyncError = e.message;
});

// ── Protection service in front (control/front.json → control/sites/_front.conf and the site files) ────────────────
const FRONT_JSON = path.join(CONTROL_DIR, 'front.json');
const FRONT_CONF = path.join(CONTROL_DIR, 'sites', '_front.conf');
const frontJson = (f) => JSON.stringify({ version: 1, ...f }, null, 2) + '\n';
async function getFront() {
  const t = await readRegular(FRONT_JSON);
  if (t === null) return defaultFront();
  // not "off": without the setting every visitor behind the service would share its addresses, and those would be banned.
  // So nothing is rendered any more, nginx keeps what it has, until the setting is saved again
  try { return storedFront(JSON.parse(t)); } catch (e) {
    throw Object.assign(pubErr(409, 'The setting of the protection service in front is damaged – save it again (Settings › System)'), { detail: e.message });
  }
}
async function putFront(f, meta) {
  const sites = await siteList();
  if (sites) await applySites(sites, { quiet: true, meta, front: f, extra: [{ file: FRONT_JSON, content: frontJson(f) }] });
  else await writeAtomic(FRONT_JSON, frontJson(f));
  await syncDrop(await protectLenient(), sites, f);
}
async function frontView() {
  const f = await getFront();
  return { ...f, inForce: frontNets(f) };
}
async function saveFront(raw, meta) {
  const set = checkFront(raw);
  const cur = await getFront().catch(() => defaultFront()); // saving again is the way out of a damaged file
  await putFront({ ...cur, ...set, updated: new Date().toISOString(), updatedBy: meta.by || null }, meta);
  log(`protection service in front: ${set.enabled ? `on (${set.provider}), ${set.only.length} sites only through it` : 'off'}`, by(meta));
  return frontView();
}
/** newer networks of Cloudflare, brought by the dashboard once a day */
async function saveRanges(raw, meta) {
  const f = await getFront(), was = [...(f.ranges ?? frontNets({ ...f, provider: 'cloudflare' }))].sort();
  const ranges = checkRanges(raw.nets, was);
  if (ranges.join() === was.join()) return { changed: false };
  await putFront({ ...f, ranges, rangesAt: new Date().toISOString() }, meta);
  log(`protection service in front: ${ranges.length} networks (before: ${was.length})`, by(meta));
  return { changed: true, before: was.length, now: ranges.length };
}

// ── Bot check: the key nginx signs tasks and cookies with (control/botcheck.key) ──────────────────────────────
// 64 hex characters, readable for root and the group nginx only – the dashboard never sees it. A new key makes every
// cookie invalid: all visitors of checked sites solve the task again.
const BOT_KEY = path.join(CONTROL_DIR, 'botcheck.key');
const BOT_KEY_NGINX = '/etc/nginx/control/botcheck.key';
const BOT_SNIPPET_NGINX = '/etc/nginx/conf.d/cordon-botcheck-server.inc';
const BOT_GID = 101; // group "nginx" of the proxy image
async function writeBotKey() {
  const tmp = path.join(CONTROL_DIR, `.botcheck.key.${crypto.randomBytes(8).toString('hex')}.tmp`);
  const h = await fs.open(tmp, FS.O_WRONLY | FS.O_CREAT | FS.O_EXCL | FS.O_NOFOLLOW, 0o600);
  try {
    try {
      await h.writeFile(`${crypto.randomBytes(32).toString('hex')}\n`);
      await h.chown(0, BOT_GID);
      await h.chmod(0o640);
    } finally { await h.close(); }
    await fs.rename(tmp, BOT_KEY);
  } catch (e) {
    await fs.rm(tmp, { force: true }).catch(() => {});
    throw e;
  }
}
async function ensureBotKey() {
  const t = await readRegular(BOT_KEY);
  if (t !== null && /^[0-9a-f]{64}\n?$/.test(t)) {
    // a key that came back from a backup or a copy may have lost owner or mode: nginx could not read it and every
    // checked site would be served unchecked
    const st = await fs.lstat(BOT_KEY);
    if (st.uid !== 0 || st.gid !== BOT_GID || (st.mode & 0o777) !== 0o640) {
      const h = await fs.open(BOT_KEY, FS.O_RDONLY | FS.O_NOFOLLOW);
      try { await h.chown(0, BOT_GID); await h.chmod(0o640); } finally { await h.close(); }
      log('bot check: owner and mode of the signing key corrected');
    }
    return;
  }
  await writeBotKey();
  log('bot check: signing key created');
}
/** what the dashboard shows: is the check active in nginx (script module loaded, snippet in place) and can nginx read
 *  the key. null = not known right now (nginx stopped, Docker not answering). */
async function botState() {
  const probe = async (args) => {
    try {
      if (!(await containerStatus(NGINX)).running) return null;
      const r = await exec(NGINX, args, 10000);
      return r.exitCode === 0 ? true : r.exitCode === 1 ? false : null;
    } catch { return null; }
  };
  return { available: await probe(['test', '-e', BOT_SNIPPET_NGINX]), key: await probe(['test', '-r', BOT_KEY_NGINX]) };
}

// ── Bans ──────────────────────────────────────────────────────
// plain addresses only – Node's net.isIP also accepts IPv6 zone ids (fe80::1%eth0), which nginx's geo parser rejects
// IPv6 is stored in canonical form (lower case, shortest) – Fail2Ban writes it that way, and "0::1" or upper case
// would otherwise slip past the reserved-range check and never match on unban
function checkIp(ip) {
  if (typeof ip !== 'string' || !/^[0-9A-Fa-f:.]{2,45}$/.test(ip) || !net.isIP(ip)) throw Object.assign(new Error('invalid IP address'), { status: 400 });
  if (net.isIPv4(ip)) return ip;
  const c = new URL(`http://[${ip}]/`).hostname.slice(1, -1);
  if (!net.isIPv6(c)) throw Object.assign(new Error('invalid IP address'), { status: 400 });
  return c;
}
// own networks, VPN and reserved ranges are never banned by hand (nginx checks bans before the LAN exemptions)
const RESERVED_V4 = [['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16], ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.168.0.0', 16], ['198.18.0.0', 15], ['224.0.0.0', 3]];
const v4num = (s) => s.split('.').reduce((a, o) => a * 256 + Number(o), 0);
function isReserved(ip) {
  if (net.isIPv4(ip)) { const x = v4num(ip); return RESERVED_V4.some(([b, p]) => Math.floor(x / 2 ** (32 - p)) === Math.floor(v4num(b) / 2 ** (32 - p))); }
  const s = ip.toLowerCase();
  return s === '::' || s === '::1' || /^f[cd]/.test(s) || /^fe[89ab]/.test(s) || /^ff/.test(s) || s.startsWith('::ffff:') || s.startsWith('64:ff9b:');
}
async function ban(ip) {
  if (isReserved(ip)) throw Object.assign(new Error('own network, VPN and reserved addresses cannot be banned'), { status: 400 });
  const f = path.join(BLOCKLIST_DIR, 'manual.conf');
  const before = await readRegular(f);
  const cur = before ?? '# Manually banned IPs (permanent) – one per line:  1.2.3.4 1;\n';
  if (cur.split('\n').includes(`${ip} 1;`)) return { ip, list: 'manual.conf' };
  await writeAtomic(f, cur.replace(/\n?$/, '\n') + `${ip} 1;\n`);
  // same gate as threat lists and modes: never leave a block list on disk that nginx would reject
  const nginx = await containerStatus(NGINX);
  if (nginx.running) {
    const t = await exec(NGINX, ['nginx', '-t', '-q']);
    if (t.exitCode !== 0) {
      await writeAtomic(f, cur);
      throw Object.assign(new Error(`nginx rejected the ban – not applied: ${t.output.slice(-300)}`), { status: 409 });
    }
  }
  return { ip, list: 'manual.conf' };
}
async function unban(ip) {
  const r = await exec(F2B, ['fail2ban-client', 'unban', ip]).catch((e) => ({ exitCode: null, output: e.message }));
  const files = (await fs.readdir(BLOCKLIST_DIR)).filter((n) => n.endsWith('.conf'));
  const removedFrom = [];
  for (const n of files) {
    const f = path.join(BLOCKLIST_DIR, n);
    const cur = await readRegular(f).catch(() => null); // never follow links or open FIFOs in the shared folder
    if (cur === null) continue;
    const lines = cur.split('\n');
    const next = lines.filter((l) => l.trim() !== `${ip} 1;`);
    if (next.length === lines.length) continue;
    // Fail2Ban appends to its own lists at any time: change them inside its container with the same lock its
    // ban action takes (fail2ban/action.d/blocklist.sh), otherwise a ban written meanwhile would be lost
    if (/^fail2ban[\w-]*\.conf$/.test(n)) {
      const x = await exec(F2B, ['sh', '/data/action.d/blocklist.sh', 'unban', `/blocklist/${n}`, ip]).catch((e) => ({ exitCode: null, output: e.message }));
      if (x.exitCode === 0) { removedFrom.push(n); continue; }
      log(`unban in ${n} via Fail2Ban failed (${x.output.slice(-200)}) – editing the file directly`);
    }
    // replace the content instead of swapping the file – Fail2Ban keeps the path, nginx re-reads it
    const h = await fs.open(f, FS.O_WRONLY | FS.O_TRUNC | FS.O_NOFOLLOW | FS.O_NONBLOCK);
    try { await h.writeFile(next.join('\n')); } finally { await h.close(); }
    removedFrom.push(n);
  }
  return { ip, fail2ban: r.output, removedFrom };
}

// ── Ban policy (Fail2Ban stages and triggers) ────────────────
function whole(v, lo, hi, what) {
  if (!Number.isInteger(v) || v < lo || v > hi) throw Object.assign(new Error(`${what}: ${lo}–${hi} expected`), { status: 400 });
  return v;
}
function checkPolicy(p) {
  if (!p || typeof p !== 'object') throw Object.assign(new Error('policy missing'), { status: 400 });
  const stages = [0, 1, 2].map((i) => whole(p.stages?.[i], 1, 525600, `stage ${i + 1}`));
  if (stages[1] < stages[0] || stages[2] < stages[1]) throw Object.assign(new Error('stages must not get shorter'), { status: 400 });
  const r = p.recidive ?? {};
  const recidive = { enabled: r.enabled !== false, count: whole(r.count, 2, 20, 'recidive count'), days: whole(r.days, 1, 90, 'recidive days') };
  const jails = {};
  for (const k of POLICY_JAILS) {
    const j = p.jails?.[k] ?? JAIL_DEFAULTS[k] ?? {};
    jails[k] = { enabled: j.enabled !== false, maxretry: whole(j.maxretry, 1, 1000, `${k} maxretry`), findtime: whole(j.findtime, 1, 1440, `${k} findtime`) };
  }
  return { stages, recidive, jails };
}
// Fail2Ban multiplies only from the second ban of an address on – the first one lasts the plain "bantime". So bantime is
// the first stage, and the factor turns it back into one minute (60 s, or a part of it), the unit of the multipliers.
// (Until v1.2.6 bantime was 1m: every first ban lasted one minute, whatever the first stage said.)
// Fail2Ban calculates bantime * factor * multiplier in floating point; the unit is chosen so that the result is exact.
function banLength(stages) {
  const first = stages[0] * 60;
  const unit = [60, 30, 20, 15, 12, 10, 6, 5, 4, 3, 2, 1].find((u) => first * (u / first) === u) ?? 60;
  return [`bantime = ${stages[0]}m`, 'bantime.increment = true', 'bantime.overalljails = true', `bantime.factor = ${unit}/${first}`,
    `bantime.multipliers = ${stages.map((s) => s * (60 / unit)).join(' ')}`];
}
function renderPolicy(p, by, at) {
  const out = [
    '# Generated by Cordon (Bans → Ban rules). Do not edit – changes here are overwritten.',
    `# ${at}${by ? ` by ${String(by).replace(/[\r\n]/g, ' ')}` : ''}`,
    '[DEFAULT]',
    ...banLength(p.stages),
    '',
  ];
  // "cordon-trap" (v0.22.0) and the jails of the detection (v1.2.0) are enabled by jail.d/cordon.local only: after a rollback to a stack without that jail, a line
  // "enabled = true" here would make Fail2Ban look for a filter that does not exist (errors on every start); without it
  // the section is inert there
  // The jails *-xs get the rule of their jail; the same holds for them: "enabled = false" only (a stack without them – an
  // older version after a rollback – reads the section as inert), enabled by jail.d/cordon.local
  for (const k of POLICY_JAILS) {
    const on = LATE_JAILS.includes(k) && p.jails[k].enabled ? [] : [`enabled = ${p.jails[k].enabled}`];
    out.push(`[${k}]`, ...on, `maxretry = ${p.jails[k].maxretry}`, `findtime = ${p.jails[k].findtime}m`, '');
    if (!DECOY_JAILS.includes(k)) out.push(`[${k}-xs]`, ...(p.jails[k].enabled ? [] : ['enabled = false']), `maxretry = ${p.jails[k].maxretry}`, `findtime = ${p.jails[k].findtime}m`, '');
  }
  out.push('[cordon-recidive]', `enabled = ${p.recidive.enabled}`, `maxretry = ${p.recidive.count}`, `findtime = ${p.recidive.days}d`, '');
  return out.join('\n');
}
/** writes the rules, lets Fail2Ban test and load them; anything refused puts the previous file back */
async function applyPolicy(text) {
  const before = await fs.readFile(POLICY_JAIL, 'utf8').catch(() => null);
  await writeAtomic(POLICY_JAIL, text);
  const t = await exec(F2B, ['fail2ban-client', '-t']).catch((e) => ({ exitCode: 1, output: e.message }));
  if (t.exitCode !== 0) {
    if (before === null) await fs.rm(POLICY_JAIL, { force: true }); else await writeAtomic(POLICY_JAIL, before);
    throw Object.assign(new Error(`Fail2Ban rejected the rules – nothing changed: ${t.output.slice(-400)}`), { status: 409 });
  }
  const r = await exec(F2B, ['fail2ban-client', 'reload'], 90000).catch((e) => ({ exitCode: 1, output: e.message }));
  if (r.exitCode !== 0) {
    // put the previous rules back and reload them, so Fail2Ban does not stay half-applied
    if (before === null) await fs.rm(POLICY_JAIL, { force: true }); else await writeAtomic(POLICY_JAIL, before);
    await exec(F2B, ['fail2ban-client', 'reload'], 90000).catch(() => {});
    throw Object.assign(new Error(`Fail2Ban reload failed – previous rules restored: ${r.output.slice(-400)}`), { status: 500 });
  }
  return r.output;
}
async function setPolicy(raw, meta) {
  const p = checkPolicy(raw);
  const savedAt = new Date().toISOString();
  const output = await applyPolicy(renderPolicy(p, meta.by, savedAt));
  await writeAtomic(POLICY_FILE, JSON.stringify({ policy: p, savedAt, by: meta.by || null }, null, 2));
  log('ban policy changed', by(meta), JSON.stringify(p.stages));
  return { policy: p, output };
}
/** Saved rules whose Fail2Ban file an older version rendered differently are rendered again (without a save by hand).
 *  Returns false while Fail2Ban is not running – then it is tried again later. No saved rules: nothing to do. */
async function syncPolicy() {
  const t = await readRegular(POLICY_FILE);
  if (t === null) return true;
  const saved = JSON.parse(t);
  const text = renderPolicy(checkPolicy(saved.policy), saved.by, saved.savedAt);
  const rules = (s) => s.split('\n').filter((l) => !l.startsWith('#')).join('\n');
  const cur = await readRegular(POLICY_JAIL);
  if (cur !== null && rules(cur) === rules(text)) return true;
  if (!(await containerStatus(F2B)).running) return false;
  await applyPolicy(text);
  log('ban policy: Fail2Ban file brought in line with the saved rules');
  return true;
}

// ── Country filter (written to control/geo.policy; geo-update.sh in the nginx container downloads the lists) ──
// Checked again here: the mode, at most 250 two-letter codes, and never an empty allow list (that would shut out every
// visitor except the own network and VPN). nginx does not read this file, so nothing can break its configuration.
function checkGeo(p) {
  if (!p || typeof p !== 'object') throw Object.assign(new Error('country filter missing'), { status: 400 });
  if (p.mode !== 'allow' && p.mode !== 'block') throw Object.assign(new Error('unknown filter mode'), { status: 400 });
  if (!Array.isArray(p.countries) || p.countries.length > 250) throw Object.assign(new Error('country list missing or too long'), { status: 400 });
  const set = new Set();
  for (const c of p.countries) {
    if (typeof c !== 'string' || !/^[A-Z]{2}$/.test(c)) throw Object.assign(new Error('invalid country code'), { status: 400 });
    set.add(c);
  }
  const countries = [...set].sort();
  if (p.mode === 'allow' && !countries.length) throw Object.assign(new Error('allow list must not be empty'), { status: 400 });
  return { mode: p.mode, countries };
}
async function setGeo(raw, meta) {
  const p = checkGeo(raw);
  await writeAtomic(GEO_POLICY_FILE, `# Country filter – written by Cordon (Settings → Countries). Changes here are overwritten.\nmode=${p.mode}\ncountries=${p.countries.join(' ')}\n`);
  log(`country filter: ${p.mode} ${p.countries.join(' ') || '(none)'}`, by(meta));
  return { policy: p };
}

// ── Allowlist (IPs/networks that skip chosen protections) ─────────
// The monitor validates in monitor/app/lib/allowlist.ts; the same rules are repeated here in plain JS (the agent
// cannot import the app) – keep both in step. Single source: allowlist.json; the other four files are derived from it.
const ALLOW_JSON = path.join(CONTROL_DIR, 'allowlist.json');
const ALLOW_CONF = path.join(CONTROL_DIR, 'allowlist.conf');
const ALLOW_WAF_OFF = path.join(CONTROL_DIR, 'allow-waf-off.txt');
const ALLOW_WAF_DETECT = path.join(CONTROL_DIR, 'allow-waf-detect.txt');
const ALLOW_JAIL = path.join(F2B_JAIL_DIR, 'zz-allowlist.local');
// exists from the first derived-file write until both reloads are done: after a crash in between the files already
// match allowlist.json, so only this marker tells the next tick that nginx and Fail2Ban may still run the old lists
const ALLOW_PENDING = path.join(CONTROL_DIR, '.allowlist-pending');
const ALLOW_MAX = 100;
const ALLOW_NOTE_MAX = 100;
const ALLOW_DAY = 86400000;
const ALLOW_MAX_DAYS = 365;
const ALLOW_MIN_PREFIX = { 4: 16, 6: 48 };
// expiry check interval: 60 s; tests may shorten it (never below 1 s, never above 60 s)
const ALLOW_TICK_MS = Math.min(60000, Math.max(1000, Number(process.env.ALLOWLIST_TICK_MS) || 60000));
const ALLOW_BAD_CHARS = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u;
const ALLOW_ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$/;
const ALLOW_KEYS = ['cidr', 'note', 'created', 'createdBy', 'expires', 'f2b', 'rate', 'bans', 'geo', 'waf'];

function v4Big(ip) { return ip.split('.').reduce((a, o) => (a << 8n) | BigInt(Number(o)), 0n); }
function v6Big(ip) {
  let s = ip.toLowerCase();
  const v4 = s.match(/(\d+\.\d+\.\d+\.\d+)$/);
  if (v4) { const b = v4Big(v4[1]); s = s.slice(0, -v4[1].length) + `${(b >> 16n).toString(16)}:${(b & 0xffffn).toString(16)}`; }
  const [head, tail] = s.split('::');
  const h = head ? head.split(':') : [];
  const t = tail !== undefined ? (tail ? tail.split(':') : []) : [];
  const parts = tail !== undefined ? [...h, ...Array(8 - h.length - t.length).fill('0'), ...t] : h;
  return parts.reduce((a, p) => (a << 16n) | BigInt(parseInt(p || '0', 16)), 0n);
}
function bigV4(b) { return [24n, 16n, 8n, 0n].map((s) => String((b >> s) & 255n)).join('.'); }
function bigV6(b) {
  const parts = Array.from({ length: 8 }, (_, i) => ((b >> BigInt((7 - i) * 16)) & 0xffffn).toString(16));
  let best = -1, len = 0;
  for (let i = 0; i < 8;) {
    if (parts[i] !== '0') { i++; continue; }
    let j = i; while (j < 8 && parts[j] === '0') j++;
    if (j - i > len && j - i > 1) { best = i; len = j - i; }
    i = j;
  }
  return best < 0 ? parts.join(':') : `${parts.slice(0, best).join(':')}::${parts.slice(best + len).join(':')}`;
}
/** "1.2.3.4" / "1.2.3.0/24" / "2a00::/48" → { v, start, end, prefix, text } (host bits cleared), null when invalid */
function parseCidr(raw) {
  if (typeof raw !== 'string' || !/^[0-9A-Fa-f:./]{2,50}$/.test(raw)) return null;
  const [addr, pfx, extra] = raw.split('/');
  if (extra !== undefined) return null;
  const v = net.isIP(addr);
  if (!v) return null;
  const bits = v === 4 ? 32 : 128;
  if (pfx !== undefined && !/^\d{1,3}$/.test(pfx)) return null;
  const prefix = pfx === undefined ? bits : Number(pfx);
  if (prefix > bits) return null;
  const host = BigInt(bits - prefix);
  const mask = ((1n << BigInt(bits)) - 1n) ^ ((1n << host) - 1n);
  const start = (v === 4 ? v4Big(addr) : v6Big(addr)) & mask;
  return { v, start, end: start | ((1n << host) - 1n), prefix, text: `${v === 4 ? bigV4(start) : bigV6(start)}/${prefix}` };
}
// never exempted: private, reserved, documentation (lib/cidr.ts RESERVED, lib/ip-private.ts, lib/allowlist.ts), plus
// 6to4 and Teredo – those embed other (possibly own) IPv4 addresses
const ALLOW_FORBIDDEN = [
  '0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16', '172.16.0.0/12', '192.0.0.0/24',
  '192.168.0.0/16', '198.18.0.0/15', '224.0.0.0/3', '192.0.2.0/24', '198.51.100.0/24', '203.0.113.0/24',
  '::/8', '64:ff9b::/96', 'fc00::/7', 'fe80::/10', 'ff00::/8', '2001:db8::/32', '2002::/16', '2001::/32',
].map(parseCidr);
const allowErr = (msg) => Object.assign(new Error(msg), { status: 422, allowlist: true });

/** stored form: network address, IPv6 canonical, always with prefix (/32, /128 for single addresses) */
function normalizeAllowCidr(raw) {
  if (typeof raw !== 'string' || raw.includes('%')) throw allowErr('Not a valid address or network');
  const n = parseCidr(raw);
  if (!n) throw allowErr('Not a valid address or network');
  if (n.v === 6 && (n.start >> 32n) === 0xffffn) throw allowErr('IPv4-mapped IPv6 addresses are not allowed');
  if (n.prefix < ALLOW_MIN_PREFIX[n.v]) throw allowErr(`Network too broad (at least /${ALLOW_MIN_PREFIX[n.v]} for IPv${n.v})`);
  if (ALLOW_FORBIDDEN.some((r) => r.v === n.v && r.start <= n.end && n.start <= r.end)) throw allowErr('Private, reserved and documentation networks cannot be allowed');
  return n.text;
}
// a cidr from allowlist.json in a log line: only address characters, bounded (the file may have been edited by hand)
const logCidr = (c) => String(c ?? '?').replace(/[^0-9a-fA-F:./]/g, '').slice(0, 50);
const isoMs = (v) => (typeof v === 'string' && ALLOW_ISO.test(v) ? Date.parse(v) : NaN);
/**
 * Checks a complete list as sent by the monitor (or read back from allowlist.json). Returns clean copies (known keys
 * only) without the entries that have already expired; throws a 422 error with a neutral message otherwise.
 */
function checkAllowlist(entries, now = Date.now()) {
  if (!Array.isArray(entries)) throw allowErr('Allowlist is not a list');
  if (entries.length > ALLOW_MAX) throw allowErr(`At most ${ALLOW_MAX} entries`);
  const seen = new Set();
  const out = [];
  for (const e of entries) {
    if (!e || typeof e !== 'object' || Array.isArray(e)) throw allowErr('Invalid entry');
    if (normalizeAllowCidr(e.cidr) !== e.cidr) throw allowErr('Entry is not normalised');
    if (seen.has(e.cidr)) throw allowErr('Duplicate entry');
    seen.add(e.cidr);
    if (typeof e.note !== 'string' || e.note !== e.note.trim() || e.note.length > ALLOW_NOTE_MAX || ALLOW_BAD_CHARS.test(e.note)) throw allowErr('Invalid note');
    if (typeof e.createdBy !== 'string' || !e.createdBy.trim() || e.createdBy.length > 200 || ALLOW_BAD_CHARS.test(e.createdBy)) throw allowErr('Invalid user');
    for (const k of ['f2b', 'rate', 'bans', 'geo']) if (typeof e[k] !== 'boolean') throw allowErr('Invalid protection setting');
    if (!['on', 'detect', 'off'].includes(e.waf)) throw allowErr('Unknown ModSecurity setting');
    const created = isoMs(e.created);
    if (Number.isNaN(created)) throw allowErr('Invalid creation date');
    let expires = null;
    if (e.expires !== null) {
      expires = isoMs(e.expires);
      if (Number.isNaN(expires)) throw allowErr('Invalid expiry date');
      if (expires < created) throw allowErr('Expiry before creation date');
      if (expires > created + ALLOW_MAX_DAYS * ALLOW_DAY || expires > now + ALLOW_MAX_DAYS * ALLOW_DAY) throw allowErr(`Expiry more than ${ALLOW_MAX_DAYS} days away`);
    }
    if (!(e.f2b || e.rate || e.bans || e.geo || e.waf !== 'on')) throw allowErr('Entry changes nothing');
    if (expires !== null && now >= expires) continue; // expired: dropped, not an error
    out.push(Object.fromEntries(ALLOW_KEYS.map((k) => [k, e[k]])));
  }
  const nested = nestingProblem(out);
  if (nested) throw allowErr(nested);
  return out;
}
/** Same rule as lib/allowlist.ts nestingProblem: a narrower entry inside an allowlisted network may not keep Fail2Ban
 *  for an address the network exempts and must use the same ModSecurity setting – ignoreip and @ipMatchFromFile only
 *  ask "is the address in any entry", so the network's exemption would apply to it anyway. */
function nestingProblem(entries) {
  const nets = entries.map((e) => ({ e, n: parseCidr(e.cidr) }));
  for (const inner of nets) for (const outer of nets) {
    if (inner === outer || !inner.n || !outer.n || inner.n.v !== outer.n.v) continue;
    if (inner.n.prefix <= outer.n.prefix || inner.n.start < outer.n.start || inner.n.end > outer.n.end) continue;
    if (outer.e.f2b && !inner.e.f2b) return `${inner.e.cidr} lies inside ${outer.e.cidr}, which skips Fail2Ban – a narrower entry cannot turn Fail2Ban back on`;
    if (inner.e.waf !== outer.e.waf) return `${inner.e.cidr} lies inside ${outer.e.cidr} – a narrower entry must use the same ModSecurity setting`;
  }
  return null;
}
const allowFlags = (e) => (e.f2b ? 'f' : '') + (e.rate ? 'r' : '') + (e.bans ? 'b' : '') + (e.geo ? 'g' : '');
// Fail2Ban: "%(known/ignoreip)s" works only inside a jail section (in [DEFAULT] it recurses), so every edge jail gets
// its own line; known/ resolves to the [DEFAULT] list of 00-ignore.local (setup.sh, F2B_IGNORE_IP), which stays in force.
const ALLOW_JAILS = [...JAILS, ...XS_JAILS, ...DECOY_JAILS, 'cordon-recidive'];
function renderAllowlist(entries) {
  // every entry gets a line, also one without nginx flags ("-": no letter, so no map lifts anything) – otherwise geo's
  // longest-prefix match would fall back to a surrounding network and hand its flags to the narrower entry
  const lines = entries.map((e) => `${e.cidr} "${allowFlags(e) || '-'}";`);
  const f2b = entries.filter((e) => e.f2b).map((e) => e.cidr);
  const jail = ['# allowlist – written by Cordon (control agent), do not edit by hand', '[DEFAULT]'];
  if (f2b.length) for (const j of ALLOW_JAILS) jail.push('', `[${j}]`, `ignoreip = %(known/ignoreip)s ${f2b.join(' ')}`);
  // libmodsecurity's @ipMatchFromFile rejects IPv6 "/128" lines (nginx then fails to start) – single addresses are
  // written bare (IPv4 /32 too, for uniformity); networks keep their prefix. Empty file = no entries.
  const bare = (c) => (c.includes(':') ? c.replace(/\/128$/, '') : c.replace(/\/32$/, ''));
  const list = (w) => entries.filter((e) => e.waf === w).map((e) => `${bare(e.cidr)}\n`).join('');
  return {
    [ALLOW_WAF_OFF]: list('off'),
    [ALLOW_WAF_DETECT]: list('detect'),
    [ALLOW_JAIL]: jail.join('\n') + '\n',
    // last: nginx's watcher reacts to *.conf in the control folder
    [ALLOW_CONF]: `# allowlist – written by Cordon (control agent), do not edit by hand\n${lines.map((l) => `${l}\n`).join('')}`,
  };
}
/** current content of an allowlist file; a link, FIFO or other non-regular file counts as "missing" and is replaced */
async function readAllowFile(file) {
  try { return await readRegular(file); } catch (e) { if (e.status === 409) return null; throw e; }
}
async function readAllowJson() {
  const raw = await readAllowFile(ALLOW_JSON);
  if (raw === null) return [];
  let j;
  try { j = JSON.parse(raw); } catch { throw Object.assign(new Error('allowlist.json unreadable'), { status: 500 }); }
  if (!j || typeof j !== 'object' || !Array.isArray(j.entries)) throw Object.assign(new Error('allowlist.json unreadable'), { status: 500 });
  return j.entries;
}
const ipInside = (ip, n) => { const p = parseCidr(ip); return !!p && p.v === n.v && p.start >= n.start && p.end <= n.end; };
/** lifts Fail2Ban bans (only those – manual bans and threat lists stay) inside the networks that now skip Fail2Ban */
// unban limits: one call lifts up to 100 addresses (fail2ban-client unban a b c …), at most 5000 per save; a banned
// list is read once per jail and call, with a 4 MiB output cap (≈ 250 000 addresses) instead of the usual 8000 chars
const UNBAN_BATCH = 100;
const UNBAN_MAX = 5000;
const BANIP_MAX_OUT = 4 * 1024 * 1024;
/** lifts Fail2Ban bans (only those – manual bans and threat lists stay) inside the networks that now skip Fail2Ban */
async function allowUnban(cidrs) {
  const nets = cidrs.map(parseCidr).filter(Boolean);
  const ips = new Set();
  for (const n of nets) if (n.prefix === (n.v === 4 ? 32 : 128)) ips.add(n.text.split('/')[0]);
  const wide = nets.filter((n) => n.prefix !== (n.v === 4 ? 32 : 128));
  if (wide.length) {
    for (const j of ALLOW_JAILS) {
      const r = await exec(F2B, ['fail2ban-client', 'get', j, 'banip'], 60000, BANIP_MAX_OUT).catch((e) => ({ exitCode: null, output: e.message }));
      if (r.exitCode !== 0) { log(`allowlist: banned list of ${j} not readable – ${r.output.slice(-200)}`); continue; }
      if (r.truncated) log(`allowlist: banned list of ${j} longer than ${BANIP_MAX_OUT} bytes – only the tail was checked`);
      const tokens = r.output.split(/\s+/);
      if (r.truncated) tokens.shift(); // only the tail was kept – its first token may be the end of a longer address
      for (const ip of tokens) if (ip && net.isIP(ip) && wide.some((n) => ipInside(ip, n))) ips.add(ip);
    }
  }
  let list = [...ips];
  if (list.length > UNBAN_MAX) { log(`allowlist: ${list.length} banned addresses inside – only the first ${UNBAN_MAX} lifted now`); list = list.slice(0, UNBAN_MAX); }
  const out = [];
  for (let i = 0; i < list.length; i += UNBAN_BATCH) {
    const part = list.slice(i, i + UNBAN_BATCH);
    const r = await exec(F2B, ['fail2ban-client', 'unban', ...part]).catch((e) => ({ exitCode: null, output: e.message }));
    if (r.exitCode === 0) out.push(...part); else log(`allowlist: unban of ${part.length} addresses failed – ${r.output.slice(-200)}`);
  }
  return out;
}
async function testNginx() {
  const st = await containerStatus(NGINX);
  if (!st.running) return { ok: true, skipped: true };
  const t = await exec(NGINX, ['nginx', '-t', '-q']).catch((e) => ({ exitCode: null, output: e.message }));
  return { ok: t.exitCode === 0, output: t.output };
}
async function testF2b() {
  const st = await containerStatus(F2B);
  if (!st.running) return { ok: true, skipped: true };
  const t = await exec(F2B, ['fail2ban-client', '-t']).catch((e) => ({ exitCode: null, output: e.message }));
  return { ok: t.exitCode === 0, output: t.output };
}
const ALLOW_FAILED = () => Object.assign(new Error('Configuration test failed, nothing changed'), { status: 500, allowlist: true });
// a rollback step itself failed: the running state may differ from the saved list – never claim "nothing changed"
const ALLOW_UNCLEAR = () => Object.assign(new Error('Allowlist could not be applied completely – check the agent log'), { status: 500, allowlist: true });
/**
 * Set semantics: the complete new list replaces the old one. allowlist.json is the truth, the four files are derived
 * from it. Must run inside serial(). Writes nothing (and reloads nothing) when the derived files already match.
 * Order: Fail2Ban jail first (Fail2Ban reads it only on reload, so a rejected jail never goes live), then the nginx
 * files (nginx's watcher reloads only a configuration that passes nginx -t, and we reload it again after a restore),
 * then allowlist.json, then the reloads, then the unban. Any failure puts all files and the json back.
 */
async function applyAllowlist(raw, meta, { quiet = false } = {}) {
  const entries = checkAllowlist(raw);
  const files = renderAllowlist(entries);
  const prevEntries = await readAllowJson().catch(() => []);
  const before = {};
  for (const f of Object.keys(files)) before[f] = await readAllowFile(f);
  const changed = Object.keys(files).filter((f) => before[f] !== files[f]);
  const json = JSON.stringify({ version: 1, entries }, null, 2) + '\n';
  const jsonBefore = await readAllowFile(ALLOW_JSON);
  if (!changed.length) {
    if (jsonBefore !== json) {
      // only notes/metadata changed – nothing to reload
      try { await writeAtomic(ALLOW_JSON, json); } catch (e) { log(`allowlist: saving the list failed – ${e.message}`); throw ALLOW_FAILED(); }
    }
    if (!quiet) log(`allowlist unchanged (${entries.length} entries)`, by(meta));
    return { entries, changed: false };
  }
  const nginxFiles = changed.filter((f) => f !== ALLOW_JAIL); // allowlist.conf stays last (renderAllowlist order)
  const f2bTouched = changed.includes(ALLOW_JAIL);
  const empty = renderAllowlist([]);
  const written = [];
  let jsonWritten = false, nginxReloaded = false, f2bReloaded = false;
  // previous content back; a missing or irregular file goes back to the empty (always valid) form
  const rollback = async (why) => {
    if (!quiet) log(`allowlist: ${why} – restoring the previous files`);
    let ok = true;
    for (const f of written) {
      await writeAtomic(f, before[f] ?? empty[f]).catch((e) => { ok = false; log(`allowlist: restore of ${path.basename(f)} failed – ${e.message}`); });
    }
    if (jsonWritten) {
      await writeAtomic(ALLOW_JSON, jsonBefore ?? JSON.stringify({ version: 1, entries: [] }, null, 2) + '\n')
        .catch((e) => { ok = false; log(`allowlist: restore of allowlist.json failed – ${e.message}`); });
    }
    // nginx's watcher may have picked up the new files meanwhile – load the restored ones
    if (written.some((f) => f !== ALLOW_JAIL) || nginxReloaded) {
      const t = await testNginx();
      // the restored files fail too: the cause is elsewhere; the watcher never loads a failing configuration, so the
      // running nginx keeps its previous one – log it, the save itself changed nothing
      if (!t.ok) { log('allowlist: nginx test still fails after restore – not reloaded'); if (nginxReloaded) ok = false; }
      else if (!t.skipped) {
        const r = await exec(NGINX, ['nginx', '-s', 'reload']).catch((e) => ({ exitCode: null, output: e.message }));
        if (r.exitCode !== 0) { ok = false; log(`allowlist: nginx reload after restore failed – ${r.output.slice(-200)}`); }
      }
    }
    if (f2bReloaded) {
      const r = await exec(F2B, ['fail2ban-client', 'reload'], 90000).catch((e) => ({ exitCode: null, output: e.message }));
      if (r.exitCode !== 0) { ok = false; log(`allowlist: Fail2Ban reload after restore failed – ${r.output.slice(-200)}`); }
    }
    // fully restored and reloaded: nothing pending; otherwise the marker stays and the next tick reloads again
    if (ok) await clearPending();
    return Object.assign(ok ? ALLOW_FAILED() : ALLOW_UNCLEAR(), { detail: why });
  };
  const write = async (f) => { await writeAtomic(f, files[f]); written.push(f); };
  try { await writeAtomic(ALLOW_PENDING, `${new Date().toISOString()}\n`); } catch (e) { log(`allowlist: pending marker not written – ${e.message}`); throw ALLOW_FAILED(); }
  let tf = { ok: true, skipped: true };
  let tn = { ok: true, skipped: true };
  try {
    if (f2bTouched) {
      await write(ALLOW_JAIL);
      tf = await testF2b();
      if (tf.skipped) log('allowlist: written without fail2ban-client -t – Fail2Ban not running');
      if (!tf.ok) throw await rollback(`rejected by Fail2Ban: ${tf.output?.slice(-300) ?? ''}`);
    }
    if (nginxFiles.length) {
      for (const f of nginxFiles) await write(f);
      tn = await testNginx();
      if (tn.skipped) log('allowlist: written without nginx -t – nginx not running');
      if (!tn.ok) throw await rollback(`rejected by nginx: ${tn.output?.slice(-300) ?? ''}`);
    }
    try { await writeAtomic(ALLOW_JSON, json); jsonWritten = true; } catch (e) { throw await rollback(`saving the list failed (${e.message})`); }
    if (nginxFiles.length && !tn.skipped) {
      const r = await exec(NGINX, ['nginx', '-s', 'reload']).catch((e) => ({ exitCode: null, output: e.message }));
      if (r.exitCode !== 0) throw await rollback(`nginx reload failed: ${r.output.slice(-300)}`);
      nginxReloaded = true;
    }
    if (f2bTouched && !tf.skipped) {
      f2bReloaded = true; // a failed reload may have left Fail2Ban half-loaded – reload again after the restore
      const r = await exec(F2B, ['fail2ban-client', 'reload'], 90000).catch((e) => ({ exitCode: null, output: e.message }));
      if (r.exitCode !== 0) throw await rollback(`Fail2Ban reload failed: ${r.output.slice(-300)}`);
    }
  } catch (e) {
    if (e.allowlist) throw e;
    throw await rollback(`write failed (${e.message})`);
  }
  await clearPending();
  // Fail2Ban bans of networks that newly skip Fail2Ban (still running bans would otherwise last until they end).
  // The new list is live from here on; an unban problem is logged, not reported as a failed save.
  const hadF2b = new Set(prevEntries.filter((e) => e && e.f2b === true).map((e) => e.cidr));
  const fresh = entries.filter((e) => e.f2b && !hadF2b.has(e.cidr)).map((e) => e.cidr);
  const unbanned = fresh.length && !tf.skipped ? await allowUnban(fresh).catch((e) => { log(`allowlist: unban failed – ${e.message}`); return []; }) : [];
  log(`allowlist set (${entries.length} entries)`, by(meta), unbanned.length ? `– Fail2Ban bans lifted: ${unbanned.length} (${unbanned.slice(0, 20).join(' ')}${unbanned.length > 20 ? ' …' : ''})` : '');
  return { entries, changed: true };
}
/** stored entries that still pass the checks; invalid ones (e.g. after a rule got stricter) are returned separately –
 *  dropping an exemption only makes the edge stricter, keeping it would let it live on past its date */
function validStored(stored, now = Date.now()) {
  const kept = [], invalid = [];
  for (const e of Array.isArray(stored) ? stored.slice(0, 1000) : []) {
    try { if (checkAllowlist([...kept, e], now).length > kept.length) kept.push(e); } catch (err) { invalid.push({ e, reason: err.message }); }
  }
  return { kept: checkAllowlist(kept, now), invalid };
}
async function getAllowlist() {
  return validStored(await readAllowJson()).kept;
}
async function clearPending() {
  await fs.rm(ALLOW_PENDING, { force: true }).catch((e) => log(`allowlist: pending marker not removed – ${e.message}`));
}
const pendingExists = () => fs.lstat(ALLOW_PENDING).then(() => true, (e) => e.code !== 'ENOENT');
/** a save was interrupted after the first file write: test and reload both services, then drop the marker */
async function reloadPending() {
  const tn = await testNginx();
  if (!tn.ok) throw Object.assign(new Error('pending reload: nginx test fails'), { detail: tn.output?.slice(-200) ?? '' });
  if (!tn.skipped) {
    const r = await exec(NGINX, ['nginx', '-s', 'reload']).catch((e) => ({ exitCode: null, output: e.message }));
    if (r.exitCode !== 0) throw Object.assign(new Error('pending reload: nginx reload failed'), { detail: r.output.slice(-200) });
  }
  const tf = await testF2b();
  if (!tf.ok) throw Object.assign(new Error('pending reload: Fail2Ban test fails'), { detail: tf.output?.slice(-200) ?? '' });
  if (!tf.skipped) {
    const r = await exec(F2B, ['fail2ban-client', 'reload'], 90000).catch((e) => ({ exitCode: null, output: e.message }));
    if (r.exitCode !== 0) throw Object.assign(new Error('pending reload: Fail2Ban reload failed'), { detail: r.output.slice(-200) });
  }
  await clearPending();
  log('allowlist: interrupted save completed – nginx and Fail2Ban reloaded');
}
let lastSyncError = null;
/**
 * Timer (every 60 s) and once at start: removes expired and invalid entries and brings the derived files back in line
 * with allowlist.json (a crash between writing the files and the json, a hand edit, a replaced file). A no-op when
 * everything matches.
 */
async function syncAllowlist() {
  let stored;
  try { stored = await readAllowJson(); } catch (e) { return syncFailed(e.message); }
  const now = Date.now();
  const { kept, invalid } = validStored(stored, now);
  const expired = stored.filter((e) => !invalid.some((x) => x.e === e) && typeof e.expires === 'string' && now >= isoMs(e.expires));
  try {
    const r = await applyAllowlist(kept, { by: 'expiry' }, { quiet: true });
    if (!r.changed && await pendingExists()) await reloadPending();
    if (lastSyncError) { log('allowlist: sync works again'); lastSyncError = null; }
    for (const e of expired) log(`allowlist expired cidr=${logCidr(e.cidr)}`);
    for (const x of invalid) log(`allowlist dropped invalid entry cidr=${logCidr(x.e?.cidr)} – ${x.reason}`);
    if (r.changed && !expired.length && !invalid.length) log('allowlist: files repaired from allowlist.json');
  } catch (e) { syncFailed(e.detail ? `${e.message}: ${e.detail}` : e.message); }
}
function syncFailed(msg) {
  if (msg === lastSyncError) return; // once per distinct failure, not every minute
  lastSyncError = msg;
  console.error(new Date().toISOString(), '[cordon-control]', `ERROR allowlist sync/expiry not applied – ${msg}`);
}

// ── Threat lists (prepared by the monitor, checked again here) ─────
const THREAT_LINE = /^([0-9a-fA-F:.]{2,45})(?:\/(\d{1,3}))? 2;$/;
async function applyThreat(sha256, meta) {
  if (typeof sha256 !== 'string' || !/^[0-9a-f]{64}$/.test(sha256)) throw Object.assign(new Error('checksum missing'), { status: 400 });
  // the source folder is writable by the monitor: open once without following links, check and read that same file
  const h = await fs.open(THREAT_SRC, FS.O_RDONLY | FS.O_NOFOLLOW | FS.O_NONBLOCK).catch((e) => {
    throw Object.assign(new Error(e.code === 'ENOENT' ? 'threat list file not found' : 'threat list file is not a regular file'), { status: e.code === 'ENOENT' ? 404 : 409 });
  });
  let buf;
  try {
    const st = await h.stat();
    if (!st.isFile()) throw Object.assign(new Error('threat list file is not a regular file'), { status: 409 });
    if (st.size > 40 * 1024 * 1024) throw Object.assign(new Error('threat list file too large'), { status: 413 });
    buf = Buffer.alloc(st.size);
    const { bytesRead } = await h.read(buf, 0, st.size, 0);
    if (bytesRead !== st.size) throw Object.assign(new Error('threat list file changed while reading'), { status: 409 });
  } finally { await h.close(); }
  if (crypto.createHash('sha256').update(buf).digest('hex') !== sha256) throw Object.assign(new Error('checksum does not match – file changed meanwhile'), { status: 409 });
  const lines = buf.toString('utf8').split('\n');
  const out = [];
  let count = 0;
  const cover = { 4: 0n, 6: 0n }; // same limit as the monitor: at most 4 × /8 IPv4 and one /24 IPv6 in total
  for (const l of lines) {
    if (!l || l.startsWith('#')) { if (l) out.push(l.replace(/[^\x20-\x7e]/g, '')); continue; }
    const m = l.match(THREAT_LINE);
    const kind = m && net.isIP(m[1]);
    const prefix = m && m[2] !== undefined ? Number(m[2]) : null;
    if (!kind || (prefix !== null && (prefix > (kind === 4 ? 32 : 128) || prefix < (kind === 4 ? 8 : 19)))) {
      throw Object.assign(new Error(`invalid line rejected: ${l.slice(0, 60)}`), { status: 400 });
    }
    const bits = kind === 4 ? 32 : 128;
    cover[kind] += 2n ** BigInt(bits - (prefix ?? bits));
    out.push(l); count++;
    if (count > 500000) throw Object.assign(new Error('too many entries'), { status: 413 });
  }
  if (cover[4] > 4n * 2n ** 24n || cover[6] > 2n ** 104n) throw Object.assign(new Error('threat lists cover too much address space – refused'), { status: 400 });
  const file = path.join(BLOCKLIST_DIR, 'threat.conf');
  const before = await readRegular(file);
  await writeAtomic(file, out.join('\n') + '\n');
  const nginx = await containerStatus(NGINX);
  if (nginx.running) {
    const t = await exec(NGINX, ['nginx', '-t', '-q']);
    if (t.exitCode !== 0) {
      if (before === null) await writeAtomic(file, '# no threat lists\n'); else await writeAtomic(file, before);
      throw Object.assign(new Error(`nginx rejected the list – previous list kept: ${t.output.slice(-300)}`), { status: 409 });
    }
    await exec(NGINX, ['nginx', '-s', 'reload']);
  }
  log(`threat lists installed: ${count} entries`, by(meta));
  return { count };
}

// ── Sites (sites.json → one rendered server block per site), API ingest hosts, own certificates ─────
// sites.json is the single source (written only here). Derived: control/sites/<id>.conf (+ .hash of the rendered set)
// and, for every complete ingest host, ingest/<id>/{allow.conf,ingest.conf}. The rules live in sites.mjs (the monitor
// repeats them in lib/sites.ts). Everything that touches nginx runs inside serial().
const SITES_FILE = path.join(CONTROL_DIR, 'sites.json');
const SITES_DIR = path.join(CONTROL_DIR, 'sites');
const SITES_HASH = path.join(SITES_DIR, '.hash');
const INGEST_DIR = process.env.INGEST_DIR || '/cordon/ingest';
const SITECERTS_DIR = process.env.SITECERTS_DIR || '/cordon/sitecerts';
const ACME_FILE = path.join(CONTROL_DIR, 'acme.json');
// the agent's own folder (data/agent, root 0700, mounted only here – not into the monitor or nginx): pending stack
// settings incl. DESEC_TOKEN (host: data/agent/stack.env, read by setup.sh --apply), certificate jobs and cert-state.json
// (which domains each site's certificate was issued for); acme.sh's own state per site is in data/acme/sites/<id>
const AGENT_DIR = process.env.AGENT_DIR || '/cordon/agent';
const STACK_FILE = path.join(AGENT_DIR, 'stack.env');
const CERT_JOBS_FILE = path.join(AGENT_DIR, 'cert-jobs.json');
const CERT_STATE_FILE = path.join(AGENT_DIR, 'cert-state.json');
const DNS_FILE = path.join(AGENT_DIR, 'dns.json'); // DNS provider for certificates and its access (dns-providers.mjs), 0600
// acme.sh state of each site lives in its own cert home inside the acme container – never in the default cert home
// (/acme.sh), which belongs to cert.sh's main certificate and is renewed by the container's own cron
const ACME_SITES_HOME = '/acme.sh/sites';
const MONITOR_CONTAINER = process.env.MONITOR_CONTAINER || 'cordon-monitor';
// the dashboard and this agent: shown on the Control page and restartable from there (never stopped – that would cut
// off the dashboard itself); the restart runs shortly after the answer, so the caller still gets it
const CONTROL_CONTAINER = process.env.CONTROL_CONTAINER || 'cordon-control';
const SELF = [MONITOR_CONTAINER, CONTROL_CONTAINER];
// the LAN (macvlan) networks of the two stacks – when a container is not attached to the named one, the first
// macvlan/ipvlan network it has is used
const LAN_NETWORK = process.env.LAN_NETWORK || 'cordon-lan';
const MONITOR_LAN_NETWORK = process.env.MONITOR_LAN_NETWORK || 'cordon-monitor-lan';
const IPV4 = /^(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
const ENV_MONITOR_IP = IPV4.test(process.env.MONITOR_IP || '') ? process.env.MONITOR_IP : '';
// rented server without a LAN: ports are published instead of addresses in the LAN (docker-compose.hosted.yml)
const HOSTED = process.env.NET_MODE === 'hosted';
const ENV_MONITOR_HOSTNAME = normHost(process.env.MONITOR_HOSTNAME || '') || '';
// fallbacks written by the nginx entrypoint (stack without the monitor, or before anything was rendered here)
const FALLBACK_SITE = '/etc/nginx/conf.d/zz-env-site.conf';
const FALLBACK_INGEST = '/etc/nginx/conf.d/ingest.conf';
// check interval 60 s; tests may shorten it (never below 1 s)
const SITES_TICK_MS = Math.min(60000, Math.max(1000, Number(process.env.SITES_TICK_MS) || 60000));
// a certificate job may take 10 minutes (DNS propagation); tests may shorten it (never below 1 s)
const CERT_JOB_TIMEOUT_MS = Math.min(600000, Math.max(1000, Number(process.env.CERT_JOB_TIMEOUT_MS) || 600000));
// renewal check of the site certificates (acme.sh --cron per cert home): every 12 h; tests may shorten it (≥ 1 s)
const CERT_RENEW_MS = Math.min(43200000, Math.max(1000, Number(process.env.CERT_RENEW_MS) || 43200000));
const SITE_ID = /^[a-z][a-z0-9-]{0,30}$/;
const INGEST_FILES = { serverCrt: 'server.crt', serverKey: 'server.key', caCrt: 'agent-ca.crt', caCrl: 'agent-ca.crl' };
// the proxy token of an ingest host: kept for rendering (root only, 0600); nginx gets it inside ingest.conf
const TOKEN_FILE = 'proxy-token';
const PEM_MAX = 64 * 1024;
const PEM_TYPES = {
  serverCrt: { types: ['CERTIFICATE'], max: 10 },
  caCrt: { types: ['CERTIFICATE'], max: 1 },
  serverKey: { types: ['PRIVATE KEY', 'RSA PRIVATE KEY', 'EC PRIVATE KEY'], max: 1 },
  caCrl: { types: ['X509 CRL'], max: 1 },
};
const CTRL = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u;

/** an error whose message is meant for the dashboard (neutral, no paths) */
const pubErr = (status, message) => Object.assign(new Error(message), { status, public: true });
const isObj = (v) => !!v && typeof v === 'object' && !Array.isArray(v);
const checkId = (v) => { if (typeof v !== 'string' || !SITE_ID.test(v)) throw siteErr('id', 'Invalid site id'); return v; };
// the Let's Encrypt contact goes into acme.sh, which saves it in a file it sources as shell code: strict rule (sites.mjs,
// same as monitor/app/lib/email.ts) and never a leading "-" (it is an argument of its own)
const emailOk = (v) => emailRule(v) && !v.startsWith('-');
const certHomeOf = (id) => `${ACME_SITES_HOME}/${checkId(id)}`;
const sameDomains = (a, b) => Array.isArray(a) && Array.isArray(b) && a.length === b.length && a.every((d, i) => d === b[i]);

// ── Docker inspection (container env, LAN network) ──
// ── Updates (Control › Updates): deploy.sh on the host through a helper container (updates.mjs) ─────────────
const UPDATE_JOB = path.join(AGENT_DIR, 'update-job.json');
const UPDATE_LAST = path.join(AGENT_DIR, 'update-last.json');
const UPDATE_VERSIONS = path.join(AGENT_DIR, 'update-versions.json');
const UPDATE_LOG = path.join(AGENT_DIR, 'update.log');
const CHECK_LOG = path.join(AGENT_DIR, 'update-check.log');
const BACKUP_CONF = path.join(AGENT_DIR, 'backup.env');
const BACKUP_NEW = path.join(AGENT_DIR, 'backup-new.env');
const BACKUP_OK = path.join(AGENT_DIR, 'backup-ok.json');
const BACKUP_FAILED = path.join(AGENT_DIR, 'backup-failed.json');
const BACKUP_LOG = path.join(AGENT_DIR, 'backup.log');
const WAF_CONF = path.join(AGENT_DIR, 'waf-auto.json');
const AUTO_CHECK_CONF = path.join(AGENT_DIR, 'update-check.json');
const WAF_NOTE = path.join(AGENT_DIR, 'waf-update.json'); // written by deploy.sh (waf_note)
const WAF_RUN_LOG = path.join(AGENT_DIR, 'waf-run.log');
const WAF_LOG = path.join(AGENT_DIR, 'waf-update.log');
// automatic check for new versions: every 3 hours (tests may shorten it, never below 1 s). Each check pulls the base
// images from Docker Hub – far below its limit for anonymous pulls.
const UPDATE_CHECK_MS = Math.min(10800000, Math.max(1000, Number(process.env.UPDATE_CHECK_MS) || 10800000));
// how often a running job is looked at (tests may shorten it)
const UPDATE_WATCH_MS = Math.min(60000, Math.max(200, Number(process.env.UPDATE_WATCH_MS) || 5000));
// how often the agent looks whether tonight's backup is due (tests may shorten it)
const BACKUP_TICK_MS = Math.min(600000, Math.max(200, Number(process.env.BACKUP_TICK_MS) || 600000));
// how often the agent looks whether the nightly nginx/WAF update is due (tests may shorten it)
const WAF_TICK_MS = Math.min(600000, Math.max(200, Number(process.env.WAF_TICK_MS) || 600000));
const readJson = async (f) => { try { const t = await readRegular(f); return t ? JSON.parse(t) : null; } catch { return null; } };
let updateBusy = Promise.resolve();
/** update jobs never overlap each other (separate from the queue of block lists and modes, a job runs for minutes) */
function updateSerial(fn) { const p = updateBusy.then(fn, fn); updateBusy = p.catch(() => {}); return p; }

/** the helper container: null only when Docker says it does not exist – any other error is thrown, so a slow
 *  Docker never looks like "not running" (that would finish a running job, open the guards or delete the helper) */
async function inspectUpdater() {
  try { return await docker('GET', `/containers/${UPDATER}/json`, undefined, { timeout: 10000 }); }
  catch (e) { if (e.status === 404) return null; throw e; }
}

/** a finished helper → result file (and the version list after a check); removes the helper. When Docker cannot be
 *  asked, the job counts as still running (fail closed). */
async function reconcileUpdate() {
  const job = await readJson(UPDATE_JOB);
  let c;
  try { c = await inspectUpdater(); } catch { return { running: !!job, job, unknown: true }; }
  if (c?.State?.Running) return { running: true, job };
  if (!job && !c) return { running: false, job: null };
  // a helper that was created but never started (agent gone between create and start) has ExitCode 0 too – it only
  // counts when it really ran and exited
  const ran = c?.State?.Status === 'exited' && typeof c?.State?.StartedAt === 'string' && !c.State.StartedAt.startsWith('0001-');
  const exitCode = ran && Number.isInteger(c.State.ExitCode) ? c.State.ExitCode : null;
  if (job) {
    const ok = exitCode === 0;
    const noted = async () => { const n = parseWafNote(await readJson(WAF_NOTE)); return n && Date.parse(n.at) >= Date.parse(job.startedAt) - 1000 ? n : null; };
    if (job.kind === 'check') {
      // a version check only updates the list (a failed one keeps the old list and says when it failed)
      const v = parseTags(await readRegular(CHECK_LOG).catch(() => ''));
      const old = await readJson(UPDATE_VERSIONS);
      const next = ok && v.tags.length ? { ...v, checkedAt: new Date().toISOString(), failedAt: null }
        : { current: old?.current ?? null, tags: Array.isArray(old?.tags) ? old.tags : [], unsigned: Array.isArray(old?.unsigned) ? old.unsigned : [], images: old?.images ?? null, imageVersions: old?.imageVersions ?? null, checkedAt: old?.checkedAt ?? null, failedAt: new Date().toISOString() };
      await writeAtomic(UPDATE_VERSIONS, JSON.stringify(next, null, 2), 0o600);
    } else if (job.kind === 'backup') {
      // backup.sh notes its own result; a run that was cut off (power loss, killed) leaves none
      const failed = parseFailed(await readJson(BACKUP_FAILED));
      if (!ok && !(failed && Date.parse(failed.at) >= Date.parse(job.startedAt) - 1000)) {
        await writeAtomic(BACKUP_FAILED, JSON.stringify({ at: new Date().toISOString(), code: 'other' }), 0o600);
      }
    } else if (job.kind === 'waf-auto') {
      // deploy.sh notes its own result. None and ok = there was nothing to do (that log must not replace the one that explains
      // the last result); none and failed = cut off
      if (exitCode === EXIT_BUSY) wafTried = 0;   // a deploy.sh started by hand was running: the next look tries again
      else if (!ok && !(await noted())) {
        await startNginx();
        await writeAtomic(WAF_NOTE, JSON.stringify({ at: new Date().toISOString(), code: 'other' }), 0o600);
      }
      const n = await noted();
      if (n) await writeAtomic(WAF_LOG, cleanUpdateLog(await readRegular(WAF_RUN_LOG).catch(() => '')), 0o600);
      if (n?.code === 'ok') await recheckVersions();
    } else {
      // it may have brought or refused a firewall image, too: the log shown with that result is the one of this run
      if (await noted()) await writeAtomic(WAF_LOG, cleanUpdateLog(await readRegular(UPDATE_LOG).catch(() => '')), 0o600);
      await recheckVersions();
      await writeAtomic(UPDATE_LAST, JSON.stringify({ ...job, finishedAt: c?.State?.FinishedAt ?? new Date().toISOString(), exitCode, ok }, null, 2), 0o600);
    }
    if (job.kind !== 'check') log(`update ${job.kind}${job.target ? ` ${job.target}` : ''} finished – ${ok ? 'ok' : `failed (exit ${exitCode ?? '?'})`}`);
    await fs.rm(UPDATE_JOB, { force: true });
  }
  if (c) await docker('DELETE', `/containers/${UPDATER}?force=true`).catch(() => {});
  // install/pull: deploy.sh untagged the old builds, but the helper still used the old agent image – now it can go
  if (c && job && REPLACES.has(job.kind)) await pruneImages();
  return { running: false, job: null };
}

/** a run that was cut off (Docker restarted, power loss) may have ended between stopping the old nginx and starting the new one,
 *  and Docker does not start a container again that was stopped on purpose: nobody is there at night, so the agent does it */
async function startNginx() {
  try {
    if ((await readState())?.mode === 'off') return;
    const c = await inspectContainer(NGINX);
    if (!c || c.State?.Running) return;
    await docker('POST', `/containers/${NGINX}/start`).catch((e) => { if (e.status !== 304) throw e; });
    log(`${NGINX} was not running after the firewall update – started`);
  } catch (e) { log(`${NGINX} could not be checked after the firewall update – ${e.message}`); }
}

/** the running code or an image changed (or may have): the checked "current" and the image states are no longer true – forget
 *  both and check again */
async function recheckVersions() {
  const old = await readJson(UPDATE_VERSIONS);
  if (old) await writeAtomic(UPDATE_VERSIONS, JSON.stringify({ ...old, current: null, images: null, imageVersions: null, checkedAt: null, failedAt: null }, null, 2), 0o600);
  setTimeout(() => { updateTick(true).catch((e) => log('update check failed:', e.message)); }, 5000).unref();
}

/** images without a tag that no container uses (Docker never removes images in use) */
async function pruneImages() {
  try {
    const r = await docker('POST', `/images/prune?filters=${encodeURIComponent(JSON.stringify({ dangling: ['true'] }))}`, undefined, { timeout: 120000 });
    const n = Array.isArray(r?.ImagesDeleted) ? r.ImagesDeleted.length : 0;
    if (n) log(`update: ${n} unused image layers removed (${Math.round((Number(r?.SpaceReclaimed) || 0) / 1048576)} MB)`);
  } catch (e) {
    log(`update: unused images not removed – ${e.message}`);
  }
}

/** while a job runs: finish it within seconds of the helper's end (result kept, helper removed), not only when the
 *  dashboard asks or the half-hourly tick comes */
let updateWatch = null;
function watchUpdate() {
  if (updateWatch) return;
  updateWatch = setInterval(() => {
    updateSerial(reconcileUpdate).then((st) => {
      if (!st.running && updateWatch) { clearInterval(updateWatch); updateWatch = null; }
    }).catch(() => {});
  }, UPDATE_WATCH_MS);
  updateWatch.unref();
}

async function updateStatus() {
  const st = await updateSerial(reconcileUpdate);
  const [last, versions, raw] = await Promise.all([readJson(UPDATE_LAST), readJson(UPDATE_VERSIONS), readRegular(UPDATE_LOG).catch(() => '')]);
  // a running backup is not an update: the update card does not show it (GET /backup does)
  const own = st.job?.kind !== 'backup';
  const waf = { ...(await readWafConf()), result: parseWafNote(await readJson(WAF_NOTE)), log: cleanUpdateLog(await readRegular(WAF_LOG).catch(() => '')) };
  return { waf, autoCheck: (await readAutoCheck()).enabled, running: st.running && own, job: own ? st.job ?? null : null, last, versions, log: cleanUpdateLog(raw) };
}
/** containers are being recreated right now (an unknown job counts as well) – not during a version check or a backup, so an
 *  emergency switch to lockdown never has to wait for those */
async function replacing(keepsRunning = false) {
  const st = await updateSerial(reconcileUpdate);
  // the nightly firewall update takes minutes and touches nginx only for seconds, and nobody started it knowingly: lockdown,
  // maintenance and normal go through (they write a file that the new container reads as well)
  if (keepsRunning && st.job?.kind === 'waf-auto') return false;
  return st.running && !(st.job && Object.hasOwn(JOBS, st.job.kind) && !REPLACES.has(st.job.kind));
}

/** kind = a key of JOBS; tag only for install (checked against the fetched list) */
async function startUpdate(kind, tag, meta) {
  return updateSerial(async () => {
    if (!Object.hasOwn(JOBS, kind)) throw Object.assign(new Error('unknown update job'), { status: 400 });
    const st = await reconcileUpdate();
    if (st.running) throw Object.assign(new Error('an update job is already running'), { status: 409 });
    let { arg } = JOBS[kind];
    if (kind === 'install') {
      const versions = await readJson(UPDATE_VERSIONS);
      if (typeof tag !== 'string' || !TAG_RE.test(tag)) throw Object.assign(new Error('invalid version'), { status: 400 });
      if (!Array.isArray(versions?.tags) || !versions.tags.includes(tag)) throw Object.assign(new Error('unknown version – check for updates first'), { status: 400 });
      // only forward: an older version brings back code (and migrate.sh, run as root) with issues fixed since – a
      // rollback stays a deliberate step on the host (sudo ./deploy.sh <tag>), never something the token alone can do
      // newer than every known reference: the last check's git describe AND this agent's own version (deploy.sh rebuilds
      // the agent with the deployed version, so it follows installs made here or by hand); at least one must be known
      const refs = [versions.current, process.env.APP_VERSION].filter((r) => parseRef(r));
      if (!refs.length || !refs.every((r) => newerThan(tag, r))) throw Object.assign(new Error('only newer versions can be installed here – roll back on the server with deploy.sh'), { status: 400 });
      arg = tag;
    }
    const self = await inspectContainer(CONTROL_CONTAINER);
    const paths = hostPaths(self, { agentDir: AGENT_DIR, jailDir: F2B_JAIL_DIR });
    const image = self?.Config?.Image;
    if (!paths || typeof image !== 'string' || !/^[a-z0-9][a-z0-9._/:@-]{0,200}$/.test(image)) {
      throw Object.assign(new Error('stack folder on the host not found – run deploy.sh by hand'), { status: 500 });
    }
    await writeAtomic(path.join(AGENT_DIR, JOBS[kind].log), '', 0o600);
    const job = { kind, target: kind === 'install' ? tag : null, by: meta.by || null, startedAt: new Date().toISOString() };
    await writeAtomic(UPDATE_JOB, JSON.stringify(job, null, 2), 0o600);
    try {
      await docker('POST', `/containers/create?name=${UPDATER}`, helperSpec({ image, edge: paths.edge, agent: paths.agent, kind, arg }));
      await docker('POST', `/containers/${UPDATER}/start`);
    } catch (e) {
      // the start may have gone through although the call failed (timeout): never kill a running deploy.sh – the job
      // stays and is finished by the next reconcile
      let c;
      try { c = await inspectUpdater(); } catch { log(`update ${kind} start unclear – job kept`, by(meta)); watchUpdate(); return job; }
      if (c?.State?.Running) { log(`update ${kind}${job.target ? ` ${job.target}` : ''} started (late answer)`, by(meta)); watchUpdate(); return job; }
      await fs.rm(UPDATE_JOB, { force: true });
      await docker('DELETE', `/containers/${UPDATER}?force=true`).catch(() => {});
      throw Object.assign(new Error(`update could not be started: ${e.message}`), { status: e.status === 409 ? 409 : 500 });
    }
    log(`update ${kind}${job.target ? ` ${job.target}` : ''} started`, by(meta), meta.reason ? `– ${meta.reason}` : '');
    watchUpdate();
    return job;
  });
}

/** every UPDATE_CHECK_MS: fetch the version list when the last check is older than UPDATE_CHECK_MS and nothing runs.
 *  Switched off (update-check.json), only after an update (`after`), whose result it completes */
async function updateTick(after = false) {
  const v = await readJson(UPDATE_VERSIONS);
  const at = Math.max(Date.parse(v?.checkedAt ?? '') || 0, Date.parse(v?.failedAt ?? '') || 0) || NaN;
  const st = await updateSerial(reconcileUpdate);
  if (st.running || (Number.isFinite(at) && Date.now() - at < UPDATE_CHECK_MS)) return;
  if (!after && !autoCheckRuns(await readAutoCheck(), await readWafConf())) return;
  await startUpdate('check', null, { by: 'automatic check' });
}
async function readAutoCheck() {
  const raw = await readRegular(AUTO_CHECK_CONF).catch(() => '');
  let j = null;
  try { j = raw === null ? null : JSON.parse(raw); } catch { /* damaged = off */ }
  return autoCheckConf(j, raw !== null);
}
async function saveAutoCheck(body, meta) {
  const c = checkAutoCheck(body);
  if (!c) throw Object.assign(new Error('invalid setting'), { status: 400 });
  await writeAtomic(AUTO_CHECK_CONF, JSON.stringify(c), 0o600);
  log(`regular check for new versions ${c.enabled ? 'on' : 'off'}`, by(meta));
}

// ── Nightly update of the nginx/WAF image (Settings › System): deploy.sh --waf-auto (waf-auto.mjs) ─────────────
let wafTried = 0;
async function readWafConf() {
  const raw = await readRegular(WAF_CONF).catch(() => '');
  let j = null;
  try { j = raw === null ? null : JSON.parse(raw); } catch { /* damaged = off */ }
  return wafConf(j, raw !== null);
}
async function saveWafConf(body, meta) {
  const c = checkWafConf(body);
  if (!c) throw Object.assign(new Error('invalid setting'), { status: 400 });
  await writeAtomic(WAF_CONF, JSON.stringify(c), 0o600);
  log(`nightly firewall update ${c.enabled ? `on, ${c.hour}:00` : 'off'}`, by(meta));
}
/** when something else is running, the next look (a few minutes later) tries again */
async function wafTick() {
  const [conf, versions, note] = await Promise.all([readWafConf(), readJson(UPDATE_VERSIONS), readJson(WAF_NOTE)]);
  if (!wafDue({ conf, image: versions?.images?.nginx, note: parseWafNote(note), tried: wafTried }, Date.now())) return;
  try { await startUpdate('waf-auto', null, { by: 'nightly firewall update' }); wafTried = Date.now(); }
  catch (e) { if (e.status !== 409) throw e; }
}

// ── Encrypted backup (Settings › Backup): backup.sh on the host, started like an update (backup.mjs) ──────────
let backupTried = 0;
async function backupStatus() {
  const st = await updateSerial(reconcileUpdate);
  const [conf, next, ok, failed, raw, self] = await Promise.all([readRegular(BACKUP_CONF).catch(() => null), readRegular(BACKUP_NEW).catch(() => null), readJson(BACKUP_OK), readJson(BACKUP_FAILED),
    readRegular(BACKUP_LOG).catch(() => ''), inspectContainer(CONTROL_CONTAINER)]);
  const c = parseConf(conf), n = parseConf(next);
  const edge = hostPaths(self, { agentDir: AGENT_DIR, jailDir: F2B_JAIL_DIR })?.edge ?? null;
  return { configured: !!c, recipient: c?.recipient ?? null, target: c?.target ?? '', since: c?.since ?? null, defaultTarget: edge ? `${edge}/data/backups` : null,
    pending: n ? { recipient: n.recipient, target: n.target } : null,
    ok: parseOk(ok), failed: parseFailed(failed), running: st.running && st.job?.kind === 'backup', log: cleanUpdateLog(raw) };
}
/** A new key pair: the private half exists only in the answer to this one call. The public half waits in backup-new.env
 *  until root approves it on the server (backup.sh --approve): whoever holds the dashboard's token must not be able to have
 *  this server's secrets encrypted for themselves, and an answer that never reached the person must not cost the old key. */
async function setupBackup(body, meta) {
  const target = checkTarget(body.target);
  const before = parseConf(await readRegular(BACKUP_CONF).catch(() => null));
  // a second key is never made by accident: older backups open only with the older key
  if (before && body.replace !== true) throw Object.assign(new Error('the backup is already set up'), { status: 409 });
  const out = await new Promise((done, failed) => execFile('age-keygen', [], { timeout: 10000, maxBuffer: 65536 }, (e, stdout) => (e ? failed(new Error('the key could not be created')) : done(stdout))));
  const { identity, recipient } = parseKeygen(out);
  await writeAtomic(BACKUP_NEW, formatConf({ recipient, target, since: new Date().toISOString() }), 0o600);
  log('backup: key created, waits for approval on the server', by(meta));
  return { recipient, identity };
}
/** another folder: waits for the approval on the server like a new key, together with one that is waiting already */
async function setBackupTarget(body, meta) {
  const target = checkTarget(body.target);
  const [now, next] = await Promise.all([BACKUP_CONF, BACKUP_NEW].map(async (f) => parseConf(await readRegular(f).catch(() => null))));
  if (!now && !next) throw Object.assign(new Error('the backup is not set up yet'), { status: 409 });
  const want = { ...(next ?? now), target };
  if (now && want.recipient === now.recipient && target === now.target) { await fs.rm(BACKUP_NEW, { force: true }); return; }
  await writeAtomic(BACKUP_NEW, formatConf({ ...want, since: want.since ?? new Date().toISOString() }), 0o600);
  log('backup: folder chosen, waits for approval on the server', by(meta));
}
async function discardBackup(meta) {
  await fs.rm(BACKUP_NEW, { force: true });
  log('backup: waiting change discarded', by(meta));
}
async function startBackup(meta) {
  if (!parseConf(await readRegular(BACKUP_CONF).catch(() => null))) throw Object.assign(new Error('the backup is not set up yet'), { status: 409 });
  const job = await startUpdate('backup', null, meta);
  backupTried = Date.now();
  return job;
}
/** nightly backup; when something else is running, the next look (a few minutes later) tries again */
async function backupTick() {
  if (!parseConf(await readRegular(BACKUP_CONF).catch(() => null))) return;
  const [ok, failed] = await Promise.all([readJson(BACKUP_OK), readJson(BACKUP_FAILED)]);
  if (!backupDue({ ok: parseOk(ok), failed: parseFailed(failed), tried: backupTried }, Date.now())) return;
  await startBackup({ by: 'nightly backup' }).catch((e) => { if (e.status !== 409) throw e; });
}

// ── Restart of the dashboard or this agent (Control › Services) ─────────────────────────────────────────────
const RESTARTER = 'cordon-restarter';
/** starts cordon-restarter (image of this agent, only the Docker socket, no network) – it restarts `name` from outside
 *  and removes itself; a second restart while one runs is refused */
async function startRestarter(name) {
  const self = await inspectContainer(CONTROL_CONTAINER);
  const image = self?.Config?.Image;
  const sock = (Array.isArray(self?.Mounts) ? self.Mounts : []).find((m) => m?.Destination === SOCKET)?.Source;
  if (typeof image !== 'string' || !/^[a-z0-9][a-z0-9._/:@-]{0,200}$/.test(image) || typeof sock !== 'string' || !/^\/[A-Za-z0-9._/-]+$/.test(sock)) {
    throw Object.assign(new Error('restart helper cannot be set up – restart on the server'), { status: 500 });
  }
  const old = await docker('GET', `/containers/${RESTARTER}/json`, undefined, { timeout: 10000 }).catch((e) => (e.status === 404 ? null : Promise.reject(e)));
  if (old?.State?.Running) throw Object.assign(new Error('a restart is already running'), { status: 409 });
  if (old) await docker('DELETE', `/containers/${RESTARTER}?force=true`).catch(() => {});
  await docker('POST', `/containers/create?name=${RESTARTER}`, {
    Image: image, Cmd: ['node', '/app/restart.mjs', name], Env: ['DOCKER_SOCKET=/var/run/docker.sock'],
    Labels: { 'cordon.role': 'restarter' },
    HostConfig: { Binds: [`${sock}:/var/run/docker.sock`], NetworkMode: 'none', AutoRemove: true, SecurityOpt: ['no-new-privileges:true'] },
  });
  await docker('POST', `/containers/${RESTARTER}/start`);
}

async function inspectContainer(name) {
  return docker('GET', `/containers/${encodeURIComponent(name)}/json`, undefined, { timeout: 10000 }).catch(() => null);
}
function envOf(c) {
  const o = {};
  for (const kv of Array.isArray(c?.Config?.Env) ? c.Config.Env : []) {
    if (typeof kv !== 'string') continue;
    const i = kv.indexOf('=');
    if (i > 0) o[kv.slice(0, i)] = kv.slice(i + 1);
  }
  return o;
}
/** the container's LAN network → { ip, subnet, gateway, parent } (null when it has none) */
async function lanOf(c, preferred) {
  const nets = isObj(c?.NetworkSettings?.Networks) ? c.NetworkSettings.Networks : {};
  const names = Object.keys(nets);
  let name = null, info = null;
  if (names.includes(preferred)) {
    name = preferred;
    info = await docker('GET', `/networks/${encodeURIComponent(name)}`, undefined, { timeout: 10000 }).catch(() => null);
  } else {
    for (const n of names) {
      const i = await docker('GET', `/networks/${encodeURIComponent(n)}`, undefined, { timeout: 10000 }).catch(() => null);
      if (i && (i.Driver === 'macvlan' || i.Driver === 'ipvlan')) { name = n; info = i; break; }
    }
  }
  if (!name) return null;
  const ep = nets[name] ?? {};
  const cfg = (Array.isArray(info?.IPAM?.Config) ? info.IPAM.Config : []).find((x) => typeof x?.Subnet === 'string' && x.Subnet.includes('.')) ?? {};
  const str = (v) => (typeof v === 'string' && v ? v : null);
  return { ip: str(ep.IPAMConfig?.IPv4Address) ?? str(ep.IPAddress), subnet: str(cfg.Subnet), gateway: str(cfg.Gateway), parent: str(info?.Options?.parent) };
}
// IPv4 of the nginx container on the LAN: cached (10 min), looked up again after a failed apply
let edgeIpCache = { ip: null, at: 0 };
async function edgeIp() {
  if (edgeIpCache.ip && Date.now() - edgeIpCache.at < 600000) return edgeIpCache.ip;
  const lan = await lanOf(await inspectContainer(NGINX), LAN_NETWORK).catch(() => null);
  if (lan?.ip && IPV4.test(lan.ip)) edgeIpCache = { ip: lan.ip, at: Date.now() };
  return edgeIpCache.ip;
}
async function siteCtx() {
  const bind = HOSTED ? envOf(await inspectContainer(MONITOR_CONTAINER)).MONITOR_BIND : null;
  return { edgeIp: (await edgeIp()) || undefined, monitorIp: ENV_MONITOR_IP || undefined, monitorBind: bind || undefined, monitorHostname: ENV_MONITOR_HOSTNAME || undefined };
}

// ── sites.json ──
async function readSitesRaw() {
  const raw = await readRegular(SITES_FILE).catch((e) => { throw pubErr(e.status === 409 ? 409 : 500, 'sites.json is not a regular file'); });
  if (raw === null) return null;
  let j;
  try { j = JSON.parse(raw); } catch { throw pubErr(500, 'sites.json is unreadable'); }
  const list = Array.isArray(j) ? j : isObj(j) ? j.sites : null;
  if (!Array.isArray(list)) throw pubErr(500, 'sites.json is unreadable');
  return list;
}
/** every site checked against the ones before it (as checkSites does); the error names the site it is about */
function checkList(list, ctx) {
  if (list.length > 50) throw siteErr('sites', 'At most 50 sites');
  const out = [];
  for (const s of list) {
    try { out.push(checkSite(s, out, ctx)); } catch (e) { e.site = typeof s?.id === 'string' && SITE_ID.test(s.id) ? s.id : null; throw e; }
  }
  return out;
}
const sitesJson = (sites) => JSON.stringify({ version: 1, sites: storedSites(sites) }, null, 2) + '\n';
async function loadSites(ctx) {
  const list = await readSitesRaw();
  return { managed: list !== null, sites: list === null ? [] : checkList(list, ctx) };
}
/** checked sites for checks elsewhere (stack): invalid ones are left out instead of failing */
async function sitesLenient(ctx) {
  const list = await readSitesRaw().catch(() => null);
  const out = [];
  for (const s of list ?? []) { try { out.push(checkSite(s, out, ctx)); } catch {} }
  return out;
}

// ── file state helpers (never follow links planted in the shared folders) ──
const lstatOrNull = (p) => fs.lstat(p).catch((e) => { if (e.code === 'ENOENT') return null; throw e; });
const isRegular = async (p) => (await lstatOrNull(p).catch(() => null))?.isFile() === true;
/** a usable own certificate for the site: fullchain.pem and privkey.pem are regular files in a plain folder, the first
 *  certificate is valid now, its subjectAltName covers every current domain of the site and the key belongs to it.
 *  Otherwise (old domain list, reused id, expired) the site keeps the main certificate. */
async function hasOwnCert(site) {
  try {
    const dir = path.join(SITECERTS_DIR, checkId(site.id));
    if (!(await lstatOrNull(dir))?.isDirectory()) return false;
    const chain = await readRegular(path.join(dir, 'fullchain.pem'));
    const key = await readRegular(path.join(dir, 'privkey.pem'));
    if (!chain || !key || chain.length > 1024 * 1024 || key.length > PEM_MAX) return false;
    const cert = new crypto.X509Certificate(chain); // the first certificate of the chain = the site's own
    const now = Date.now();
    if (!(Date.parse(cert.validFrom) <= now && now < Date.parse(cert.validTo))) return false;
    if (!site.domains.every((d) => cert.checkHost(d, { subject: 'never', wildcards: true, partialWildcards: false }) !== undefined)) return false;
    return cert.checkPrivateKey(crypto.createPrivateKey(key));
  } catch { return false; }
}
/** the per-site folders the agent writes into must be plain folders (a link would redirect the write) */
async function checkFolder(dir) {
  const st = await lstatOrNull(dir);
  if (st && !st.isDirectory()) throw pubErr(409, 'A folder of the site is not a plain folder – refusing to touch it');
  return st;
}
const ingestDirOf = (file) => {
  const rel = path.relative(INGEST_DIR, file);
  return rel && !rel.startsWith('..') && rel.split(path.sep).length === 2 ? path.join(INGEST_DIR, rel.split(path.sep)[0]) : null;
};
/** creates a missing folder: control/sites 0755; ingest/<id> 0750 – its group (nginx, 101) comes from the setgid bit
 *  of ingest/ (setup.sh: root:101 2750), the agent never changes owners. Files 0644 inside. */
const NGINX_GID = 101;
async function ensureFolder(dir) {
  const isIngest = path.dirname(dir) === INGEST_DIR;
  if (isIngest) {
    const parent = await lstatOrNull(INGEST_DIR);
    if (!parent?.isDirectory()) throw pubErr(409, 'The ingest folder is missing on the host – run sudo ./setup.sh');
    // without setgid + group nginx the new folder would belong to root's group and nginx could not read its files
    if (parent.gid !== NGINX_GID || !(parent.mode & 0o2000)) throw pubErr(409, 'The ingest folder has the wrong group or mode – run sudo ./setup.sh');
  }
  if (await checkFolder(dir)) return;
  await fs.mkdir(dir, { mode: isIngest ? 0o750 : 0o755 }).catch((e) => { if (e.code !== 'EEXIST') throw e; });
  // explicit mode (umask) on the folder just created, through a handle that does not follow links
  const h = await fs.open(dir, FS.O_RDONLY | FS.O_DIRECTORY | FS.O_NOFOLLOW).catch(() => { throw pubErr(409, 'A folder of the site is not a plain folder – refusing to touch it'); });
  try {
    await h.chmod(isIngest ? 0o750 : 0o755);
    if (isIngest && (await h.stat()).gid !== NGINX_GID) throw pubErr(409, 'The ingest folder has the wrong group or mode – run sudo ./setup.sh');
  } finally { await h.close(); }
}
async function ingestState(id, over = new Map()) {
  const dir = path.join(INGEST_DIR, id);
  const st = await lstatOrNull(dir).catch(() => null);
  const usable = !st || st.isDirectory();
  const files = {};
  for (const [k, n] of Object.entries(INGEST_FILES)) {
    const p = path.join(dir, n);
    files[k] = over.has(p) ? over.get(p) !== null : usable && !!st && (await isRegular(p));
  }
  let token = null;
  const tp = path.join(dir, TOKEN_FILE);
  if (over.has(tp)) token = over.get(tp);
  else if (usable && st) token = await readRegular(tp).catch(() => null);
  token = typeof token === 'string' && /^[A-Za-z0-9_-]{32,128}$/.test(token.trim()) ? token.trim() : null;
  const complete = Object.values(files).every(Boolean) && token !== null;
  return { files, token: token !== null, tokenValue: token, complete };
}
/** desired derived files for a checked site list. `over`: files about to be written (path → content | null). */
async function renderAll(sites, over = new Map(), detect = null, protect = null, front = null) {
  const files = new Map();
  const active = new Set();
  const d = detect ?? await detectLenient(sites);
  const logins = loginAddresses(sites);
  // device certificates: without the certificate of their authority nginx would refuse its whole configuration, so the
  // address of the dashboard then stays closed and every other site is served
  const asksDevice = sites.some((s) => s.enabled && s.deviceCert);
  const canAsk = asksDevice && (await devices.publish()), serials = canAsk ? await devices.serials() : [];
  const p = protect ?? await protectLenient();
  const attack = attackOn(p, Date.now());
  const f = front ?? await getFront();
  for (const s of sites) {
    if (!s.enabled || (s.deviceCert && !canAsk)) continue;
    files.set(path.join(SITES_DIR, `${s.id}.conf`), renderSite(s, { ownCert: s.cert === 'own' && (await hasOwnCert(s)), detect: d && siteDetect(d, s.id), logins, devices: serials, attack: attack && !p.skipSites.includes(s.id),
      front: !f.enabled ? null : f.only.includes(s.id) ? 'only' : 'on' }));
    if (s.ingest?.enabled) {
      const st = await ingestState(s.id, over);
      if (!st.complete) continue;
      const dir = path.join(INGEST_DIR, s.id);
      files.set(path.join(dir, 'allow.conf'), renderEnvAllow(s.ingest.allow));
      files.set(path.join(dir, 'ingest.conf'), renderIngest(s, { token: st.tokenValue }));
      active.add(s.id);
    }
  }
  // only next to a site: alone it would keep the fallback site of the .env from being rendered
  if (f.enabled && files.size) files.set(FRONT_CONF, renderFront(f, sites));
  return { files, active };
}
// keyed: the set includes ingest.conf (proxy token) and .hash is readable by the monitor – a plain hash would let a
// weak token be guessed offline. Only this agent compares it.
function hashOf(files) {
  const h = crypto.createHmac('sha256', TOKEN);
  for (const f of [...files.keys()].sort()) h.update(`${f}\0${files.get(f)}\0`);
  return h.digest('hex');
}
/** rendered files on disk now: every *.conf in control/sites, ingest.conf/allow.conf in each ingest/<id>/ */
async function renderedOnDisk() {
  const sites = [], ingest = [];
  const st = await lstatOrNull(SITES_DIR).catch(() => null);
  if (st?.isDirectory()) for (const n of await fs.readdir(SITES_DIR)) if (n.endsWith('.conf')) sites.push(path.join(SITES_DIR, n));
  const ist = await lstatOrNull(INGEST_DIR).catch(() => null);
  if (ist?.isDirectory()) {
    for (const n of await fs.readdir(INGEST_DIR)) {
      if (!SITE_ID.test(n)) continue;
      const d = path.join(INGEST_DIR, n);
      if (!(await lstatOrNull(d).catch(() => null))?.isDirectory()) continue;
      for (const f of ['ingest.conf', 'allow.conf']) if (await lstatOrNull(path.join(d, f)).catch(() => null)) ingest.push(path.join(d, f));
    }
  }
  return { sites, ingest };
}
async function nginxHas(file) {
  const r = await exec(NGINX, ['test', '-e', file]);
  if (r.exitCode === 0) return true;
  if (r.exitCode === 1) return false;
  throw new Error(`test -e ${file} in the nginx container: exit ${r.exitCode}`);
}
const SITES_FAILED = () => pubErr(409, 'nginx rejected the configuration – nothing changed');
const SITES_UNCLEAR = () => pubErr(500, 'Sites could not be applied completely – check the agent log');
/** the change is on disk and tested, but the restart that should follow failed (the tick tries it again) */
const NOT_RESTARTED = () => Object.assign(pubErr(500, 'Saved, but nginx did not restart – restart nginx under Services'), { applied: true });
let lastSitesError = null;
let sitesFailedHash = null;
/** reason of an nginx restart that failed – the sites tick tries it again until it works */
let restartPending = null;

/** the nginx container now: { running, env } – stopped or missing → running false. Any other Docker error fails
 *  closed (502): an apply never writes files it could not test. */
async function nginxNow() {
  let c;
  try { c = await docker('GET', `/containers/${NGINX}/json`, undefined, { timeout: 10000 }); }
  catch (e) {
    if (e.status === 404) return { running: false, env: {} };
    log(`sites: nginx state unknown – ${e.message}`);
    throw pubErr(502, 'Docker not reachable');
  }
  return { running: !!c?.State?.Running, env: envOf(c) };
}
/** restarts nginx so its entrypoint renders the env fallback / legacy ingest host again; false when it failed */
async function restartNginx(reason) {
  const ok = await docker('POST', `/containers/${NGINX}/restart?t=10`).then(() => true, (e) => {
    if (restartPending !== reason) log(`sites: nginx restart failed (${reason}) – ${e.message}`);
    return false;
  });
  restartPending = ok ? null : reason;
  if (ok) log(`sites: nginx restarted – ${reason}`);
  return ok;
}

/**
 * Brings the derived files in line with `sites` (checked) plus `extra` input files (PEMs, token, sites.json). Writes
 * nothing and reloads nothing when everything matches. Order: inputs, ingest files, site files, sites.json, .hash.
 * Takes over the entrypoint's fallbacks (env site, legacy ingest) before `nginx -t`; any failure restores every file,
 * and when a fallback was removed while nothing had been rendered before, nginx is restarted (the entrypoint renders
 * the fallback again). Must run inside serial().
 */
async function applySites(sites, { extra = [], quiet = false, meta = {}, detect = null, protect = null, front = null } = {}) {
  const over = new Map(extra.filter((e) => e.ingestOf).map((e) => [e.file, e.content]));
  const { files, active } = await renderAll(sites, over, detect, protect, front);
  const hash = hashOf(files);
  const disk = await renderedOnDisk();
  const prevActive = new Set(disk.ingest.filter((f) => f.endsWith('/ingest.conf')).map((f) => path.basename(path.dirname(f))));
  const plan = new Map();
  for (const [f, c] of files) plan.set(f, { content: c, mode: 0o644, nginx: true, rank: f.startsWith(SITES_DIR) ? 3 : f.endsWith('/ingest.conf') ? 2 : 1 });
  for (const f of [...disk.sites, ...disk.ingest]) if (!files.has(f)) plan.set(f, { content: null, nginx: true, rank: 3 });
  for (const e of extra) {
    // a certificate/key of an ingest host that is (or was) live needs a reload; the token reaches nginx via ingest.conf
    const pem = e.ingestOf && path.basename(e.file) !== TOKEN_FILE;
    const nginx = !!e.nginx || !!pem && (active.has(e.ingestOf) || prevActive.has(e.ingestOf));
    plan.set(e.file, { content: e.content, mode: e.mode ?? 0o644, nginx, rank: e.file === SITES_FILE || e.file === DETECT_JSON || e.file === PROTECT_JSON || e.file === FRONT_JSON ? 8 : 0 });
  }
  plan.set(SITES_HASH, { content: `${hash}\n`, mode: 0o644, nginx: false, rank: 9 });
  // folders and targets: plain folders and regular files only (readRegular refuses links and FIFOs)
  await checkFolder(SITES_DIR);
  for (const f of plan.keys()) { const d = ingestDirOf(f); if (d) await checkFolder(d); }
  const before = new Map();
  for (const f of plan.keys()) {
    before.set(f, await readRegular(f).catch((e) => { throw e.status === 409 ? pubErr(409, 'A file of the site is not a regular file – refusing to touch it') : e; }));
  }
  const changed = [...plan.entries()].filter(([f, p]) => before.get(f) !== p.content).sort((a, b) => a[1].rank - b[1].rank);
  if (!changed.length) {
    sitesFailedHash = null;
    return { changed: false, hash, active: [...active] };
  }
  const nginxChanged = changed.some(([, p]) => p.nginx);
  // before anything is written: nginx state (a Docker error stops here with 502, nothing changed)
  const ng = nginxChanged ? await nginxNow() : { running: false, env: {} };
  const written = [];
  const removedFallback = { site: false, ingest: false };
  let reloadTried = false;
  const rollback = async (why) => {
    log(`sites: ${why} – restoring the previous files`);
    edgeIpCache = { ip: edgeIpCache.ip, at: 0 }; // look the edge address up again next time
    sitesFailedHash = hash;
    let ok = true;
    for (const f of written.reverse()) {
      const b = before.get(f);
      const step = b === null ? fs.rm(f, { force: true }) : writeAtomic(f, b, plan.get(f).mode);
      await step.catch((e) => { ok = false; log(`sites: restore of ${path.basename(f)} failed – ${e.message}`); });
    }
    const restart = (removedFallback.site && !disk.sites.length) || (removedFallback.ingest && !prevActive.size);
    if (restart) {
      // the fallback is gone and nothing rendered before: a restart lets the entrypoint render it again
      if (!(await restartNginx('rollback – the entrypoint renders its fallback again'))) ok = false;
    } else if (reloadTried) {
      const t = await testNginx();
      if (!t.ok) { ok = false; log('sites: nginx test still fails after restore – not reloaded'); }
      else if (!t.skipped) {
        const r = await exec(NGINX, ['nginx', '-s', 'reload']).catch((e) => ({ exitCode: null, output: e.message }));
        if (r.exitCode !== 0) { ok = false; log(`sites: nginx reload after restore failed – ${r.output.slice(-200)}`); }
      }
    }
    return ok;
  };
  try {
    for (const [f, p] of changed) {
      if (p.content === null) await fs.rm(f, { force: true });
      else {
        await ensureFolder(ingestDirOf(f) ?? path.dirname(f));
        await writeAtomic(f, p.content, p.mode);
      }
      written.push(f);
    }
  } catch (e) {
    const ok = await rollback(`write failed (${e.message})`);
    throw !ok ? SITES_UNCLEAR() : e.public ? e : pubErr(500, 'Saving failed – nothing changed');
  }
  let tested = false;
  if (nginxChanged) {
    if (!ng.running) log('sites: written without nginx -t – nginx not running');
    else {
      try {
        if ([...files.keys()].some((f) => f.startsWith(SITES_DIR + path.sep)) && (await nginxHas(FALLBACK_SITE))) {
          const r = await exec(NGINX, ['rm', '-f', FALLBACK_SITE]);
          if (r.exitCode !== 0) throw new Error(`removing the env fallback failed: ${r.output.slice(-200)}`);
          removedFallback.site = true;
          log('sites: env fallback site taken over');
        }
        if (active.size && (await nginxHas(FALLBACK_INGEST))) {
          const r = await exec(NGINX, ['rm', '-f', FALLBACK_INGEST]);
          if (r.exitCode !== 0) throw new Error(`removing the legacy ingest host failed: ${r.output.slice(-200)}`);
          removedFallback.ingest = true;
          log('sites: legacy ingest host taken over');
        }
      } catch (e) { throw (await rollback(e.message)) ? pubErr(500, 'nginx could not be prepared – nothing changed') : SITES_UNCLEAR(); }
      const t = await exec(NGINX, ['nginx', '-t', '-q']).catch((e) => ({ exitCode: null, output: e.message }));
      if (t.exitCode !== 0) throw (await rollback(`rejected by nginx: ${t.output.slice(-300)}`)) ? SITES_FAILED() : SITES_UNCLEAR();
      reloadTried = true;
      const r = await exec(NGINX, ['nginx', '-s', 'reload']).catch((e) => ({ exitCode: null, output: e.message }));
      if (r.exitCode !== 0) throw (await rollback(`nginx reload failed: ${r.output.slice(-300)}`)) ? pubErr(500, 'nginx reload failed – previous configuration restored') : SITES_UNCLEAR();
      tested = true;
    }
  }
  sitesFailedHash = null;
  if (!quiet) log(`sites applied (${sites.length} sites, ${active.size} ingest hosts${nginxChanged ? '' : ', no reload needed'})`, by(meta));
  // restart nginx, so its entrypoint renders what the agent no longer does:
  // - no site file left (last site deleted or disabled) → the env fallback site (when DOMAIN is set)
  // - no per-site ingest host left while INGEST_DOMAIN is set → the legacy ingest host
  let reason = null;
  if (tested && disk.sites.length && ![...files.keys()].some((f) => f.startsWith(SITES_DIR + path.sep))) reason = 'no site rendered any more (env fallback)';
  else if (tested && prevActive.size && !active.size && ng.env.INGEST_DOMAIN) reason = 'no ingest host rendered any more (legacy ingest host)';
  if (reason && !(await restartNginx(reason))) throw NOT_RESTARTED();
  return { changed: true, reloaded: tested, hash, active: [...active] };
}

/** one site → status for the dashboard (never file contents) */
async function siteState(s, certState = null) {
  const rendered = await isRegular(path.join(SITES_DIR, `${s.id}.conf`));
  // ownCert: a certificate that fits the current domains is in place; certRenewal: acme.sh renews it (issued by a job
  // for exactly these domains – after a domain change a new job is needed)
  const ownCert = await hasOwnCert(s);
  const rec = (certState ?? (await readCertState()))[s.id];
  const certRenewal = s.cert === 'own' && rec?.ok === true && sameDomains(rec.domains, s.domains);
  let ingest = null;
  if (s.ingest) {
    const st = await ingestState(s.id);
    ingest = { files: st.files, token: st.token, active: await isRegular(path.join(INGEST_DIR, s.id, 'ingest.conf')),
      notAfter: st.files.serverCrt ? await ingestCertEnd(s.id) : null };
  }
  return { rendered, ownCert, certRenewal, ingest };
}
/** expiry (ISO time) of the installed ingest server certificate – checked at upload only, so the card warns when it
 *  runs out later; null when missing or unreadable */
async function ingestCertEnd(id) {
  try {
    const pem = await readRegular(path.join(INGEST_DIR, checkId(id), INGEST_FILES.serverCrt));
    if (!pem || pem.length > PEM_MAX) return null;
    const end = Date.parse(new crypto.X509Certificate(pem).validTo);
    return Number.isFinite(end) ? new Date(end).toISOString() : null;
  } catch { return null; }
}
/** the four legacy ingest files (INGEST_DOMAIN host) directly in the ingest folder, as regular files */
async function legacyIngest() {
  for (const n of Object.values(INGEST_FILES)) if (!(await isRegular(path.join(INGEST_DIR, n)))) return false;
  return true;
}
/** the legacy ingest host nginx serves (INGEST_DOMAIN from .env, files directly in the ingest folder) while no site has
 *  its own – host name and the env upstream it forwards to, for the site card; null when it is not in use or unknown */
async function legacyHost(files, state) {
  if (!files || Object.values(state).some((x) => x?.ingest?.active)) return null;
  let env;
  try { env = (await nginxNow()).env; } catch { return null; }
  const hostname = normHost(typeof env.INGEST_DOMAIN === 'string' ? env.INGEST_DOMAIN : '');
  if (!hostname) return null;
  const up = typeof env.UPSTREAM === 'string' ? env.UPSTREAM.toLowerCase() : '';
  return { hostname, upstream: /^[a-z0-9._-]{1,253}:\d{1,5}$/.test(up) ? up : null };
}
/** the site from .env (DOMAIN with up to 10 names, UPSTREAM) nginx serves while no site is managed – the same rules as in
 *  nginx/entrypoint/90-cordon.sh; null when there is none or nginx refuses the values */
async function fallbackSite(ctx) {
  let env;
  try { env = (await nginxNow()).env; } catch { return null; }
  const names = (env.DOMAIN ?? '').split(' '), domains = names.map((d) => normHost(d));
  if (names.length > 10 || domains.some((d) => !d)) return null;
  try { return { domains, upstream: normUpstream((env.UPSTREAM ?? '').toLowerCase(), { ...ctx, ownDomains: domains }) }; } catch { return null; }
}
async function sitesReport() {
  const ctx = await siteCtx();
  const list = await readSitesRaw();
  const legacy = await legacyIngest();
  if (list === null) return { managed: false, sites: [], state: {}, error: null, sync: lastSitesError, legacyIngest: legacy, legacyHost: await legacyHost(legacy, {}), fallback: await fallbackSite(ctx) };
  let sites, error = null;
  try { sites = checkList(list, ctx); } catch (e) {
    if (!e.field) throw e;
    error = { field: e.field, message: e.message, site: e.site ?? null };
    sites = await sitesLenient(ctx);
  }
  const state = {};
  const certState = await readCertState();
  for (const s of sites) state[s.id] = await siteState(s, certState);
  return { managed: true, sites, state, error, sync: lastSitesError, legacyIngest: legacy, legacyHost: await legacyHost(legacy, state) };
}
const sameSite = (a, b) => JSON.stringify({ ...a, updated: null, updatedBy: null }) === JSON.stringify({ ...b, updated: null, updatedBy: null });

/** the addresses of a target's name, as nginx finds them; [] for an address, an unknown name or without an answer */
async function resolveInNginx(upstream) {
  const host = upstream.slice(0, upstream.lastIndexOf(':'));
  if (net.isIP(host)) return [];
  const r = await exec(NGINX, ['timeout', '5', 'getent', 'ahosts', host], 8000).catch(() => null);
  return r?.exitCode === 0 ? [...new Set(r.output.split('\n').map((l) => l.trim().split(/\s+/)[0]).filter((x) => net.isIP(x)))] : [];
}
/** Where a target name leads now, seen from nginx: never to the server itself, a link-local address (the metadata service of
 *  a cloud) or a container of Cordon – normUpstream only sees the name. A name nobody knows yet is accepted (the application
 *  may start later), and so is everything while nginx cannot be asked. */
async function checkSiteTarget(upstream) {
  const found = await resolveInNginx(upstream);
  if (!found.length) return;
  const own = new Set();
  for (const n of [...SELF, ...CONTAINERS]) {
    const c = await docker('GET', `/containers/${n}/json`, undefined, { timeout: 10000 }).catch(() => null);
    for (const x of Object.values(c?.NetworkSettings?.Networks ?? {})) for (const ip of [x?.IPAddress, x?.GlobalIPv6Address]) if (ip) own.add(ip);
  }
  if (found.some((ip) => own.has(ip) || forbiddenTarget(ip))) throw siteErr('upstream', 'This target address is not allowed');
}
async function saveSite(raw, isNew, meta) {
  if (!isObj(raw)) throw siteErr('site', 'Site missing');
  const id = checkId(raw.id);
  if (isNew !== undefined && typeof isNew !== 'boolean') throw siteErr('isNew', 'Invalid setting');
  const ctx = await siteCtx();
  const list = (await readSitesRaw()) ?? [];
  const idx = list.findIndex((s) => s?.id === id);
  if (isNew === true && idx >= 0) throw siteErr('id', 'Id already in use');
  if (isNew === false && idx < 0) throw pubErr(404, 'Unknown site');
  const site = { ...raw, updated: new Date().toISOString(), updatedBy: meta.by || null };
  if (isObj(site.ingest)) site.ingest = { ...site.ingest, tokenSet: (await ingestState(id)).token };
  const next = [...list];
  if (idx >= 0) next[idx] = site; else next.push(site);
  const checked = checkList(next, ctx);
  await loginGuard(list, checked);
  const i = idx >= 0 ? idx : checked.length - 1;
  // asking for a certificate nobody has would only lock everybody out of this address
  if (checked[i].upstream) await checkSiteTarget(checked[i].upstream);
  if (checked[i].deviceCert && list[idx]?.deviceCert !== true && !(await devices.serials()).length) throw siteErr('deviceCert', 'Create a device certificate first');
  // the same settings again: keep the stored date and author, so nothing changes on disk
  if (idx >= 0) { try { const old = checkSite(list[idx], [], ctx); if (sameSite(old, checked[i])) checked[i] = { ...checked[i], updated: old.updated, updatedBy: old.updatedBy }; } catch {} }
  const r = await applySites(checked, { extra: [{ file: SITES_FILE, content: sitesJson(checked) }], meta }).catch((e) => ({ error: e }));
  // saved and tested, only the restart afterwards failed: the follow-up steps still run, then the error is reported
  if (r.error && !r.error.applied) throw r.error;
  if (r.changed || r.error) log(`site ${id} saved`, by(meta)); else log(`site ${id} unchanged`, by(meta));
  await cleanupAcme(); // a domain change or a switch to the shared certificate ends the site's acme.sh state
  await loginFollow(checked);
  if (r.error) throw r.error;
  return { changed: r.changed, site: checked[i], state: await siteState(checked[i]) };
}
async function removeIngestFolder(id) {
  const dir = path.join(INGEST_DIR, id);
  const st = await lstatOrNull(dir).catch(() => null);
  if (!st?.isDirectory()) return;
  for (const n of [...Object.values(INGEST_FILES), TOKEN_FILE, 'ingest.conf', 'allow.conf']) await fs.rm(path.join(dir, n), { force: true });
  await fs.rmdir(dir).catch((e) => log(`sites: ingest folder of ${id} kept – ${e.code}`));
}
async function deleteSite(id, meta) {
  checkId(id);
  const ctx = await siteCtx();
  const list = await readSitesRaw();
  if (!list || !list.some((s) => s?.id === id)) throw pubErr(404, 'Unknown site');
  const checked = checkList(list.filter((s) => s?.id !== id), ctx);
  await loginGuard(list, checked);
  const r = await applySites(checked, { extra: [{ file: SITES_FILE, content: sitesJson(checked) }], meta }).catch((e) => ({ error: e }));
  if (r.error && !r.error.applied) throw r.error;
  // the site's ingest key material goes with it (only after nginx no longer references it), and its acme.sh state
  await removeIngestFolder(id).catch((e) => log(`sites: ingest files of ${id} not removed – ${e.message}`));
  await cleanupAcme();
  await loginFollow(checked);
  log(`site ${id} deleted`, by(meta));
  if (r.error) throw r.error;
  return { deleted: id };
}

/** PEM text → normalised text; only the expected block types, base64 bodies, nothing between the blocks */
function checkPem(kind, v) {
  const spec = PEM_TYPES[kind];
  if (typeof v !== 'string' || !v || v.length > PEM_MAX) throw siteErr(kind, 'PEM file missing or larger than 64 KB');
  const s = v.replace(/\r\n/g, '\n').trim();
  const blocks = s.split(/\n\s*(?=-----BEGIN )/);
  if (blocks.length < 1 || blocks.length > spec.max) throw siteErr(kind, spec.max === 1 ? 'Exactly one PEM block expected' : `1–${spec.max} certificates expected`);
  const out = [];
  for (const b of blocks) {
    const m = /^-----BEGIN ([A-Z0-9 ]{1,40})-----\n((?:[A-Za-z0-9+/=]{1,128}\n)+)-----END ([A-Z0-9 ]{1,40})-----$/.exec(b.trim());
    if (!m || m[1] !== m[3] || !spec.types.includes(m[1])) throw siteErr(kind, `Not a PEM ${spec.types[0].toLowerCase()} file`);
    if (!Buffer.from(m[2].replace(/\n/g, ''), 'base64').length) throw siteErr(kind, 'Empty PEM block');
    out.push(`-----BEGIN ${m[1]}-----\n${m[2]}-----END ${m[1]}-----`);
  }
  return out.join('\n') + '\n';
}
async function ingestSite(id, ctx) {
  const { sites } = await loadSites(ctx);
  const site = sites.find((s) => s.id === id);
  if (!site) throw pubErr(404, 'Unknown site');
  if (!site.ingest) throw pubErr(409, 'The site has no ingest host');
  return { sites, site };
}
async function setIngestFiles(body, meta, contents = null) {
  const id = checkId(body.id);
  const { sites, site } = await ingestSite(id, await siteCtx());
  const extra = [];
  for (const [k, n] of Object.entries(INGEST_FILES)) {
    const v = contents ? contents[k] : body[k];
    if (v === undefined || v === null) continue;
    extra.push({ file: path.join(INGEST_DIR, id, n), content: checkPem(k, v), mode: 0o644, ingestOf: id });
  }
  if (!extra.length) throw siteErr('files', 'No file given');
  const r = await applySites(sites, { extra, meta });
  log(`ingest files of ${id} ${r.changed ? 'saved' : 'unchanged'} (${extra.map((e) => path.basename(e.file)).join(' ')})`, by(meta));
  return { changed: r.changed, state: await siteState(site) };
}
async function setIngestToken(body, meta) {
  const id = checkId(body.id);
  const token = checkIngestToken(body.token);
  const { sites, site } = await ingestSite(id, await siteCtx());
  const extra = [{ file: path.join(INGEST_DIR, id, TOKEN_FILE), content: `${token}\n`, mode: 0o600, ingestOf: id }];
  let next = sites;
  if (!site.ingest.tokenSet) {
    next = sites.map((s) => (s.id === id ? { ...s, ingest: { ...s.ingest, tokenSet: true } } : s));
    extra.push({ file: SITES_FILE, content: sitesJson(next) });
  }
  const r = await applySites(next, { extra, meta });
  log(`ingest token of ${id} ${r.changed ? 'set' : 'unchanged'}`, by(meta)); // never the token itself
  return { changed: r.changed, state: await siteState(site) };
}
/** existing install: copy the legacy files from the ingest folder root into ingest/<id>/ (the token stays as it is) */
async function adoptIngest(body, meta) {
  const id = checkId(body.id);
  const contents = {}, missing = [];
  for (const [k, n] of Object.entries(INGEST_FILES)) {
    const v = await readRegular(path.join(INGEST_DIR, n)).catch((e) => { throw e.status === 409 ? pubErr(409, `Legacy file ${n} is not a regular file`) : e; });
    if (v === null) missing.push(n); else contents[k] = v;
  }
  if (missing.length) throw pubErr(409, `Legacy ingest files missing: ${missing.join(', ')}`);
  for (const [k, n] of Object.entries(INGEST_FILES)) {
    try { contents[k] = checkPem(k, contents[k]); } catch { throw pubErr(409, `Legacy file ${n} is not a valid PEM file`); }
  }
  return setIngestFiles({ id }, meta, contents);
}

/** timer (60 s) and once after start: sites.json rendered again; applied when it differs from what is on disk */
async function syncSites() {
  // a restart that failed after an apply (fallback / legacy ingest host to be rendered again) is tried again first
  if (restartPending && !(await restartNginx(restartPending))) throw pubErr(500, `nginx did not restart (${restartPending})`);
  const list = await readSitesRaw();
  if (list === null) return; // not managed yet: the entrypoint's env fallback serves
  const sites = checkList(list, await siteCtx());
  const { files } = await renderAll(sites);
  if (hashOf(files) === sitesFailedHash) return; // failed before with exactly this set – wait for a change
  const r = await applySites(sites, { quiet: true, meta: { by: 'sync' } });
  if (r.changed) log('sites: rendered files brought in line with sites.json');
  await cleanupAcme();
  if (lastSitesError) { log('sites: sync works again'); lastSitesError = null; }
}
function sitesSyncFailed(e) {
  const msg = e.field ? `${e.site ? `site ${e.site}: ` : ''}${e.field}: ${e.message}` : e.message;
  if (msg === lastSitesError) return;
  lastSitesError = msg;
  console.error(new Date().toISOString(), '[cordon-control]', `ERROR sites not applied – ${msg}`);
}

// ── Certificates per site (Let's Encrypt via the acme container, DNS-01 at deSEC or another provider) ──
const certJobs = [];   // newest first, at most 20 (also in cert-jobs.json, without secrets)
let certRunning = null;
let renewRunning = false;
let renewals = {};   // outcome of the last automatic renewal per site (renewals.json, read by the dashboard)

// acme.sh state per site (cert-state.json): the domains a job issued into the site's cert home and whether that
// worked (ok). Renewed only while the site still uses its own certificate for exactly these domains; otherwise the
// state is removed (cleanupAcme), so an old order never renews into the site's certificate folder again.
// While a job runs, the state of the certificate in use waits next to it (prev: its domains); it comes back unless the
// new certificate is installed, so a failed request – say with a new DNS provider – never ends the renewal of the old one.
async function readCertState() {
  const raw = await readRegular(CERT_STATE_FILE).catch(() => null);
  let j = null;
  try { j = raw ? JSON.parse(raw) : null; } catch {}
  const out = {};
  for (const [id, v] of Object.entries(isObj(j?.sites) ? j.sites : {})) {
    if (!SITE_ID.test(id) || !isObj(v) || !Array.isArray(v.domains)) continue;
    const domains = v.domains.filter((d) => typeof d === 'string' && normHost(d) === d).slice(0, 10);
    if (domains.length && domains.length === v.domains.length) out[id] = { domains, ok: v.ok === true };
    if (out[id] && !out[id].ok && Array.isArray(v.prev) && v.prev.length && v.prev.every((d) => typeof d === 'string' && normHost(d) === d)) out[id].prev = v.prev.slice(0, 10);
  }
  return out;
}
const writeCertState = (st) => writeAtomic(CERT_STATE_FILE, JSON.stringify({ sites: st }, null, 2) + '\n', 0o600);
/** changes one site's record inside serial (the job runs outside it) */
const setCertState = (id, rec) => serial(async () => {
  const st = await readCertState();
  if (rec) st[id] = rec; else delete st[id];
  await writeCertState(st);
});
const PREV_HOME = (id) => `${ACME_SITES_HOME}/.prev-${checkId(id)}`;
const ASIDE = 'if [ -d "$1" ]; then rm -rf -- "$2" && mv -- "$1" "$2"; fi';
const BACK = 'if [ -d "$2" ]; then rm -rf -- "$1" && mv -- "$2" "$1"; else [ -d "$1" ]; fi';
/** the state put aside by a job that did not finish (failed, or the agent was stopped meanwhile) → back in its place */
async function restoreCert(id) {
  const rec = (await readCertState())[id];
  if (!rec?.prev) return false;
  const r = await acmeExec(['sh', '-c', BACK, 'sh', certHomeOf(id), PREV_HOME(id)], 20000).catch((e) => ({ exitCode: null, output: e.message }));
  if (r.exitCode !== 0) { log(`certificates: earlier acme.sh state of ${id} not restored (exit ${r.exitCode}) – tried again later`); return false; }
  await setCertState(id, { domains: rec.prev, ok: true });
  log(`certificates: earlier acme.sh state of ${id} restored`);
  return true;
}
const cleanupFailed = new Map(); // id → last error (logged once)
/**
 * Removes the acme.sh state of every site that no longer wants it: site deleted, switched to the shared certificate or
 * its domain list changed. `acme.sh --remove` for the issued first domain, then its cert home goes. A failure keeps the
 * record, the sites tick tries again. Sites that cannot be read (invalid sites.json entry) are left alone.
 * Runs inside serial(); skips the site of a running job and everything while a renewal check runs.
 */
const cleanupAcme = () => cleanupAcmeNow().catch((e) => log(`certificates: cleanup failed – ${e.message}`));
async function cleanupAcmeNow() {
  if (renewRunning) return;
  const st = await readCertState();
  if (!Object.keys(st).length) return;
  const list = await readSitesRaw().catch(() => null);
  if (list === null) return; // no sites.json (or unreadable): nothing is decided here
  const ctx = await siteCtx();
  let changed = false;
  for (const [id, rec] of Object.entries(st)) {
    if (certRunning?.site === id) continue; // the running job owns this cert home
    const raw = list.find((x) => x?.id === id);
    let site = null;
    if (raw) { try { site = checkSite(raw, [], ctx); } catch { continue; } }
    if (site && site.cert === 'own' && sameDomains(rec.domains, site.domains)) continue;
    const why = !site ? 'site deleted' : site.cert !== 'own' ? 'shared certificate' : 'domains changed';
    const home = certHomeOf(id);
    // exit 1 = never issued in this home (a failed job) – the folder goes all the same
    const rm = await acmeExec(['--remove', '-d', rec.domains[0], '--ecc', '--cert-home', home]).catch((e) => ({ exitCode: null, output: e.message }));
    if (rm.exitCode !== 0 && rm.exitCode !== 1) { failedCleanup(id, `acme.sh --remove exit ${rm.exitCode}`); continue; }
    const r = await acmeExec(['rm', '-rf', '--', home, PREV_HOME(id)]).catch((e) => ({ exitCode: null, output: e.message }));
    if (r.exitCode !== 0) { failedCleanup(id, `rm exit ${r.exitCode}`); continue; }
    delete st[id];
    changed = true;
    cleanupFailed.delete(id);
    log(`certificates: acme.sh state of ${id} removed (${why})`);
  }
  if (changed) await writeCertState(st);
}
function failedCleanup(id, msg) {
  if (cleanupFailed.get(id) !== msg) log(`certificates: acme.sh state of ${id} not removed (${msg}) – tried again later`);
  cleanupFailed.set(id, msg);
}
/** renewal check for the site certificates: acme.sh --cron in each cert home (renews what is due, installs it into
 *  sitecerts/<id>/ with the saved reload command; the nginx watcher picks the new file up) */
async function renewSiteCerts() {
  if (certRunning || renewRunning) return;
  renewRunning = true;
  try {
    await netcupHook(await readDns());
    for (const [id, rec] of Object.entries(await readCertState())) if (rec.prev) await restoreCert(id);
    const st = await readCertState();
    const { sites } = await loadSites(await siteCtx()).catch(() => ({ sites: [] }));
    for (const s of sites) {
      const rec = st[s.id];
      if (s.cert !== 'own' || !rec?.ok || !sameDomains(rec.domains, s.domains)) continue;
      const r = await acmeExec(['--cron', '--cert-home', certHomeOf(s.id)], CERT_JOB_TIMEOUT_MS, 4000).catch((e) => ({ exitCode: null, output: e.message }));
      renewals = recordRenewal(renewals, s.id, r.exitCode, Date.now(), r.output);
      if (r.exitCode === 0) log(`certificates: renewal check for ${s.id} done`);
      else log(`certificates: renewal check for ${s.id} failed (exit ${r.exitCode}) – ${cleanLog(r.output).replace(/\s+/g, ' ').slice(-300)}`);
    }
    renewals = pruneRenewals(renewals, sites.filter((x) => x.cert === 'own').map((x) => x.id));
    await writeRenewals(CONTROL_DIR, renewals).catch((e) => log(`certificates: renewal outcome not saved – ${e.message}`));
  } finally { renewRunning = false; await secureAcme(); }
}
// ── DNS provider for certificates (dns-providers.mjs) ──
const readDns = async () => parseDns(await readRegular(DNS_FILE).catch(() => null));
/** account.conf (acme.sh keeps the access there) is for root alone; acme.sh keeps the mode when it writes the file again */
const secureAcme = () => acmeExec(SECURE_CMD, 20000).catch(() => {});
/** acme.sh picks the wrong domain in a netcup account with several; dns_netcup.sh corrects that. Only while a netcup access is stored */
async function netcupHook(d) {
  if (!d.access.netcup) return true;
  const env = { CORDON_HOOK: await fs.readFile(new URL('./dns_netcup.sh', import.meta.url), 'utf8') };
  const r = await acmeExec(['sh', '-c', HOOK_SCRIPT], 20000, 500, undefined, env).catch((e) => ({ exitCode: null, output: e.message }));
  if (r.exitCode !== 0) log(`certificates: script for netcup not placed (exit ${r.exitCode}) – ${cleanLog(r.output).replace(/\s+/g, ' ').slice(-200)}`);
  return r.exitCode === 0;
}
/** the access of `ids` as the store has it → account.conf, so renewals (also of cert.sh's certificates) use it at once */
async function syncAccount(d, ids) {
  const r = await acmeExec(['sh', '-c', SYNC_SCRIPT], 20000, 500, undefined, syncEnv(d, ids)).catch((e) => ({ exitCode: null, output: e.message }));
  if (r.exitCode === 0 && (!ids.includes('netcup') || await netcupHook(d))) return;
  log(`certificates: access not handed to acme.sh (exit ${r.exitCode}) – ${cleanLog(r.output).replace(/\s+/g, ' ').slice(-200)}`);
  throw pubErr(502, 'The certificate container did not take the settings – nothing changed');
}
/** { <provider>: certificates that renew with it } from acme.sh's own files; null = not known */
async function certUse() {
  const r = await acmeExec(USE_CMD, 20000, 200000).catch(() => null);
  // find reports a certificate without these lines as exit 1; a real failure has no exit code or a higher one
  return r && (r.exitCode === 0 || r.exitCode === 1) && !r.truncated ? parseUse(r.output) : null; // null too when a file could not be read
}
/** store and account.conf together: when acme.sh's side fails, the store goes back to what it was */
async function saveDns(next, ids) {
  const before = await readRegular(DNS_FILE).catch(() => null);
  await writeAtomic(DNS_FILE, formatDns(next), 0o600);
  try { await syncAccount(next, ids); } catch (e) {
    if (before === null) await fs.rm(DNS_FILE, { force: true }); else await writeAtomic(DNS_FILE, before, 0o600);
    throw e;
  }
}
/** the access of a provider that was changed away from goes as soon as no certificate renews with it any more */
async function dropUnusedAccess() {
  const d = await readDns();
  const old = Object.keys(d.access).filter((id) => id !== d.provider);
  const use = old.length && !certRunning && !renewRunning ? await certUse() : null;
  const gone = use ? old.filter((id) => !use[id]) : [];
  if (!gone.length) return;
  await saveDns(gone.reduce(withoutAccess, d), gone);
  log(`certificates: access for ${gone.join(' ')} removed (no certificate uses it)`);
}
const dnsIdle = () => { if (certRunning || renewRunning) throw pubErr(409, 'A certificate job is already running'); };
async function getDns() {
  const d = await readDns();
  return publicDns(d, Object.keys(d.access).length ? await certUse() : null);
}
async function setDns(body, meta) {
  dnsIdle();
  const cur = await readDns();
  const next = nextDns(cur, body);
  await saveDns(next, next.provider === 'desec' ? [] : [next.provider]);
  log(`certificates: DNS provider ${next.provider}${next.provider === 'desec' ? '' : next.alias ? ', forwarding zone' : ', own zone of the domain'}${body.access === undefined ? '' : ', new access'}`, by(meta));
  await dropUnusedAccess().catch((e) => log(`certificates: ${e.message}`));
  return { dns: await getDns() };
}
async function removeDns(id, meta) {
  if (!isProvider(id) || id === 'desec') throw siteErr('provider', 'Unknown DNS provider');
  dnsIdle();
  await saveDns(withoutAccess(await readDns(), id), [id]);
  log(`certificates: access for ${id} removed`, by(meta));
  return { dns: await getDns() };
}
async function readAcme() {
  const raw = await readRegular(ACME_FILE).catch(() => null);
  let j = {};
  try { j = raw ? JSON.parse(raw) : {}; } catch {}
  return {
    email: emailOk(j?.email) ? j.email : null,
    alias: typeof j?.alias === 'string' && normHost(j.alias) === j.alias ? j.alias : null,
    registered: Array.isArray(j?.registered) ? j.registered.filter((x) => typeof x === 'string' && x.length <= 260).slice(0, 20) : [],
  };
}
async function acmeDefaults() {
  const env = envOf(await inspectContainer(ACME));
  const alias = normHost(env.ACME_ALIAS ?? '');
  return { email: emailOk(env.LETSENCRYPT_EMAIL) ? env.LETSENCRYPT_EMAIL : null, alias: alias || null };
}
async function getAcme() {
  const [a, d, dns] = await Promise.all([readAcme(), acmeDefaults(), getDns()]);
  return { email: a.email, alias: a.alias, defaults: d, dns };
}
async function setAcme(body, meta) {
  const a = await readAcme();
  const next = { ...a };
  for (const k of ['email', 'alias']) {
    const v = body[k];
    if (v === undefined) continue;
    if (v === null || v === '') { next[k] = null; continue; }
    if (k === 'email' && !emailOk(v)) throw siteErr('email', 'Invalid e-mail address');
    if (k === 'alias' && normHost(v) !== v) throw siteErr('alias', 'Invalid ACME alias (lowercase host name)');
    next[k] = v;
  }
  const text = JSON.stringify({ email: next.email, alias: next.alias, registered: next.registered }, null, 2) + '\n';
  const cur = await readRegular(ACME_FILE).catch(() => null);
  if (cur !== text) { await writeAtomic(ACME_FILE, text); log('certificate settings changed', by(meta)); }
  return { ...(await getAcme()), changed: cur !== text };
}
// ── Logs (Settings › System › Logs): rotation limits in control/logs.conf, read by nginx/scripts/logs.sh (watch.sh
// runs it every few seconds); "rotate now" and "delete old copies" run that script in the nginx container – fixed
// arguments, no shell input. The monitor checks the same limits (monitor/app/lib/logs.ts).
const LOGS_CONF = path.join(CONTROL_DIR, 'logs.conf');
const LOGS_LIMITS = { maxMB: [5, 1000], keep: [0, 9] };
const LOGS_LINE = /^(rotated|emptied|deleted) [A-Za-z0-9._-]{1,100}$/;
function checkLogPolicy(raw) {
  if (!isObj(raw)) throw siteErr('logs', 'Invalid log settings');
  const out = {};
  for (const [k, [lo, hi]] of Object.entries(LOGS_LIMITS)) {
    const v = raw[k];
    if (!Number.isInteger(v) || v < lo || v > hi) throw siteErr(k, `${k}: ${lo}–${hi}`);
    out[k] = v;
  }
  return out;
}
async function getLogPolicy() {
  const raw = await readRegular(LOGS_CONF).catch(() => null);
  const mb = /^max_mb=(\d{1,4})$/m.exec(raw ?? '')?.[1], keep = /^keep=(\d)$/m.exec(raw ?? '')?.[1];
  const p = { maxMB: mb ? Number(mb) : 50, keep: keep ? Number(keep) : 1 };
  try { return { policy: checkLogPolicy(p), stored: raw !== null }; } catch { return { policy: { maxMB: 50, keep: 1 }, stored: false }; }
}
async function setLogPolicy(raw, meta) {
  const p = checkLogPolicy(raw);
  await writeAtomic(LOGS_CONF, `# Log rotation – written by Cordon (Settings › System › Logs). Changes here are overwritten.\nmax_mb=${p.maxMB}\nkeep=${p.keep}\n`);
  log(`log rotation: ${p.maxMB} MB, ${p.keep} old copies`, by(meta));
  return { policy: p };
}
// ── Local networks (control/local-nets.txt, read by nginx/scripts/local-nets.sh) ──
// No file = never saved: nginx goes by the private networks and LOCAL_NETS. After a change the script runs in the nginx
// container, the result is tested and reloaded; when nginx refuses, the file is put back (watch.sh would apply it too).
const NETS_FILE = path.join(CONTROL_DIR, 'local-nets.txt');
const NETS_RUN = ['sh', '/opt/cordon/local-nets.sh'];
/** which list nginx has in force (appliedState); null when it cannot be asked or runs an older version */
async function netsApplied() {
  const r = await exec(NGINX, ['cat', '/etc/nginx/conf.d/cordon-internal-nets.inc'], 15000, 16000).catch(() => null);
  return r?.exitCode === 0 ? appliedState(r.output) : null;
}
async function getLocalNets() {
  let nets = null, damaged = false;
  try { const t = await readRegular(NETS_FILE); nets = t === null ? null : parseLocalNets(t); } catch (e) { damaged = true; log(`local networks: ${e.message}`); }
  return { saved: nets !== null || damaged, damaged, nets: nets ?? [], leftOut: (await netsApplied())?.leftOut ?? [] };
}
async function setLocalNets(raw, meta) {
  const nets = raw === null ? null : checkLocalNets(raw); // null = back to the default
  const text = nets === null ? null : renderLocalNets(nets);
  const before = await readRegular(NETS_FILE).catch(() => null); // a damaged file is replaced
  const put = async (t) => { if (t === null) await fs.rm(NETS_FILE, { force: true }); else await writeAtomic(NETS_FILE, t); };
  const running = (await containerStatus(NGINX)).running === true;
  // an nginx container from before v1.2.3 would never read the list: saying "saved" would be wrong
  if (running && !(await netsApplied())) throw pubErr(409, 'The proxy runs an older version – finish the update first');
  await put(text);
  if (running) {
    let why = null;
    try {
      const run = await exec(NGINX, NETS_RUN);
      const now = await netsApplied();
      if (run.exitCode !== 0 || (nets === null ? now?.list !== 'default' : now?.list !== 'saved' || now.count !== nets.length)) why = `not taken over (${run.output.slice(-200)})`;
      else {
        const t = await testNginx();
        if (!t.ok) why = `nginx rejected it (${String(t.output ?? '').slice(-300)})`;
        else if (!t.skipped && (await exec(NGINX, ['nginx', '-s', 'reload'])).exitCode !== 0) why = 'nginx did not reload';
      }
    } catch (e) { why = e.message; }
    if (why) {
      await put(before);
      await exec(NGINX, NETS_RUN).catch(() => {});
      await exec(NGINX, ['nginx', '-s', 'reload']).catch(() => {});
      log(`local networks: put back – ${why}`, by(meta));
      throw pubErr(502, 'The local networks could not be applied – nothing changed');
    }
  }
  log(nets === null ? 'local networks: back to the default' : `local networks: ${nets.length} saved`, by(meta));
  return { changed: before !== text, ...(await getLocalNets()) };
}
async function logsRun(what, meta) {
  if (what !== 'rotate' && what !== 'purge') throw pubErr(400, 'Unknown log action');
  const r = await exec(NGINX, ['sh', '/opt/cordon/logs.sh', what], 60000).catch((e) => ({ exitCode: null, output: e.message }));
  if (r.exitCode !== 0) { log(`logs ${what} failed: ${String(r.output).slice(-200)}`, by(meta)); throw pubErr(502, 'Log rotation failed – check the agent log'); }
  const files = r.output.split('\n').map((l) => l.trim()).filter((l) => LOGS_LINE.test(l)).slice(0, 200);
  log(`logs ${what}: ${files.length ? files.join(', ') : 'nothing to do'}`, by(meta));
  return { files };
}
const cleanLog = (s) => String(s ?? '').replace(/\x1b\[[0-9;?]*[A-Za-z]/g, '').replace(/[^\P{Cc}\n\t]|[\p{Cf}\p{Zl}\p{Zp}]/gu, '');
function jobLog(job, text) { job.log = cleanLog(`${job.log}${text}\n`).slice(-4096); }
const publicJob = (j) => ({ id: j.id, site: j.site, domains: j.domains, staging: j.staging, state: j.state, started: j.started, finished: j.finished, by: j.by, error: j.error ?? null, log: j.log });
async function saveJobs() {
  await writeAtomic(CERT_JOBS_FILE, JSON.stringify({ jobs: certJobs.map(publicJob) }, null, 2) + '\n').catch((e) => log(`certificates: job list not saved – ${e.message}`));
}
async function loadJobs() {
  const raw = await readRegular(CERT_JOBS_FILE).catch(() => null);
  let j = null;
  try { j = raw ? JSON.parse(raw) : null; } catch {}
  for (const x of Array.isArray(j?.jobs) ? j.jobs.slice(0, 20) : []) {
    if (!isObj(x) || typeof x.id !== 'string' || !/^[0-9a-f]{16}$/.test(x.id) || typeof x.site !== 'string' || !SITE_ID.test(x.site)) continue;
    const job = { id: x.id, site: x.site, domains: Array.isArray(x.domains) ? x.domains.filter((d) => typeof d === 'string' && normHost(d) === d).slice(0, 10) : [],
      staging: x.staging === true, state: ['ok', 'failed', 'timeout'].includes(x.state) ? x.state : 'failed', started: typeof x.started === 'string' ? x.started.slice(0, 40) : null,
      finished: typeof x.finished === 'string' ? x.finished.slice(0, 40) : null, by: typeof x.by === 'string' ? cleanLog(x.by).slice(0, 200) : null,
      error: x.state === 'running' ? 'Interrupted (agent restarted)' : typeof x.error === 'string' ? cleanLog(x.error).slice(0, 300) : null, log: cleanLog(x.log).slice(-4096) };
    certJobs.push(job);
  }
}
async function startCertJob(body, meta) {
  const id = checkId(body.id);
  if (body.staging !== undefined && typeof body.staging !== 'boolean') throw siteErr('staging', 'Invalid setting');
  const { sites } = await loadSites(await siteCtx());
  const site = sites.find((s) => s.id === id);
  if (!site) throw pubErr(404, 'Unknown site');
  if (site.cert !== 'own') throw pubErr(409, 'The site uses the shared certificate');
  const [a, d, dns] = await Promise.all([readAcme(), acmeDefaults(), readDns()]);
  const acme = { email: a.email ?? d.email, alias: a.alias ?? d.alias, registered: a.registered };
  const plan = planOf(dns, acme);
  if (plan.missing) throw pubErr(409, plan.missing);
  if (certRunning || renewRunning) throw pubErr(409, 'A certificate job is already running');
  const job = { id: crypto.randomBytes(8).toString('hex'), site: id, domains: site.domains, staging: body.staging === true, state: 'running',
    started: new Date().toISOString(), finished: null, by: meta.by || null, error: null, log: '' };
  certRunning = job;
  certJobs.unshift(job);
  certJobs.splice(20);
  await saveJobs();
  log(`certificate job ${job.id} for ${id} started (${job.staging ? 'staging' : 'production'}, ${dns.provider})`, by(meta));
  runCertJob(job, acme, plan).catch((e) => log(`certificates: job ${job.id} – ${e.message}`));
  return { job: publicJob(job) };
}
async function runCertJob(job, acme, plan) {
  const ac = new AbortController();
  const deadline = Date.now() + CERT_JOB_TIMEOUT_MS;
  const timer = setTimeout(() => ac.abort(), CERT_JOB_TIMEOUT_MS);
  const server = job.staging ? 'letsencrypt_test' : 'letsencrypt';
  const dir = `/sitecerts/${job.site}`; // id checked: [a-z][a-z0-9-]
  const home = certHomeOf(job.site); // the site's own acme.sh state (never the default cert home of the main certificate)
  const step = async (label, cmd, mayFail = false, env = undefined) => {
    jobLog(job, `$ ${label}`);
    // each step may use what is left of the job's time; the container-side timeout ends it there
    const r = await acmeExec(cmd, Math.max(1000, deadline - Date.now()), 65536, ac.signal, env);
    jobLog(job, r.output);
    if (r.exitCode !== 0 && dnsRefused(r.output)) throw pubErr(500, 'The DNS provider did not take the record – check the access and that the domain belongs to this account');
    if (r.exitCode !== 0 && !mayFail) throw pubErr(500, `${label} failed (exit ${r.exitCode})`);
    return r;
  };
  try {
    await step('prepare folder', ['mkdir', '-p', dir]);
    // a new order starts clean: whatever an earlier job left in the site's cert home (another domain list, a failed
    // order) must never renew into its folder. Recorded first, so a failure below still leaves a record to clean up.
    // The state of a working certificate is only put aside (see restoreCert).
    await restoreCert(job.site);
    const old = (await readCertState())[job.site];
    await setCertState(job.site, { domains: job.domains, ok: false, ...(old?.ok ? { prev: old.domains } : {}) });
    if (old?.ok) await step('put earlier acme.sh state aside', ['sh', '-c', ASIDE, 'sh', home, PREV_HOME(job.site)]);
    else await step('reset acme.sh state', ['rm', '-rf', '--', home]);
    const reg = `${server} ${acme.email}`;
    if (!acme.registered.includes(reg)) {
      const r = await step('register account', ['--register-account', '-m', acme.email, '--server', server], true);
      if (r.exitCode === 0) {
        await serial(async () => {
          const a = await readAcme();
          await writeAtomic(ACME_FILE, JSON.stringify({ email: a.email, alias: a.alias, registered: [...new Set([...a.registered, reg])].slice(-20) }, null, 2) + '\n');
        }).catch((e) => log(`certificates: account state not saved – ${e.message}`));
      }
    }
    if (!await netcupHook(await readDns())) throw pubErr(500, 'The certificate container did not take the script for netcup');
    await step('issue', ['--issue', '--cert-home', home, '--server', server, '--dns', plan.hook, '--dnssleep', String(plan.wait), ...domainArgs(job.domains, plan.alias), '--force'], false, plan.env);
    await step('install', ['--install-cert', '--cert-home', home, '-d', job.domains[0], '--ecc', '--key-file', `${dir}/privkey.pem`, '--fullchain-file', `${dir}/fullchain.pem`,
      '--reloadcmd', `chown 101:101 ${dir}/privkey.pem ${dir}/fullchain.pem; chmod 600 ${dir}/privkey.pem; chmod 644 ${dir}/fullchain.pem`]);
    clearTimeout(timer);
    await setCertState(job.site, { domains: job.domains, ok: true }); // from now on renewed by renewSiteCerts
    await acmeExec(['rm', '-rf', '--', PREV_HOME(job.site)], 20000).catch(() => {});
    jobLog(job, '$ apply sites');
    try {
      await serial(async () => { const { sites } = await loadSites(await siteCtx()); return applySites(sites, { meta: { by: job.by } }); });
    } catch (e) {
      throw pubErr(500, e.public || e.field ? `Certificate installed, but the sites were not applied: ${e.message}` : 'Certificate installed, but the sites were not applied');
    }
    job.state = 'ok';
    jobLog(job, 'done');
  } catch (e) {
    job.state = ac.signal.aborted ? 'timeout' : 'failed';
    job.error = ac.signal.aborted ? 'Timed out after 10 minutes – the request was stopped' : e.public ? e.message : 'Certificate job failed';
    if (!e.public) log(`certificates: job ${job.id} – ${e.message}`);
    jobLog(job, job.error);
    if (await restoreCert(job.site).catch((x) => log(`certificates: ${x.message}`))) jobLog(job, 'The earlier certificate stays in use and keeps renewing.');
  } finally {
    clearTimeout(timer);
    job.finished = new Date().toISOString();
    if (certRunning === job) certRunning = null;
    await saveJobs();
    // the site may have changed while the job ran (other domains, shared certificate, deleted)
    await serial(cleanupAcme);
    await secureAcme();
    await serial(dropUnusedAccess).catch((e) => log(`certificates: ${e.message}`));
    log(`certificate job ${job.id} for ${job.site}: ${job.state}`, by({ by: job.by }));
  }
}

// ── Stack settings (applied on the host by setup.sh --apply; pending values in agent/stack.env, 0600) ──
const NGINX_ENV_KEYS = { TZ: 'TZ', MODSEC_RULE_ENGINE: 'MODSEC_RULE_ENGINE', BLOCKING_PARANOIA: 'MODSEC_PARANOIA', ANOMALY_INBOUND: 'MODSEC_ANOMALY_INBOUND', ANOMALY_OUTBOUND: 'MODSEC_ANOMALY_OUTBOUND', GEO_FAIL_OPEN: 'GEO_FAIL_OPEN' };
const STACK_ORDER = Object.keys(STACK_KEYS);
const shown = (v) => (typeof v === 'string' && !CTRL.test(v) ? v.slice(0, 1500) : null);
/** values in effect now (docker inspect), only the stack keys; secrets only as { set } */
async function stackCurrent() {
  const [ng, f2b, acme, mon] = await Promise.all([inspectContainer(NGINX), inspectContainer(F2B), inspectContainer(ACME), inspectContainer(MONITOR_CONTAINER)]);
  const cur = Object.fromEntries(STACK_ORDER.map((k) => [k, null]));
  if (ng) {
    const env = envOf(ng);
    for (const [e, k] of Object.entries(NGINX_ENV_KEYS)) if (env[e] !== undefined) cur[k] = shown(env[e]);
    const dns = (Array.isArray(ng.HostConfig?.Dns) ? ng.HostConfig.Dns : []).filter((x) => typeof x === 'string' && x);
    // an nginx container from before v0.19.0 has no such variable: no extra local networks
    cur.LOCAL_NETS = shown(envOf(ng).LOCAL_NETS) ?? '';
    cur.LAN_DNS_1 = shown(dns[0]) ?? null;
    cur.LAN_DNS_2 = shown(dns[1]) ?? null;
    const lan = await lanOf(ng, LAN_NETWORK).catch(() => null);
    if (lan) Object.assign(cur, { CORDON_IP: shown(lan.ip), LAN_SUBNET: shown(lan.subnet), LAN_GATEWAY: shown(lan.gateway), LAN_PARENT: shown(lan.parent) });
  }
  if (f2b) cur.F2B_IGNORE_IP = shown(envOf(f2b).F2B_IGNORE_IP);
  if (mon) {
    const env = envOf(mon);
    cur.MONITOR_HOSTNAME = shown(env.MONITOR_HOSTNAME) ?? '';
    if (HOSTED) for (const k of ['MONITOR_BIND', 'MONITOR_PORT', 'MONITOR_HTTPS_PORT']) cur[k] = shown(env[k]);
    const lan = await lanOf(mon, MONITOR_LAN_NETWORK).catch(() => null);
    if (lan) Object.assign(cur, { MONITOR_IP: shown(lan.ip), MONITOR_SUBNET: shown(lan.subnet), MONITOR_GATEWAY: shown(lan.gateway), MONITOR_PARENT: shown(lan.parent) });
  }
  cur.DESEC_TOKEN = { set: !!envOf(acme).DEDYN_TOKEN };
  cur.COMPOSE_PROFILES = (await login.exists()) ? 'login' : '';
  return cur;
}
async function readPending() {
  const raw = await readRegular(STACK_FILE).catch((e) => { throw e.status === 409 ? pubErr(409, 'stack.env is not a regular file') : e; });
  const out = {};
  for (const line of (raw ?? '').split('\n')) {
    if (!line || line.startsWith('#')) continue;
    const m = /^([A-Z0-9_]{1,40})=(.*)$/.exec(line);
    if (m && checkStackValue(m[1], m[2])) out[m[1]] = m[2];
    else log(`stack: invalid line in stack.env ignored (${(m?.[1] ?? '?').replace(/[^A-Z0-9_]/g, '')})`);
  }
  return out;
}
const masked = (vals) => Object.fromEntries(Object.entries(vals).map(([k, v]) => [k, STACK_KEYS[k]?.secret ? { set: true } : v]));
const stackText = (vals) => `# Pending stack settings – written by Cordon, applied on the host with: sudo ./setup.sh --apply\n${STACK_ORDER.filter((k) => Object.hasOwn(vals, k)).map((k) => `${k}=${vals[k]}\n`).join('')}`;
/** the dashboard sits on nginx's macvlan network (one network per parent interface): its interface, subnet and gateway
 *  follow the edge's – setup.sh --apply refuses differing values, so the agent does too */
const SHARED_FOLLOW = ['PARENT', 'SUBNET', 'GATEWAY'];
async function sharedNetwork() {
  if (MONITOR_LAN_NETWORK === LAN_NETWORK) return true;
  const mon = await inspectContainer(MONITOR_CONTAINER);
  return isObj(mon?.NetworkSettings?.Networks) && Object.hasOwn(mon.NetworkSettings.Networks, LAN_NETWORK);
}
async function getStack() {
  return { current: await stackCurrent(), pending: masked(await readPending()), sharedNetwork: await sharedNetwork(), hosted: HOSTED };
}
async function setStack(values, meta, { switchLogin = false } = {}) {
  if (!isObj(values)) throw siteErr('stack', 'Values missing');
  // has rules of its own (mail, login address, sites that need it): POST /login/on
  if (Object.hasOwn(values, 'COMPOSE_PROFILES') && !switchLogin) throw siteErr('COMPOSE_PROFILES', 'The sign-in service is switched on its own page');
  const pending = await readPending();
  const drop = [], upd = {};
  for (const [k, v] of Object.entries(values)) {
    if (!Object.hasOwn(STACK_KEYS, k)) throw siteErr(k, 'Unknown setting');
    if (v !== null && !stackKeyFits(k, HOSTED)) throw siteErr(k, 'This setting does not exist in this kind of installation');
    if (v === null) drop.push(k); else upd[k] = v;
  }
  const next = { ...pending };
  for (const k of drop) delete next[k];
  const cur = await stackCurrent();
  const base = Object.fromEntries(Object.entries({ ...cur, ...next }).filter(([, v]) => typeof v === 'string'));
  if (Object.keys(upd).length) Object.assign(next, checkStack(upd, base, { sites: await sitesLenient(await siteCtx()) }));
  // removing a pending value changes the merged set too (e.g. a pending CORDON_IP no longer inside the subnet)
  else if (drop.some((k) => Object.hasOwn(pending, k))) checkStackMerged(base);
  // shared macvlan network: the dashboard's interface, subnet and gateway follow the edge (setup.sh --apply refuses
  // anything else)
  if (Object.keys(upd).some((k) => SHARED_FOLLOW.some((p) => k === `MONITOR_${p}`)) && (await sharedNetwork())) {
    const merged = { ...base, ...next };
    for (const p of SHARED_FOLLOW) {
      const k = `MONITOR_${p}`;
      if (Object.hasOwn(upd, k) && upd[k] !== merged[`LAN_${p}`]) throw siteErr(k, 'Shared network: the dashboard follows the edge value');
    }
  }
  const before = await readRegular(STACK_FILE).catch(() => null);
  const text = Object.keys(next).length ? stackText(next) : null;
  if (before === text) return { changed: false, pending: masked(next) };
  if (text === null) await fs.rm(STACK_FILE, { force: true }); else await writeAtomic(STACK_FILE, text, 0o600);
  log(`stack settings pending: ${Object.keys(next).join(' ') || '(none)'}`, by(meta)); // keys only, never values
  return { changed: true, pending: masked(next) };
}
// ── Secrets for the encrypted settings file (Settings › Backup) ──
// The dashboard never sees them otherwise. Root releases them on the server (cordon.sh secrets) for 15 minutes and one
// reading, so a dashboard that somebody has taken over cannot fetch them by itself.
const RELEASE_FILE = path.join(AGENT_DIR, 'secrets-open');
const RELEASE_MS = 15 * 60000;
/** passkeys: [person, passkey] of the admins as root saw and confirmed them, and per person one entry ".…" that stands for
 *  the password; the dashboard compares them with its own */
async function release() {
  const m = /^(\d{10})(?:\n((?:\d{1,12} (?:\.[0-9a-f]{16}|[A-Za-z0-9_-]{1,1400})\n)*))?$/.exec(await readRegular(RELEASE_FILE).catch(() => null) ?? '');
  const left = m ? Number(m[1]) * 1000 - Date.now() : 0;
  if (!(left > 0 && left <= RELEASE_MS + 5000)) return { until: null };
  return { until: new Date(Number(m[1]) * 1000).toISOString(), passkeys: (m[2] ?? '').split('\n').filter(Boolean).map((l) => l.split(' ')).map(([u, k]) => [Number(u), k]) };
}
async function readSecrets(meta) {
  if (!(await release()).until) throw pubErr(403, 'Not released on the server');
  const [dns, acme, pending, sites] = [await readDns(), envOf(await inspectContainer(ACME)), await readPending(), await sitesLenient(await siteCtx())];
  const ingest = {};
  for (const s of sites) {
    if (!s.ingest) continue;
    const token = (await readRegular(path.join(INGEST_DIR, s.id, TOKEN_FILE)).catch(() => null))?.trim();
    if (!token) continue;
    const files = {};
    for (const [k, n] of Object.entries(INGEST_FILES)) { const v = await readRegular(path.join(INGEST_DIR, s.id, n)).catch(() => null); if (v) files[k] = v; }
    ingest[s.id] = { token, files };
  }
  await fs.rm(RELEASE_FILE, { force: true });
  log('secrets read for an encrypted export', by(meta)); // never which values
  return { dns: { provider: dns.provider, access: dns.access[dns.provider] ?? null }, desecToken: pending.DESEC_TOKEN || acme.DEDYN_TOKEN || null, ingest };
}
async function discardStack(meta) {
  const had = (await lstatOrNull(STACK_FILE)) !== null;
  await fs.rm(STACK_FILE, { force: true });
  if (had) log('stack settings discarded', by(meta));
  return { changed: had };
}

// ── Sign-in in front of apps (login.mjs): the optional service "login", switched like the other stack settings ──
const login = createLogin({
  stateFile: path.join(AGENT_DIR, 'login.json'), dir: LOGIN_DIR, container: LOGIN, nginx: NGINX, docker, exec, readRegular, writeAtomic, log,
  // only "no such container" means that it is off: with any other error nothing is decided on a guess
  inspect: (name) => docker('GET', `/containers/${name}/json`, undefined, { timeout: 10000 }).catch((e) => { if (e.status === 404) return null; throw loginErr(502, 'docker', 'Docker not reachable'); }),
  sites: siteList,
  wanted: async () => { const p = await readPending(); return Object.hasOwn(p, 'COMPOSE_PROFILES') ? p.COMPOSE_PROFILES === 'login' : null; },
  setWanted: (on, meta) => setStack({ COMPOSE_PROFILES: on === null ? null : on ? 'login' : '' }, meta, { switchLogin: true }),
});
let loginHealthy = null; // its answer in the last minute; null = off or not known
/** may the sites change like this? Docker is only asked when a sign-in is involved at all */
async function loginGuard(before, after) {
  if (![...before, ...after].some((s) => s?.kind === 'login' || s?.login)) return;
  checkLoginSites(before, after, { on: await login.active() });
}
/** after a change of the sites: addresses and host names of the people follow. The site is saved either way – what fails here is
 *  shown on the page of the service and tried again every minute */
const loginFollow = (sites) => login.sync(sites).catch(() => {});

// ── Device certificates for the dashboard's own address (devices.mjs) ──
const devices = createDevices({ dir: AGENT_DIR, controlDir: CONTROL_DIR, readRegular, writeAtomic });
/** nginx follows the list only while the address asks for certificates */
async function devicesFollow(meta) {
  const list = await readSitesRaw();
  if (!list?.some((s) => s?.kind === 'dashboard' && s.deviceCert === true && s.enabled === true)) return;
  await applySites(checkList(list, await siteCtx()), { meta });
}
async function addDevice(b, meta) {
  const r = await devices.add({ name: b.name, by: meta.by });
  try { await devicesFollow(meta); } catch (e) { await devices.remove(r.device.serial); throw e; }
  log(`device certificate created for "${r.device.name}"`, by(meta));
  return r;
}
/** off the list first: if nginx cannot be told now, the sync of the sites does it within a minute – also after a refusal,
 *  which otherwise waits for a change: until it worked the device still gets in */
async function removeDevice(b, meta) {
  const d = await devices.remove(b.serial);
  if (!d) throw pubErr(404, 'Unknown device');
  log(`device certificate of "${d.name}" removed`, by(meta));
  try { await devicesFollow(meta); } catch (e) { sitesFailedHash = null; throw e; }
  return { removed: d.name };
}

// ── HTTP ──────────────────────────────────────────────────────
function authorized(req) {
  const h = req.headers.authorization || '';
  const got = Buffer.from(h.startsWith('Bearer ') ? h.slice(7) : '');
  const want = Buffer.from(TOKEN);
  return got.length === want.length && crypto.timingSafeEqual(got, want);
}
async function readBody(req, max = 16384) {
  const chunks = []; let size = 0;
  for await (const c of req) { size += c.length; if (size > max) throw Object.assign(new Error('body too large'), { status: 413 }); chunks.push(c); }
  if (!size) return {};
  try { return JSON.parse(Buffer.concat(chunks).toString('utf8')); } catch { throw Object.assign(new Error('invalid JSON'), { status: 400 }); }
}
function send(res, status, obj) {
  const b = Buffer.from(JSON.stringify(obj));
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Content-Length': b.length, 'Cache-Control': 'no-store' });
  res.end(b);
}

// installed software of the apps behind the sites and of the dashboard itself (software.mjs), read only, cached
const software = cached(async () => {
  await readSitesRaw(); // unreadable: an error, not "no sites" (sitesLenient would swallow it)
  return softwareReport({ docker, sites: await sitesLenient(await siteCtx()), nginx: NGINX, self: MONITOR_CONTAINER });
});

// the pages and API paths of those apps (routes.mjs): the dashboard checks new ban paths against them. Kept only for a
// minute, so an app update counts soon
const appRoutes = cached(async () => {
  await readSitesRaw();
  return softwareReport({ docker, sites: await sitesLenient(await siteCtx()), nginx: NGINX, self: null, ms: 15_000, read: readRoutes, none: noRoutes });
}, 60_000);

/** 422 with a short code for a file that cannot be used: the dashboard has the text for it */
function readUpload(b) {
  try { return parseUpload(b.files); } catch (e) {
    if (String(e?.message).startsWith('lockfile: ')) throw Object.assign(new Error(e.code), { status: 422, public: true });
    throw e;
  }
}

const SITE_ROUTES = {
  'GET /software': () => software(),
  // reads a lockfile uploaded for a site; keeps nothing (the dashboard stores names and versions)
  'POST /software/lock': (b) => readUpload(b),
  'GET /routes': () => appRoutes(),
  'GET /sites': () => sitesReport(),
  'POST /sites/save': (b, m) => serial(() => saveSite(b.site, b.isNew, m)),
  'POST /sites/delete': (b, m) => serial(() => deleteSite(b.id, m)),
  'POST /sites/cert': (b, m) => startCertJob(b, m),
  'GET /sites/cert-jobs': async () => ({ running: !!certRunning, jobs: certJobs.map(publicJob) }),
  'POST /sites/ingest-files': (b, m) => serial(() => setIngestFiles(b, m)),
  'POST /sites/ingest-token': (b, m) => serial(() => setIngestToken(b, m)),
  'POST /sites/ingest-adopt': (b, m) => serial(() => adoptIngest(b, m)),
  'GET /acme': () => getAcme(),
  'POST /acme': (b, m) => serial(() => setAcme(b, m)),
  'POST /acme/dns': (b, m) => serial(() => setDns(b, m)),
  'GET /secrets': release,
  'POST /secrets/read': (b, m) => serial(() => readSecrets(m)),
  'POST /acme/dns/remove': (b, m) => serial(() => removeDns(b.provider, m)),
  'GET /stack': () => getStack(),
  'POST /stack': (b, m) => serial(() => setStack(b.values, m)),
  'POST /stack/discard': (b, m) => serial(() => discardStack(m)),
  'GET /logs': () => getLogPolicy(),
  'POST /logs/policy': (b, m) => serial(() => setLogPolicy(b.policy, m)),
  'GET /local-nets': () => getLocalNets(),
  'POST /local-nets': (b, m) => serial(() => { if (b.reset !== true && !Array.isArray(b.nets)) throw siteErr('nets', 'Networks are not a list'); return setLocalNets(b.reset === true ? null : b.nets, m); }),
  'POST /logs/rotate': (b, m) => serial(() => logsRun('rotate', m)),
  'POST /logs/purge': (b, m) => serial(() => logsRun('purge', m)),
  'GET /devices': async () => ({ devices: await devices.list() }),
  'POST /devices/add': (b, m) => serial(() => addDevice(b, m)),
  'POST /devices/remove': (b, m) => serial(() => removeDevice(b, m)),
  'GET /login': () => login.view(),
  'POST /login/on': (b, m) => serial(() => login.setOn(b.on, m)),
  'POST /login/settings': (b, m) => serial(() => login.setSettings(b, m)),
  'POST /login/mail': (b, m) => serial(() => login.setMail(b.smtp, m)),
  'POST /login/person': (b, m) => serial(() => login.savePerson(b, m)),
  'POST /login/person/delete': (b, m) => serial(() => login.deletePerson(b.id, m)),
  'POST /login/person/reset': (b, m) => serial(() => login.resetPerson(b.id, m)),
};

const server = http.createServer(async (req, res) => {
  let url;
  try { url = new URL(req.url, 'http://x'); } catch { return send(res, 400, { error: 'bad request' }); }
  if (req.method === 'GET' && url.pathname === '/health') return send(res, 200, { ok: true });
  if (!authorized(req)) return send(res, 401, { error: 'not authorized' });
  try {
    // larger bodies: the allowlist (up to 100 entries with notes), ingest PEM files (4 × 64 KB), one site, the user-agent
    // rules (up to 200 with notes)
    const LIMITS = { '/allowlist': 262144, '/sites/ingest-files': 262144, '/sites/save': 65536, '/ua-rules': 131072, '/ban-paths': 262144, '/detect': 65536, '/front': 65536, '/front/ranges': 65536, '/local-nets': 65536, '/software/lock': 20 * 1024 * 1024 };
    const body = req.method === 'POST' ? await readBody(req, LIMITS[url.pathname] ?? 16384) : {};
    const src = body.meta && typeof body.meta === 'object' ? body.meta : body;
    // free text from the dashboard: control and format characters become spaces, so it cannot start a fake line in
    // the agent log (it is written there and into state.json)
    const text = (v, max) => (typeof v === 'string' ? v.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, ' ').slice(0, max) : null);
    const meta = { by: text(src.by, 200), reason: text(src.reason, 500) };

    if (req.method === 'GET' && url.pathname === '/status') {
      const [containers, self, state, signIn] = await Promise.all([Promise.all(CONTAINERS.map(containerStatus)), Promise.all(SELF.map(containerStatus)), readState(), containerStatus(LOGIN)]);
      // its image has no health check that works with a socket: the answer of the last minute stands in for it
      if (signIn.exists) containers.push({ ...signIn, health: signIn.running && loginHealthy !== null ? (loginHealthy ? 'healthy' : 'unhealthy') : null });
      return send(res, 200, { containers, self, state });
    }
    if (req.method === 'GET' && url.pathname === '/update/status') return send(res, 200, await updateStatus());
    if (req.method === 'POST' && url.pathname === '/update/check') return send(res, 202, { ok: true, job: await startUpdate('check', null, meta) });
    if (req.method === 'POST' && url.pathname === '/update/pull') return send(res, 202, { ok: true, job: await startUpdate('pull', null, meta) });
    if (req.method === 'POST' && url.pathname === '/update/install') return send(res, 202, { ok: true, job: await startUpdate('install', body.tag, meta) });
    if (req.method === 'POST' && url.pathname === '/update/waf-auto') { await serial(() => saveWafConf(body, meta)); return send(res, 200, { ok: true }); }
    if (req.method === 'POST' && url.pathname === '/update/auto-check') { await serial(() => saveAutoCheck(body, meta)); return send(res, 200, { ok: true }); }
    if (req.method === 'GET' && url.pathname === '/backup') return send(res, 200, await backupStatus());
    if (req.method === 'POST' && url.pathname === '/backup/setup') return send(res, 200, { ok: true, ...(await serial(() => setupBackup(body, meta))) });
    if (req.method === 'POST' && url.pathname === '/backup/discard') { await serial(() => discardBackup(meta)); return send(res, 200, { ok: true }); }
    if (req.method === 'POST' && url.pathname === '/backup/target') { await serial(() => setBackupTarget(body, meta)); return send(res, 200, { ok: true }); }
    if (req.method === 'POST' && url.pathname === '/backup/run') return send(res, 202, { ok: true, job: await startBackup(meta) });
    const selfRestart = url.pathname.match(/^\/self\/([a-z0-9_.-]+)\/restart$/);
    if (req.method === 'POST' && selfRestart) {
      const name = selfRestart[1];
      if (!SELF.includes(name)) return send(res, 403, { error: 'container not allowed' });
      // not while deploy.sh runs: it recreates these two itself, a restart in between could make it roll back
      // (a backup reads from the dashboard: it is not interrupted either)
      if ((await updateSerial(reconcileUpdate)).running) return send(res, 409, { error: 'an update is running – restart after it has finished' });
      // the restart runs in its own short-lived container: Docker's restart (stop + start) belongs to the connection
      // that asked for it, and this agent – the asker – is stopped by it (or killed while the dashboard restarts)
      await startRestarter(name);
      log(`restart ${name} (scheduled)`, by(meta), meta.reason ? `– ${meta.reason}` : '');
      return send(res, 202, { ok: true, scheduled: true });
    }
    // while deploy.sh runs it recreates and health-checks the stack itself: no container actions or mode changes in between
    if (req.method === 'POST' && (/^\/containers\/[a-z0-9_.-]+\/(start|stop|restart)$/.test(url.pathname) || url.pathname === '/mode')
      && await replacing(url.pathname === '/mode' && body.mode !== 'off')) return send(res, 409, { error: 'an update is running – try again after it has finished' });
    const m = url.pathname.match(/^\/containers\/([a-z0-9_.-]+)\/(start|stop|restart)$/);
    if (req.method === 'POST' && m) {
      const [, name, action] = m;
      if (!CONTAINERS.includes(name) && !(name === LOGIN && await login.exists())) return send(res, 403, { error: 'container not allowed' });
      await docker('POST', `/containers/${name}/${action}${action === 'start' ? '' : '?t=10'}`).catch((e) => { if (e.status !== 304) throw e; });
      // nginx started by hand after mode "off": the state must not say "off" any more (deploy.sh relies on it)
      if (name === NGINX && action !== 'stop') {
        await serial(async () => {
          const st = await readState();
          if (st.mode === 'off') {
            const mode = modeOf(await readRegular(MODE_FILE).catch(() => null));
            await writeAtomic(STATE_FILE, JSON.stringify({ mode, since: new Date().toISOString(), by: meta.by || null, reason: `${NGINX} started by hand` }, null, 2));
          }
        });
      }
      log(`${action} ${name}`, by(meta), meta.reason ? `– ${meta.reason}` : '');
      return send(res, 200, { ok: true, container: await containerStatus(name) });
    }
    if (req.method === 'POST' && url.pathname === '/nginx/test') {
      const r = await exec(NGINX, ['nginx', '-t']);
      return send(res, 200, { ok: r.exitCode === 0, ...r });
    }
    if (req.method === 'POST' && url.pathname === '/nginx/reload') {
      const t = await exec(NGINX, ['nginx', '-t', '-q']);
      if (t.exitCode !== 0) return send(res, 409, { ok: false, error: 'configuration invalid – not reloaded', output: t.output });
      const r = await exec(NGINX, ['nginx', '-s', 'reload']);
      log('nginx reload', by(meta));
      return send(res, 200, { ok: r.exitCode === 0, ...r });
    }
    if (req.method === 'POST' && url.pathname === '/cert/renew') {
      // a due renewal waits for the DNS provider first (dns-providers.mjs) – same limit as a certificate job
      await netcupHook(await readDns());
      const r = await acmeExec(['--cron'], CERT_JOB_TIMEOUT_MS);
      log('certificate checked', by(meta));
      // the site certificates have their own cert homes (not covered by the plain --cron above)
      renewSiteCerts().catch((e) => log(`certificates: renewal check – ${e.message}`));
      return send(res, 200, { ok: r.exitCode === 0, ...r });
    }
    if (req.method === 'POST' && url.pathname === '/mode') {
      return send(res, 200, { ok: true, ...(await serial(() => setMode(body.mode, meta))) });
    }
    if (req.method === 'POST' && url.pathname === '/threat/apply') {
      return send(res, 200, { ok: true, ...(await serial(() => applyThreat(body.sha256, meta))) });
    }
    if (req.method === 'POST' && url.pathname === '/f2b/policy') {
      return send(res, 200, { ok: true, ...(await serial(() => setPolicy(body.policy, meta))) });
    }
    if (req.method === 'POST' && url.pathname === '/geo/policy') {
      return send(res, 200, { ok: true, ...(await serial(() => setGeo(body.policy, meta))) });
    }
    if (url.pathname === '/allowlist' && (req.method === 'GET' || req.method === 'POST')) {
      // own error handling: validation → 422 with the reason, everything else → neutral message (no paths)
      try {
        if (req.method === 'GET') return send(res, 200, { entries: await serial(getAllowlist) });
        const r = await serial(() => applyAllowlist(body.entries, meta));
        return send(res, 200, { ok: true, ...r });
      } catch (e) {
        if (e.allowlist) { log(`allowlist: ${e.message}`, by(meta)); return send(res, e.status, { error: e.message }); }
        log('allowlist error:', e.message);
        return send(res, 500, { error: req.method === 'GET' ? 'Allowlist could not be read' : 'Configuration test failed, nothing changed' });
      }
    }
    if (url.pathname === '/ua-rules' && (req.method === 'GET' || req.method === 'POST')) {
      // own error handling: rule violations → 422 with the reason, known conditions → their message, the rest neutral
      try {
        if (req.method === 'GET') return send(res, 200, await serial(getUaRules));
        const set = await serial(() => applyUaRules({ blockEmpty: body.blockEmpty, rules: body.rules }, meta));
        return send(res, 200, { ok: true, ...set });
      } catch (e) {
        if (e.uaRules) { log(`user-agent rules: ${e.message}`, by(meta)); return send(res, e.status, { error: e.message }); }
        log('user-agent rules error:', e.message);
        return send(res, 500, { error: req.method === 'GET' ? 'User-agent rules could not be read' : 'Not applied – check the agent log' });
      }
    }
    if (url.pathname === '/ban-paths' && (req.method === 'GET' || req.method === 'POST')) {
      try {
        if (req.method === 'GET') return send(res, 200, await serial(getBanPaths));
        const set = await serial(() => applyBanPaths({ rules: body.rules }, meta));
        return send(res, 200, { ok: true, ...set });
      } catch (e) {
        if (e.banPaths) { log(`ban paths: ${e.message}`, by(meta)); return send(res, e.status, { error: e.message }); }
        log('ban paths error:', e.message);
        return send(res, 500, { error: req.method === 'GET' ? 'Ban paths could not be read' : 'Not applied – check the agent log' });
      }
    }
    if (url.pathname === '/detect' && (req.method === 'GET' || req.method === 'POST')) {
      try {
        if (req.method === 'GET') return send(res, 200, await serial(detectView));
        return send(res, 200, { ok: true, ...(await serial(() => applyDetect(body, meta))) });
      } catch (e) {
        // a site or Docker condition (`public`) has a message for the dashboard as well
        if (e.detect || e.public) { log(`detection: ${e.message}`, by(meta)); return send(res, e.status, { error: e.message }); }
        log('detection error:', e.message);
        return send(res, 500, { error: req.method === 'GET' ? 'Detection settings could not be read' : 'Not applied – check the agent log' });
      }
    }
    if ((url.pathname === '/protect' && (req.method === 'GET' || req.method === 'POST')) || (url.pathname === '/protect/attack' && req.method === 'POST')) {
      try {
        if (req.method === 'GET') return send(res, 200, await serial(protectView));
        return send(res, 200, { ok: true, ...(await serial(() => (url.pathname === '/protect' ? saveProtect(body, meta) : switchAttack(body, meta)))) });
      } catch (e) {
        if (e.protect || e.public) { log(`attack protection: ${e.message}`, by(meta)); return send(res, e.status, { error: e.message }); }
        log('attack protection error:', e.message);
        return send(res, 500, { error: req.method === 'GET' ? 'Attack protection could not be read' : 'Not applied – check the agent log' });
      }
    }
    if ((url.pathname === '/front' && (req.method === 'GET' || req.method === 'POST')) || (url.pathname === '/front/ranges' && req.method === 'POST')) {
      try {
        if (req.method === 'GET') return send(res, 200, await serial(frontView));
        return send(res, 200, { ok: true, ...(await serial(() => (url.pathname === '/front' ? saveFront(body, meta) : saveRanges(body, meta)))) });
      } catch (e) {
        if (e.front || e.public) { log(`protection service in front: ${e.message}${e.detail ? ` (${e.detail})` : ''}`, by(meta)); return send(res, e.status, { error: e.message }); }
        log('protection service in front, error:', e.message);
        return send(res, 500, { error: req.method === 'GET' ? 'The setting could not be read' : 'Not applied – check the agent log' });
      }
    }
    if (req.method === 'GET' && url.pathname === '/botcheck') return send(res, 200, await botState());
    if (req.method === 'POST' && url.pathname === '/botcheck/reset') {
      try {
        await serial(writeBotKey);
        log('bot check: signing key replaced – all visitors are checked again', by(meta));
        return send(res, 200, { ok: true });
      } catch (e) {
        log('bot check: key could not be written –', e.message);
        return send(res, 500, { error: 'Not applied – check the agent log' });
      }
    }
    if (Object.hasOwn(SITE_ROUTES, `${req.method} ${url.pathname}`)) {
      // own error handling: rule violations → 400 with the field, known conditions → their message, the rest neutral
      try {
        return send(res, 200, { ok: true, ...(await SITE_ROUTES[`${req.method} ${url.pathname}`](body, meta)) });
      } catch (e) {
        if (e.field) { log(`${url.pathname}: ${e.field} – ${e.message}`, by(meta)); return send(res, 400, { error: e.message, field: e.field, ...(e.site ? { site: e.site } : {}) }); }
        if (e.public) { log(`${url.pathname}: ${e.message}`, by(meta)); return send(res, e.status, { error: e.message, ...(e.login ? { code: e.code } : {}) }); }
        log(`${url.pathname} error:`, e.message);
        return send(res, 500, { error: req.method === 'GET' ? 'Could not be read – check the agent log' : 'Not applied – check the agent log' });
      }
    }
    if (req.method === 'POST' && url.pathname === '/ban') {
      const ip = checkIp(body.ip);
      const r = await serial(() => ban(ip));
      log(`ban ${ip}`, by(meta));
      return send(res, 200, { ok: true, ...r });
    }
    if (req.method === 'POST' && url.pathname === '/unban') {
      const ip = checkIp(body.ip);
      const r = await serial(() => unban(ip));
      log(`unban ${ip}`, by(meta));
      return send(res, 200, { ok: true, ...r });
    }
    return send(res, 404, { error: 'unknown' });
  } catch (e) {
    log('error:', e.message);
    return send(res, e.status && e.status < 600 ? e.status : 500, { error: e.message });
  }
});
server.listen(PORT, () => log(`ready on port ${PORT} – allowed: ${CONTAINERS.join(', ')}`));
// node as PID 1 ignores SIGTERM: without this every stop of the agent waits the full timeout and ends with SIGKILL
for (const sig of ['SIGTERM', 'SIGINT']) process.on(sig, () => { log(`${sig} – exiting`); server.close(); process.exit(0); });
// load figures for /status: first sample right away, then every STATS_TICK_MS (never blocks a request)
sampleLoad();
setInterval(() => { sampleLoad().catch(() => {}); }, STATS_TICK_MS).unref();
// update jobs: finish a job that ended while nobody looked, and the daily version check (first one a minute after start)
const updateTickSafe = () => updateTick().catch((e) => log('update check failed:', e.message));
setTimeout(updateTickSafe, Math.min(60000, UPDATE_CHECK_MS)).unref();
setInterval(updateTickSafe, Math.min(1800000, UPDATE_CHECK_MS)).unref();
const backupTickSafe = () => backupTick().catch((e) => log('backup not started:', e.message));
setTimeout(backupTickSafe, Math.min(240000, BACKUP_TICK_MS)).unref();
setInterval(backupTickSafe, BACKUP_TICK_MS).unref();
// one look at a time: a second one that waits for a slow start would start the same update again
let wafLooking = false;
const wafTickSafe = () => {
  if (wafLooking) return;
  wafLooking = true;
  wafTick().catch((e) => log('nightly firewall update not started:', e.message)).finally(() => { wafLooking = false; });
};
setTimeout(wafTickSafe, Math.min(300000, WAF_TICK_MS)).unref();
setInterval(wafTickSafe, WAF_TICK_MS).unref();
// a job that was running when this agent (re)started – e.g. deploy.sh replaced the agent itself – is watched again
readJson(UPDATE_JOB).then((j) => { if (j) watchUpdate(); }).catch(() => {});
// allowlist expiry: once right after start (entries may have expired while the agent was down), then every minute
const syncTick = () => serial(syncAllowlist).catch((e) => syncFailed(e.message));
syncTick();
setInterval(syncTick, ALLOW_TICK_MS).unref();
// bot check key and user-agent rules: once after start
serial(ensureBotKey).catch((e) => log('bot check: key could not be created –', e.message));
serial(syncUaRules).catch((e) => log('user-agent rules: sync failed –', e.message));
serial(syncBanPaths).catch((e) => log('ban paths: sync failed –', e.message));
// ban rules: once after start; while Fail2Ban is not running, again every minute
const policyTick = () => serial(syncPolicy).then((done) => { if (!done) setTimeout(policyTick, 60000).unref(); })
  .catch((e) => log('ban policy: sync failed –', e.message));
policyTick();
// sites: once shortly after start (a seeded sites.json is picked up), then every minute
const sitesTick = () => serial(syncSites).catch(sitesSyncFailed).then(() => serial(syncDetect)).catch(detectSyncFailed);
await loadJobs();
if (certJobs.some((j) => j.error === 'Interrupted (agent restarted)')) await saveJobs();
serial(syncDetect).catch(detectSyncFailed);
protectTick();
setInterval(protectTick, SITES_TICK_MS).unref();
setTimeout(sitesTick, Math.min(3000, SITES_TICK_MS)).unref();
setInterval(sitesTick, SITES_TICK_MS).unref();
// app sign-in: a password somebody set through the service is taken over within seconds, everything else every minute
const LOGIN_WATCH_MS = Math.min(10000, Math.max(200, Number(process.env.LOGIN_WATCH_MS) || 3000));
const loginTick = async () => {
  await serial(() => login.sync()).catch(() => {}); // logged there, once per reason
  loginHealthy = (await login.exists().catch(() => false)) ? await login.health(20000) : null;
};
setTimeout(loginTick, Math.min(5000, SITES_TICK_MS)).unref();
setInterval(loginTick, SITES_TICK_MS).unref();
setInterval(async () => { if (await login.touched()) await serial(() => login.sync()).catch(() => {}); }, LOGIN_WATCH_MS).unref();
// site certificates: renewal check 10 minutes after start, then every 12 hours (acme.sh renews ~30 days before expiry)
const renewTick = () => renewSiteCerts().then(() => serial(dropUnusedAccess)).catch((e) => log(`certificates: renewal check – ${e.message}`));
setTimeout(renewTick, Math.min(600000, CERT_RENEW_MS)).unref();
setInterval(renewTick, CERT_RENEW_MS).unref();
setTimeout(secureAcme, 5000).unref(); // account.conf of an installation from before v1.2.3
// target health: every minute one probe per enabled site from inside the nginx container (health.mjs), at most 5 at a time;
// the result goes to control/health.json for the dashboard. A run that is still going when the next tick fires is skipped.
// With the edge stopped (mode "off") nothing can be probed: every site is written as unknown. The state lives in memory –
// after an agent restart a target needs its failed probes in a row again before it counts as down.
const HEALTH_TICK_MS = Math.max(1000, Number(process.env.HEALTH_TICK_MS) || 60000);
const HEALTH_PARALLEL = 5;
let healthMap = {};
let healthRunning = false;
async function healthRun() {
  const sites = (await sitesLenient(await siteCtx())).filter((x) => x.enabled);
  const now = Date.now();
  const probe = (await readState()).mode !== 'off' && (await containerStatus(NGINX)).running === true;
  const next = {};
  const todo = [...sites];
  await Promise.all(Array.from({ length: Math.min(HEALTH_PARALLEL, todo.length) }, async () => {
    for (let site; (site = todo.shift());) {
      const prev = healthMap[site.id];
      if (!probe) { next[site.id] = unknownHealth(prev, now); continue; }
      const t0 = Date.now();
      if (site.kind === 'login') { // no target of its own: the sign-in service answers through its socket
        const up = (await login.exists().catch(() => false)) ? await login.health(20000) : null;
        next[site.id] = up === null ? unknownHealth(prev, now) : nextHealth(prev, { up, status: up ? 200 : null, ms: Date.now() - t0 }, Date.now());
        continue;
      }
      try {
        const r = await exec(NGINX, probeArgs(site), PROBE_EXEC_MS, 2000, undefined, PROBE_MAX_BYTES);
        next[site.id] = nextHealth(prev, parseProbe(r.exitCode, r.output, Date.now() - t0), Date.now());
      } catch (e) {
        // the agent's wait ran out = failed probe; a Docker error says nothing about the target = unknown
        const failed = probeFromError(e, Date.now() - t0);
        next[site.id] = failed ? nextHealth(prev, failed, Date.now()) : unknownHealth(prev, Date.now());
      }
    }
  }));
  healthMap = next;
  await writeHealth(CONTROL_DIR, next);
}
const healthTick = async () => {
  if (healthRunning) return;
  healthRunning = true;
  try { await healthRun(); } catch (e) { log(`health: ${e.message}`); } finally { healthRunning = false; }
};
setTimeout(healthTick, Math.min(10000, HEALTH_TICK_MS)).unref();
setInterval(healthTick, HEALTH_TICK_MS).unref();
