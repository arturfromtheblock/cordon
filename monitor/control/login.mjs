// Sign-in in front of apps: the optional service "login" (Authelia, docker-compose.yml, profile login). The agent is its only
// administrator. data/agent/login.json (root, 0600) holds the truth – durations, secrets, mail access, people – and two files
// are derived from it for the container (data/login/config; the folder is root's, only users.yml in it belongs to the service):
//  - configuration.yml: changes with the durations, the mail access and the login addresses. The service reads it only at its
//    start, and a restart signs everybody out (its sessions are in memory) – so it is checked first and restarted only for a change.
//  - users.yml: people, with the host names they may open as groups. The service rewrites this file itself when somebody sets
//    a password; that hash is the one thing taken back, everything else in it is put right again.
// Both are written as JSON with every character outside plain ASCII escaped, which is valid YAML: no name, address or
// password can become a line or a key of its own. No secret or hash is part of an answer or of the log.
// The rules at the top are pure (tests: control/test/login.test.mjs); createLogin() at the end does the work on files and Docker.
import fs from 'node:fs/promises';
import { constants as FS } from 'node:fs';
import crypto from 'node:crypto';
import net from 'node:net';
import path from 'node:path';
import { emailOk, normHost } from './sites.mjs';

export const MAX_PEOPLE = 200;
export const MAX_NAME = 80;
export const MAX_HOURS = 720;
export const LOGIN_DEFAULTS = Object.freeze({ expirationH: 24, inactivityH: 12 });
export const SOCKET_FILE = '/run/cordon-login/authelia.sock';
export const LOGIN_UID = 8201;
export const LOGIN_GID = 101; // the group "nginx" of the proxy image: it opens the socket
const USER = /^[a-z0-9][a-z0-9._-]{1,31}$/;
const SITE_ID = /^[a-z][a-z0-9-]{0,30}$/;
const PERSON_ID = /^p[0-9a-f]{12}$/;
const BAD_CHARS = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Cs}]/u;
/** the service does not start with an empty list of people: this one is always there and can never sign in */
const NOBODY = 'cordon-nobody';
const DAY = 86400000;

const isObj = (v) => !!v && typeof v === 'object' && !Array.isArray(v);
/** an error for the dashboard: `code` is what it translates, the message says the same in English */
export const loginErr = (status, code, message) => Object.assign(new Error(message), { status, public: true, code, login: true });

// ── sites: login addresses and the sites they stand in front of (fields: sites.mjs; read defensively here) ──
/** login.example.com → example.com; null when that would be a single label */
export function coversOf(host) {
  const i = typeof host === 'string' ? host.indexOf('.') : -1;
  const parent = i > 0 ? host.slice(i + 1) : '';
  return normHost(parent) === parent && parent ? parent : null;
}
export const isUnder = (host, covers) => host === covers || host.endsWith(`.${covers}`);
const siteList = (sites) => (Array.isArray(sites) ? sites : []).filter((s) => isObj(s) && typeof s.id === 'string' && SITE_ID.test(s.id));
const hostsOf = (s) => (Array.isArray(s.domains) ? s.domains : []).filter((d) => typeof d === 'string' && normHost(d) === d);
export function loginAddresses(sites) {
  return siteList(sites).flatMap((s) => {
    const host = s.kind === 'login' ? hostsOf(s)[0] : null, covers = coversOf(host);
    return covers ? [{ site: s.id, host, covers, enabled: s.enabled === true }] : [];
  });
}
/** the domains an enabled login address stands for */
export const loginCovers = (sites) => [...new Set(loginAddresses(sites).filter((a) => a.enabled).map((a) => a.covers))];
/** sites with a sign-in in front, switched on or not. Any other value than "none" counts: what cannot be read is not open */
export const protectedSites = (sites) => siteList(sites).filter((s) => s.kind !== 'login' && s.login !== undefined && s.login !== null)
  .map((s) => ({ site: s.id, name: hostsOf(s)[0] ?? s.id, hosts: hostsOf(s) }));

/** may the list of sites change from `before` to `after`? Only what the change itself breaks is refused, so a list that is
 *  already wrong can be repaired step by step. on: the service runs on this server (not only wanted) */
export function checkLoginSites(before, after, { on = false } = {}) {
  const gaps = (sites) => {
    const covers = loginCovers(sites);
    return protectedSites(sites).flatMap((p) => p.hosts.filter((h) => !covers.some((c) => isUnder(h, c))).map((host) => ({ site: p.site, host })));
  };
  const had = protectedSites(before), was = new Set(gaps(before).map((g) => `${g.site} ${g.host}`));
  for (const p of protectedSites(after)) {
    if (!on && !had.some((x) => x.site === p.site)) throw loginErr(422, 'login_off', 'The sign-in service is not running yet – switch it on first');
  }
  const gap = gaps(after).find((g) => !was.has(`${g.site} ${g.host}`));
  if (gap) {
    if (had.some((p) => p.site === gap.site && p.hosts.includes(gap.host))) throw loginErr(422, 'address_in_use', `This login address is still needed: ${gap.host} (${gap.site}) asks for the sign-in`);
    throw loginErr(422, 'not_covered', `No enabled login address covers ${gap.host}`);
  }
  // the browser sends the cookie of the wider domain to the narrower one too: the service refuses such a pair
  const old = new Set(loginAddresses(before).filter((a) => a.enabled).map((a) => a.host));
  const list = loginAddresses(after).filter((a) => a.enabled);
  for (const a of list) for (const b of list) {
    if (a !== b && isUnder(a.covers, b.covers) && !(old.has(a.host) && old.has(b.host))) {
      throw loginErr(422, 'address_overlap', `${a.host} and ${b.host} cover the same domain – one login address is enough for ${b.covers}`);
    }
  }
}

// ── input ──
export function checkSettings(raw) {
  const hours = (v, hi, code) => { if (!Number.isInteger(v) || v < 1 || v > hi) throw loginErr(422, code, `Whole hours from 1 to ${hi}`); return v; };
  const expirationH = hours(raw?.expirationH, MAX_HOURS, 'bad_expiration');
  return { expirationH, inactivityH: hours(raw?.inactivityH, expirationH, 'bad_inactivity') };
}
export function checkMail(raw) {
  if (raw === null) return null;
  const bad = (what) => loginErr(422, 'bad_mail', `Mail settings: ${what} is not valid`);
  if (!isObj(raw)) throw bad('the entry');
  const host = typeof raw.host === 'string' && net.isIP(raw.host) ? raw.host : normHost(raw.host, 1);
  if (!host) throw bad('the server');
  if (!Number.isInteger(raw.port) || raw.port < 1 || raw.port > 65535) throw bad('the port');
  if (raw.security !== 'tls' && raw.security !== 'starttls') throw bad('the encryption');
  const user = raw.user ?? '', pass = raw.pass ?? '';
  if (typeof user !== 'string' || user.length > 254 || /[\r\n\0\p{Cs}]/u.test(user)) throw bad('the user');
  if (typeof pass !== 'string' || pass.length > 1024 || /[\0\p{Cs}]/u.test(pass)) throw bad('the password');
  if (user && !pass) throw loginErr(422, 'mail_password', 'Mail settings: the password is missing');
  if (!emailOk(raw.from)) throw bad('the sender');
  return { host, port: raw.port, security: raw.security, user, pass: user ? pass : '', from: raw.from };
}
/** a person from the dashboard → clean copy. people: those stored; siteIds: the sites that exist (not the login addresses) */
export function checkPerson(raw, people, siteIds) {
  if (!isObj(raw)) throw loginErr(422, 'bad_user', 'Person missing');
  const was = raw.id === undefined || raw.id === null ? null : people.find((p) => p.id === raw.id);
  if (was === undefined) throw loginErr(404, 'unknown_person', 'Unknown person');
  if (!was && people.length >= MAX_PEOPLE) throw loginErr(422, 'too_many', `At most ${MAX_PEOPLE} people`);
  const { user, email } = raw;
  if (typeof user !== 'string' || !USER.test(user) || user === NOBODY) throw loginErr(422, 'bad_user', 'User name: 2–32 characters a–z, 0–9, ".", "_" or "-", starting with a letter or digit');
  // password and passkeys are kept under the user name
  if (was && was.user !== user) throw loginErr(422, 'user_fixed', 'The user name cannot be changed – add a new person instead');
  const others = people.filter((p) => p !== was);
  if (others.some((p) => p.user === user)) throw loginErr(422, 'user_taken', 'This user name exists already');
  const name = typeof raw.name === 'string' ? raw.name.trim() : '';
  if (!name || name.length > MAX_NAME || BAD_CHARS.test(name)) throw loginErr(422, 'bad_name', `Name: 1–${MAX_NAME} characters`);
  if (!emailOk(email)) throw loginErr(422, 'bad_email', 'Invalid e-mail address');
  if (others.some((p) => p.email.toLowerCase() === email.toLowerCase())) throw loginErr(422, 'email_taken', 'Another person has this e-mail address already');
  if (!Array.isArray(raw.sites) || raw.sites.length > 50 || !raw.sites.every((s) => siteIds.includes(s))) throw loginErr(422, 'bad_sites', 'Unknown site');
  if (raw.disabled !== undefined && typeof raw.disabled !== 'boolean') throw loginErr(422, 'bad_user', 'Invalid setting');
  return { user, name, email, sites: [...new Set(raw.sites)], disabled: raw.disabled === true };
}

// ── password hashes ──
const HASH = /^(?:\$argon2id\$v=19\$m=\d{1,7},t=\d{1,3},p=\d{1,3}\$[A-Za-z0-9+/]{11,88}\$[A-Za-z0-9+/]{22,172}|\$pbkdf2-sha512\$\d{4,8}\$[A-Za-z0-9./]{11,88}\$[A-Za-z0-9./]{86})$/;
export const isHash = (v) => typeof v === 'string' && HASH.test(v);
const ab64 = (b) => b.toString('base64').replace(/\+/g, '.').replace(/=+$/, '');
/** well-formed, but a random value instead of the hash of a password: nobody can sign in with it, a new one can be set by mail */
export const noPassword = () => `$pbkdf2-sha512$310000$${ab64(crypto.randomBytes(16))}$${ab64(crypto.randomBytes(64))}`;

// ── files of the service ──
/** JSON with only plain ASCII – valid YAML 1.2, whatever is in the strings (YAML wants \U for characters beyond \uffff) */
export function yamlOf(v) {
  return JSON.stringify(v, null, 1).replace(/[^\x0a\x20-\x7e]/gu, (c) => {
    const n = c.codePointAt(0);
    return n > 0xffff ? `\\U${n.toString(16).padStart(8, '0')}` : `\\u${n.toString(16).padStart(4, '0')}`;
  }) + '\n';
}
/** configuration.yml; null while something it needs is missing (mail access, a login address) */
export function renderConfig(st, sites) {
  const list = loginAddresses(sites).filter((a) => a.enabled);
  if (!st.mail || !list.length) return null;
  const { mail, secrets, settings } = st;
  return yamlOf({
    theme: 'auto',
    default_2fa_method: 'webauthn',
    server: { buffers: { read: 16384, write: 16384 }, address: `unix://${SOCKET_FILE}?umask=0117`, endpoints: { authz: { 'auth-request': { implementation: 'AuthRequest', authn_strategies: [{ name: 'CookieSession' }] } } } },
    log: { level: 'info' },
    ntp: { disable_startup_check: true },
    webauthn: { enable_passkey_login: true, selection_criteria: { discoverability: 'required', user_verification: 'required' } },
    totp: { disable: true },
    // "always": a person who was disabled or lost a site is refused with the next request, not minutes later
    authentication_backend: { refresh_interval: 'always', password_reset: { disable: false }, file: { path: '/config/users.yml', watch: true } },
    password_policy: { standard: { enabled: true, min_length: 12, max_length: 256 } },
    // the groups of a person are the host names it may open
    access_control: { default_policy: 'deny', rules: [{ domain_regex: '^(?P<Group>[a-z0-9.-]+)$', policy: 'two_factor' }] },
    session: {
      secret: secrets.session,
      cookies: list.map((a) => ({ name: 'cordon_login', domain: a.covers, authelia_url: `https://${a.host}`, inactivity: `${settings.inactivityH}h`, expiration: `${settings.expirationH}h`, remember_me: -1 })),
    },
    // by address: a ban by name would let anybody who knows a user name lock that person out
    regulation: { modes: ['ip'], max_retries: 5, find_time: '2m', ban_time: '5m' },
    storage: { encryption_key: secrets.storage, local: { path: '/state/db.sqlite3' } },
    notifier: {
      disable_startup_check: true,
      smtp: { address: `${mail.security === 'tls' ? 'submissions' : 'submission'}://${net.isIPv6(mail.host) ? `[${mail.host}]` : mail.host}:${mail.port}`, username: mail.user, password: mail.pass, sender: mail.from },
    },
    identity_validation: { reset_password: { jwt_secret: secrets.jwt }, elevated_session: { require_second_factor: true } },
  });
}
/** users.yml. No host names (= no access) for a disabled person and for one who has to set a password first */
export function renderUsers(st, sites) {
  const hosts = new Map(protectedSites(sites).map((p) => [p.site, p.hosts]));
  const users = { [NOBODY]: { disabled: true, displayname: '-', email: 'nobody@example.com', password: st.nobody, groups: [] } };
  for (const p of st.people) {
    const open = !p.disabled && p.set && !st.wipe.includes(p.user);
    users[p.user] = { disabled: p.disabled, displayname: p.name, email: p.email, password: p.hash, groups: open ? [...new Set(p.sites.flatMap((s) => hosts.get(s) ?? []))].sort() : [] };
  }
  return yamlOf({ users });
}
/** users.yml as the service left it → Map user → hash, only well-formed ones; a name that appears twice is left out */
export function parseUsers(text) {
  const out = new Map(), twice = new Set();
  const add = (user, hash) => { if (out.has(user)) twice.add(user); else if (USER.test(user) && isHash(hash)) out.set(user, hash); };
  const raw = typeof text === 'string' ? text : '';
  if (raw.startsWith('{')) {
    try { for (const [u, v] of Object.entries(JSON.parse(raw.replace(/\\(?:U([0-9a-f]{8})|[^])/g, (m, u) => (u ? '?' : m)))?.users ?? {})) add(u, v?.password); } catch {}
    return out;
  }
  // block form of the service: "users:", then 4 spaces + name, then 8 spaces + field
  const plain = (s) => (/^(["']).*\1$/.test(s) ? s.slice(1, -1) : s);
  let user = null, inside = false;
  for (const line of raw.split('\n')) {
    if (/^\S/.test(line)) { inside = /^users:\s*$/.test(line); user = null; continue; }
    if (!inside) continue;
    const k = /^ {4}(\S+):\s*$/.exec(line);
    if (k) { user = plain(k[1]); continue; }
    const h = /^ {8}password: (\S+)\s*$/.exec(line);
    if (h && user !== null) add(user, plain(h[1]));
  }
  for (const u of twice) out.delete(u);
  return out;
}
/** takes over the hashes somebody set through the service → the names it changed. A hash that was replaced or withdrawn before
 *  (`old`) never comes back: the service may write its older copy of the file over a newer one */
export function adoptHashes(st, text) {
  const file = parseUsers(text), names = [];
  for (const p of st.people) {
    const h = file.get(p.user);
    if (!h || h === p.hash || p.old.includes(h)) continue;
    p.old = [p.hash, ...p.old].slice(0, 5);
    p.hash = h; p.set = true;
    names.push(p.user);
  }
  return names;
}
/** "storage user webauthn list" → Map user → number of passkeys; null when the output is something else */
export function parsePasskeys(exitCode, output) {
  const out = new Map(), text = String(output ?? '');
  if (exitCode !== 0) return /no WebAuthn credentials/i.test(text) ? out : null;
  for (const l of text.split('\n')) { const m = /^\d+\s.*\s(\S+)\s*$/.exec(l); if (m && USER.test(m[1])) out.set(m[1], (out.get(m[1]) ?? 0) + 1); }
  return out;
}

// ── login.json ──
const secret = () => crypto.randomBytes(48).toString('base64url');
export const emptyLogin = () => ({ settings: { ...LOGIN_DEFAULTS }, mail: null, secrets: { session: secret(), storage: secret(), jwt: secret() }, nobody: noPassword(), people: [], wipe: [], gone: [], restart: false });
/** the stored file → state; throws when it is damaged: people and secrets are never replaced by empty ones */
export function readLogin(text) {
  const bad = () => loginErr(500, 'damaged', 'login.json is damaged – restore it from the backup');
  let j;
  try { j = JSON.parse(text); } catch { throw bad(); }
  if (!isObj(j) || !isObj(j.secrets) || !['session', 'storage', 'jwt'].every((k) => typeof j.secrets[k] === 'string' && j.secrets[k].length >= 32) || !isHash(j.nobody) || !Array.isArray(j.people)) throw bad();
  const names = (v) => (Array.isArray(v) ? v.filter((x) => typeof x === 'string' && USER.test(x)) : []);
  const people = [];
  try {
    for (const p of j.people) {
      const c = checkPerson({ ...p, id: undefined, sites: [] }, people, []);
      if (!PERSON_ID.test(p.id) || !isHash(p.hash)) throw bad();
      people.push({ id: p.id, ...c, sites: (Array.isArray(p.sites) ? p.sites : []).filter((s) => typeof s === 'string' && SITE_ID.test(s)), by: p.by ?? null, at: p.at ?? null, hash: p.hash, set: p.set === true, old: (Array.isArray(p.old) ? p.old : []).filter(isHash) });
    }
    return {
      settings: checkSettings(j.settings), mail: checkMail(j.mail ?? null), secrets: { session: j.secrets.session, storage: j.secrets.storage, jwt: j.secrets.jwt }, nobody: j.nobody, people,
      wipe: names(j.wipe), gone: (Array.isArray(j.gone) ? j.gone : []).filter((g) => isObj(g) && USER.test(g.user) && Number.isFinite(g.at)), restart: j.restart === true,
    };
  } catch { throw bad(); }
}

/**
 * The work on files and Docker. deps: stateFile, dir (data/login/config), container, nginx, docker, exec, inspect(name),
 * readRegular, writeAtomic, log, sites() → checked sites, or null when none are managed here; throws when they cannot be read,
 * wanted() → pending switch true/false or null, setWanted(value|null, meta). Everything except health() must run inside the agent's queue.
 */
export function createLogin(deps) {
  const { stateFile, dir, container, nginx, docker, exec, inspect, readRegular, writeAtomic, log } = deps;
  const usersFile = path.join(dir, 'users.yml'), confFile = path.join(dir, 'configuration.yml'), nextFile = path.join(dir, 'configuration.new.yml');
  const CLI = ['authelia', '-c', '/config/configuration.yml', 'storage', 'user', 'webauthn'];
  const wait = (ms) => new Promise((r) => setTimeout(r, ms));
  const uid = deps.uid ?? LOGIN_UID, gid = deps.gid ?? LOGIN_GID;
  const by = (m) => (m?.by ? `by ${m.by}` : '');
  let refused = null;      // a configuration the service did not accept (its text)
  let problem = null;      // what the last run could not do, for the dashboard
  let probed = { at: 0, ok: null };
  let keys = { at: 0, map: null };

  const load = async () => { const t = await readRegular(stateFile); return t === null ? null : readLogin(t); };
  const store = (st) => writeAtomic(stateFile, JSON.stringify({ version: 1, ...st }, null, 2) + '\n', 0o600);
  const sitesNow = async () => (await deps.sites()) ?? [];
  const state = async () => { const c = await inspect(container); return { exists: !!c, running: !!c?.State?.Running && !c.State.Restarting, restarting: !!c?.State?.Restarting, version: c?.Config?.Labels?.['org.opencontainers.image.version'] ?? null }; };
  /** no secret of the state in a line of the log */
  const mask = (st, text) => [st.mail?.pass, ...Object.values(st.secrets)].filter(Boolean).reduce((t, s) => t.split(s).join('***'), String(text ?? '')).slice(-400);

  async function needFolder() {
    const st = await fs.lstat(dir).catch(() => null);
    if (!st?.isDirectory()) throw loginErr(409, 'folder', 'The folder of the sign-in service is missing on the server – run sudo ./setup.sh');
  }
  /** a new file beside the old one, with its final owner before it gets its name */
  async function put(file, text, mode, owner) {
    const tmp = path.join(dir, `.${path.basename(file)}.${crypto.randomBytes(8).toString('hex')}.tmp`);
    const h = await fs.open(tmp, FS.O_WRONLY | FS.O_CREAT | FS.O_EXCL | FS.O_NOFOLLOW, 0o600);
    try {
      try { await h.writeFile(text); await h.chmod(mode); await h.chown(owner, gid); } finally { await h.close(); }
      return tmp;
    } catch (e) { await fs.rm(tmp, { force: true }).catch(() => {}); throw e; }
  }

  /**
   * users.yml ↔ login.json. The service may write the file at any moment (in place, somebody sets a password), so the handle of
   * the file that was read stays open: it is read again right before and for a moment after the new one takes its name – a
   * write that went to the old file in between is found there and carried over.
   */
  async function syncUsers(st, sites) {
    await needFolder();
    for (let round = 0; round < 6; round++) {
      const h = await fs.open(usersFile, FS.O_RDONLY | FS.O_NOFOLLOW | FS.O_NONBLOCK).catch((e) => {
        if (e.code === 'ENOENT') return null;
        if (e.code === 'ELOOP') throw loginErr(409, 'folder', 'users.yml is not a regular file'); throw e;
      });
      try {
        const read = async () => {
          if (!h) return null;
          const s = await h.stat();
          if (!s.isFile()) throw loginErr(409, 'folder', 'users.yml is not a regular file');
          if (s.size > 4 * 1024 * 1024) return ''; // never written that large by the service: replaced
          const b = Buffer.alloc(s.size); const { bytesRead } = await h.read(b, 0, s.size, 0);
          return b.toString('utf8', 0, bytesRead);
        };
        const adopt = async (text) => {
          const names = adoptHashes(st, text);
          if (names.length) { await store(st); log(`app sign-in: new password set by ${names.join(' ')}`); }
        };
        const text = await read();
        if (text !== null) await adopt(text);
        const want = renderUsers(st, sites);
        if (text === want) return round > 0;
        const tmp = await put(usersFile, want, 0o600, uid);
        if (h && (await read()) !== text) { await fs.rm(tmp, { force: true }); continue; }
        await fs.rename(tmp, usersFile);
        let missed = false;
        for (const ms of h ? [0, 150, 350] : []) {
          await wait(ms);
          const late = await read();
          if (late !== text) { await adopt(late); missed = renderUsers(st, sites) !== want; if (missed) break; }
        }
        if (!missed) return true;
      } finally { await h?.close(); }
    }
    throw loginErr(500, 'users_busy', 'The list of people keeps changing – try again');
  }

  /** asks the service itself through its socket, from the nginx container. null: cannot be asked (nginx stopped) */
  async function health(maxAge = 0) {
    if (Date.now() - probed.at < maxAge) return probed.ok;
    let ok = null;
    try {
      const r = await exec(nginx, ['curl', '-s', '-o', '/dev/null', '-m', '3', '-w', '%{http_code}', '--unix-socket', SOCKET_FILE, 'http://localhost/api/health'], 8000);
      if (r.exitCode !== 126 && r.exitCode !== 127) ok = r.exitCode === 0 && r.output.trim() === '200';
    } catch {}
    probed = { at: Date.now(), ok };
    return ok;
  }
  async function restart() {
    await docker('POST', `/containers/${container}/restart?t=10`);
    for (let i = 0; i < (deps.tries ?? 20); i++) { // seconds; fewer in the tests
      await wait(1000);
      if (!(await state()).running) continue;
      if ((await health()) !== false) return true;
    }
    return false;
  }

  /** configuration.yml; the running service is restarted only when it changed and only after it was checked */
  async function syncConfig(st, sites) {
    const want = renderConfig(st, sites);
    if (want === null || want === refused) return false;
    await needFolder();
    const before = await readRegular(confFile);
    if (before === want) { refused = null; return false; }
    const c = await state();
    await fs.rename(await put(nextFile, want, 0o640, 0), nextFile);
    try {
      if (c.running) {
        const r = await exec(container, ['authelia', 'config', 'validate', '-c', '/config/configuration.new.yml'], 30000);
        if (r.exitCode !== 0) {
          refused = want;
          log(`app sign-in: configuration refused – ${mask(st, r.output)}`);
          throw loginErr(422, 'config_refused', /public suffix/.test(r.output) ? 'The sign-in service does not accept this domain: names of other people can be registered below it' : 'The sign-in service does not accept these settings – nothing changed');
        }
      }
      await fs.rename(nextFile, confFile);
    } finally { await fs.rm(nextFile, { force: true }).catch(() => {}); }
    if (!c.running && !c.restarting) return true; // stopped by hand: read at its next start
    if (await restart()) { st.restart = false; log('app sign-in: restarted with new settings'); return true; }
    if (before !== null) {
      refused = want;
      await fs.rename(await put(confFile, before, 0o640, 0), confFile);
      await restart();
    }
    throw loginErr(500, 'not_started', 'The sign-in service did not start with these settings – the previous ones are back');
  }

  /** passkeys of people who were reset or deleted, then the restart that ends every session */
  async function cleanUp(st) {
    const c = await state();
    if (st.wipe.length && c.running) {
      for (const user of [...st.wipe]) {
        const r = await exec(container, [...CLI, 'delete', user, '--all'], 20000);
        if (r.exitCode !== 0) throw loginErr(500, 'passkeys', 'The passkeys could not be removed – it is tried again');
        st.wipe = st.wipe.filter((u) => u !== user);
      }
      keys = { at: 0, map: null };
      await store(st);
    }
    if (st.restart) {
      // not running: its sessions are gone already
      if (c.running && !(await restart())) throw loginErr(500, 'not_started', 'The sign-in service did not come back after the restart');
      st.restart = false;
      await store(st);
    }
  }

  /** brings the files and the service in line with login.json; without that file nothing is touched. sites: the new list after a save */
  async function sync(sites = null) {
    const st = await load();
    if (!st) { problem = null; return; }
    try {
      const list = sites ?? await deps.sites();
      if (list) {
        // a deleted site leaves nothing behind: a later one with the same id starts without people
        const ids = new Set(list.map((s) => s.id));
        let changed = false;
        for (const p of st.people) { const left = p.sites.filter((s) => ids.has(s)); if (left.length !== p.sites.length) { p.sites = left; changed = true; } }
        const gone = st.gone.filter((g) => Date.now() - g.at < (MAX_HOURS / 24 + 1) * DAY);
        if (changed || gone.length !== st.gone.length) { st.gone = gone; await store(st); }
      }
      await syncUsers(st, list ?? []);
      await syncConfig(st, list ?? []);
      await cleanUp(st);
      // once more: a person whose passkeys are gone now
      await syncUsers(st, list ?? []);
      problem = refused ? 'config_refused' : null;
    } catch (e) { if ((e.code ?? e.message) !== problem) log(`ERROR app sign-in: ${e.message}`); problem = e.login ? e.code : 'other'; throw e; }
  }

  async function passkeys(maxAge = 60000) {
    if (Date.now() - keys.at < maxAge) return keys.map;
    let map = null;
    try { const r = await exec(container, [...CLI, 'list'], 15000, 200000); map = parsePasskeys(r.exitCode, r.output); } catch {}
    keys = { at: Date.now(), map };
    return map;
  }

  async function view() {
    let unread = false;
    const [st, sites, c, pending] = [await load(), await sitesNow().catch(() => { unread = true; return []; }), await state(), await deps.wanted()];
    const healthy = c.running ? await health(5000) : false;
    const map = c.running && st?.people.length ? await passkeys() : null;
    const addresses = loginAddresses(sites), wanted = pending ?? c.exists;
    const problems = [];
    if (wanted && !st?.mail) problems.push('mail_missing');
    if (unread) problems.push('sites_unreadable');
    else if (wanted && !addresses.some((a) => a.enabled)) problems.push('address_missing');
    if (c.exists && !c.running) problems.push('stopped'); else if (c.running && healthy === false) problems.push('unhealthy');
    if (!c.exists && protectedSites(sites).length) problems.push('protected_without_service');
    if (problem && !problems.includes(problem)) problems.push(problem);
    return {
      on: c.exists, wanted, running: c.running, healthy, version: c.version, settings: st?.settings ?? { ...LOGIN_DEFAULTS }, mail: !!st?.mail,
      addresses, protected: protectedSites(sites), problems,
      people: (st?.people ?? []).map((p) => ({
        id: p.id, user: p.user, name: p.name, email: p.email, sites: p.sites, disabled: p.disabled, by: p.by, at: p.at, passwordSet: p.set,
        passkeys: st.wipe.includes(p.user) ? 0 : map ? map.get(p.user) ?? 0 : null,
      })),
    };
  }

  /** on this server and not about to be switched off */
  const active = async () => (await deps.wanted()) !== false && (await state()).exists;

  async function setOn(on, meta) {
    if (typeof on !== 'boolean') throw loginErr(400, 'bad_value', 'Invalid setting');
    const sites = await sitesNow(), st = await load();
    if (on) {
      if (!st?.mail) throw loginErr(422, 'mail_missing', 'Mail settings are needed first: passwords are set through a link sent by e-mail');
      if (!loginAddresses(sites).some((a) => a.enabled)) throw loginErr(422, 'address_missing', 'A login address is needed first');
      await sync(); // the files must be there when the container starts
    } else {
      const p = protectedSites(sites);
      if (p.length) throw loginErr(422, 'in_use', `Sites still ask for the sign-in: ${p.map((x) => x.name).join(', ')}`);
    }
    const exists = (await state()).exists;
    await deps.setWanted(on === exists ? null : on, meta);
    log(`app sign-in: to be switched ${on ? 'on' : 'off'}`, by(meta));
    return { on: exists, wanted: on };
  }
  /** one change of login.json, taken back when the service does not accept it */
  async function change(fn, meta, text) {
    await needFolder();
    // first the file's passwords: what the service wrote since the last look must not get lost
    let st = await load();
    if (st) { await syncUsers(st, await sitesNow()); st = await load(); }
    const before = st ? JSON.stringify(st) : null;
    const next = st ?? emptyLogin();
    const out = await fn(next);
    await store(next);
    try { await sync(); } catch (e) {
      if (!e.login || e.status >= 500 && e.code !== 'not_started') throw e;
      // back to the settings and the mail access before; people keep what was set meanwhile
      if (before && (e.code === 'config_refused' || e.code === 'not_started')) {
        const now = await load(), old = JSON.parse(before);
        await store({ ...now, settings: old.settings, mail: old.mail });
        refused = null;
        await sync().catch(() => {});
      }
      throw e;
    }
    log(`app sign-in: ${text}`, by(meta));
    return out ?? {};
  }
  const setSettings = (raw, meta) => { const s = checkSettings(raw); return change((st) => { st.settings = s; }, meta, `sessions ${s.expirationH} h, ${s.inactivityH} h without use`); };
  async function setMail(raw, meta) {
    const mail = checkMail(raw);
    if (!mail && ((await deps.wanted()) ?? (await state()).exists)) throw loginErr(422, 'mail_needed', 'The sign-in service needs the mail settings while it is switched on');
    return change((st) => { st.mail = mail; }, meta, mail ? 'mail settings saved' : 'mail settings removed');
  }
  async function savePerson(raw, meta) {
    const ids = (await sitesNow()).filter((s) => s.kind !== 'login').map((s) => s.id);
    return change((st) => {
      const p = checkPerson(raw, st.people, ids);
      const at = new Date().toISOString();
      const was = raw.id ? st.people.find((x) => x.id === raw.id) : null;
      if (was) { Object.assign(was, p, { by: meta.by || null, at }); return { id: was.id }; }
      const id = `p${crypto.randomBytes(6).toString('hex')}`;
      st.people.push({ id, ...p, by: meta.by || null, at, hash: noPassword(), set: false, old: [] });
      // the name was somebody else's before: a session of theirs must not become this person's
      if (st.gone.some((g) => g.user === p.user)) { st.gone = st.gone.filter((g) => g.user !== p.user); st.restart = true; }
      return { id };
    }, meta, `person ${String(raw?.user).replace(/[^a-z0-9._-]/g, '').slice(0, 32)} saved`);
  }
  const find = (st, id) => { const p = st.people.find((x) => x.id === id); if (!p) throw loginErr(404, 'unknown_person', 'Unknown person'); return p; };
  async function deletePerson(id, meta) {
    find((await load()) ?? { people: [] }, id);
    return change((st) => {
      const p = find(st, id);
      st.people = st.people.filter((x) => x !== p);
      st.wipe = [...new Set([...st.wipe, p.user])];
      st.gone = [...st.gone.filter((g) => g.user !== p.user), { user: p.user, at: Date.now() }];
    }, meta, 'person deleted');
  }
  async function resetPerson(id, meta) {
    find((await load()) ?? { people: [] }, id);
    return change((st) => {
      const p = find(st, id);
      p.old = [p.hash, ...p.old].slice(0, 5);
      p.hash = noPassword(); p.set = false;
      st.wipe = [...new Set([...st.wipe, p.user])];
      st.restart = true;
      return { user: p.user };
    }, meta, 'password and passkeys of a person removed').then(() => ({}));
  }
  /** has the service written users.yml since the last look? Cheap, asked every few seconds */
  let seen = '';
  async function touched() {
    const s = await fs.lstat(usersFile).catch(() => null);
    const now = s ? `${s.ino} ${s.size} ${s.mtimeMs}` : '';
    if (now === seen) return false;
    seen = now;
    return true;
  }
  return { view, health, sync, touched, active, setOn, setSettings, setMail, savePerson, deletePerson, resetPerson, exists: async () => (await state()).exists };
}
