// Demo mode (DEMO_MODE=1 only): on an empty database it seeds two weeks of invented traffic, writes the invented edge
// folders (block lists, Fail2Ban database, sites, allowlist, country filter, certificates) below DATA_DIR/demo-edge –
// lib/paths.ts points the dashboard there – and keeps adding a little live traffic so the map and the live events move.
// The control agent is never contacted (lib/demo-agent.ts answers instead). Does nothing unless the variable is set.
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { db } from './db.ts';
import { hashPassword, verifyPassword } from './password-rules.ts';
import { DEMO_EMAIL, demoEdgeDir, demoPassword, isDemo, isDemoSetup } from './demo-flag.ts';
import { DEMO_ALLOWED, demoAllowlist, demoHealth, demoPool, demoSites, mulberry32, perSecond, seedConfig, seedDb, Writer, type Bans } from './demo-data.ts';
import { demoDetect } from './demo-detect.ts';
import { demoCertificate } from './demo-cert.ts';
import { renderGeoPolicy } from './geo-policy.ts';
import { firstSites } from './demo-agent.ts';
import { DASH_STORED_UPSTREAM, LOGIN_STORED_UPSTREAM, type Site } from './sites.ts';
import { seedDemoVulns } from './demo-vulns.ts';
import { LOGIN_COUNTRY_KEY } from './login-country.ts';
import { VULN_ENABLED_KEY } from './vulns-store.ts';
import { checkDemoConflict, DEMO_MARKER, demoConflict, hasDemoMarker, isEmptyDb } from './demo-guard.ts';

const DAY = 86400000;
const BANS_KEY = 'demo:bans';

type G = { __cordonDemo?: boolean };
const g = globalThis as G;

function write(file: string, content: string | Buffer) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(`${file}.tmp`, content);
  fs.renameSync(`${file}.tmp`, file);
}
const list = (ips: string[]) => `# demo block list\n${ips.map((ip) => `${ip} 1;`).join('\n')}${ips.length ? '\n' : ''}`;

/** the Fail2Ban database copy the dashboard reads (table bips as Fail2Ban 1.x writes it) */
function writeF2bDb(file: string, bips: Bans['bips']) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const tmp = `${file}.tmp`;
  fs.rmSync(tmp, { force: true });
  const d = new DatabaseSync(tmp);
  try {
    d.exec('CREATE TABLE bips(ip TEXT NOT NULL, jail TEXT NOT NULL, timeofban INTEGER NOT NULL, bantime INTEGER NOT NULL, bancount INTEGER NOT NULL DEFAULT 1, data JSON, PRIMARY KEY(ip, jail))');
    const st = d.prepare('INSERT OR REPLACE INTO bips(ip, jail, timeofban, bantime, bancount, data) VALUES (?,?,?,?,?,?)');
    for (const b of bips) st.run(b.ip, b.jail, b.timeofban, b.bantime, b.bancount, '{}');
  } finally { d.close(); }
  fs.renameSync(tmp, file);
}

/** as the control agent writes the list: a login address has a target there */
const storedSites = (sites: Site[]) => sites.map((s) => (s.kind === 'login' ? { ...s, upstream: LOGIN_STORED_UPSTREAM } : s.kind === 'dashboard' ? { ...s, upstream: DASH_STORED_UPSTREAM } : s));

/** the invented edge folders; certificates are made when the data is seeded (they carry their own dates) */
export function writeDemoFiles(dir: string, now: number, bans: Bans, freshCerts = false) {
  for (const f of ['cordon.access.log', 'cordon.error.log', 'modsec_audit.log']) { const p = path.join(dir, 'logs', f); if (!fs.existsSync(p)) write(p, ''); }
  if (!fs.existsSync(path.join(dir, 'fail2ban', 'fail2ban.log'))) write(path.join(dir, 'fail2ban', 'fail2ban.log'), '');
  write(path.join(dir, 'blocklist', 'fail2ban.conf'), list(bans.temporary));
  write(path.join(dir, 'blocklist', 'fail2ban-permanent.conf'), list(bans.permanent));
  write(path.join(dir, 'blocklist', 'manual.conf'), list(bans.manual));
  writeF2bDb(path.join(dir, 'fail2ban', 'db', 'fail2ban.sqlite3'), bans.bips);
  write(path.join(dir, 'control', 'sites.json'), `${JSON.stringify({ version: 1, sites: storedSites(isDemoSetup() ? firstSites(demoSites(now)) : demoSites(now)) }, null, 2)}\n`);
  write(path.join(dir, 'control', 'allowlist.json'), `${JSON.stringify({ entries: demoAllowlist(now) }, null, 2)}\n`);
  const { decoyPaths, botCounts: _, ...detect } = demoDetect(now); // the file has the paths as `paths` and no counts
  write(path.join(dir, 'control', 'detect.json'), `${JSON.stringify({ version: 1, ...detect, paths: decoyPaths }, null, 2)}\n`);
  write(path.join(dir, 'control', 'geo.policy'), renderGeoPolicy(isDemoSetup() ? { mode: 'block', countries: [] } : { mode: 'allow', countries: [...DEMO_ALLOWED] }));
  write(path.join(dir, 'control', 'state.json'), `${JSON.stringify({ mode: 'normal', since: new Date(now - 3 * DAY + 25 * 60000).toISOString(), by: DEMO_EMAIL, reason: 'Wave over' })}\n`);
  if (!fs.existsSync(path.join(dir, 'control', 'mode.conf'))) write(path.join(dir, 'control', 'mode.conf'), '# normal operation\n');
  const stamp = new Date(now - 4 * 3600000);
  const p2 = (n: number) => String(n).padStart(2, '0');
  write(path.join(dir, 'geo', 'allow.conf'), `# allowed countries: ${DEMO_ALLOWED.join(' ')} – updated ${stamp.getFullYear()}-${p2(stamp.getMonth() + 1)}-${p2(stamp.getDate())} ${p2(stamp.getHours())}:${p2(stamp.getMinutes())}\n`);
  const main = path.join(dir, 'certs', 'fullchain.pem');
  if (freshCerts || !fs.existsSync(main)) write(main, demoCertificate(['example.com', 'shop.example.com', 'api.example.com', 'www.example.com'], now - 29 * DAY, now + 61 * DAY));
  const own = path.join(dir, 'sitecerts', 'app', 'fullchain.pem');
  if (freshCerts || !fs.existsSync(own)) write(own, demoCertificate(['app.example.com'], now - 12 * DAY, now + 78 * DAY));
}

/** a demo database left alone for more than 6 hours (container restarted days later) would show empty recent ranges:
 *  start over. Only a database the demo itself seeded (it holds the demo marker) is ever emptied. */
function dropStaleDemo(d: DatabaseSync, now: number) {
  if (!hasDemoMarker(d)) return;
  const last = (d.prepare('SELECT MAX(ts) AS t FROM requests').get() as { t: number | null }).t ?? 0;
  if (last > now - 6 * 3600000) return;
  d.exec('BEGIN');
  try {
    for (const t of ['requests', 'waf', 'waf_watch', 'f2b_events', 'nginx_errors', 'audit', 'sessions', 'passkeys', 'user_tokens', 'login_failures', 'users', 'threat_lists', 'settings', 'notifications', 'login_countries', 'site_signins']) d.exec(`DELETE FROM ${t}`);
    d.exec('COMMIT');
  } catch (e) {
    try { d.exec('ROLLBACK'); } catch { /* keep the original error */ }
    throw e;
  }
  console.log('[demo] invented data was older than 6 hours – seeding again');
}

export type DemoStart = { status: 'refused' } | { status: 'seeded' | 'kept'; bans: Bans };
/** decides what the demo does with this database: refuses real data (lib/demo-guard.ts), seeds an empty one (again
 *  when the invented data is stale), keeps a fresh demo database */
export function prepareDemo(d: DatabaseSync, now: number, env: Record<string, string | undefined> = process.env, scale = 1): DemoStart {
  if (!isDemo(env) || demoConflict(d, env)) return { status: 'refused' };
  dropStaleDemo(d, now);
  if (!isEmptyDb(d)) {
    let bans: Bans = { temporary: [], permanent: [], manual: [], bips: [] };
    try { bans = JSON.parse((d.prepare('SELECT value FROM settings WHERE key = ?').get(BANS_KEY) as { value: string } | undefined)?.value ?? '') as Bans; } catch { /* empty lists */ }
    return { status: 'kept', bans };
  }
  return { status: 'seeded', bans: seedDemo(d, now, scale, demoPassword(env)) };
}

/** --setup: the dashboard's part of a new installation (lib/setup-state.ts firstStart does it for a real one, before any account) */
function demoFirstStart(d: DatabaseSync) {
  const set = d.prepare('INSERT INTO settings(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value');
  for (const [k, v] of [['setup:state', 'open'], [LOGIN_COUNTRY_KEY, '0'], [VULN_ENABLED_KEY, '0']]) set.run(k, v);
  d.exec('UPDATE threat_lists SET enabled = 0');
  d.exec("DELETE FROM settings WHERE key IN ('threat_state', 'monitor:ownAddresses', 'forward:config', 'forward:state', 'notify_channels')");
}

/** seeds an empty database in one transaction, together with the demo marker */
function seedDemo(d: DatabaseSync, now: number, scale: number, password: string): Bans {
  d.exec('BEGIN');
  try {
    const bans = seedDb(d, { now, scale });
    seedConfig(d, { now, hash: hashPassword, password, bans });
    d.prepare('INSERT INTO settings(key, value) VALUES (?, ?)').run(BANS_KEY, JSON.stringify(bans));
    d.prepare('INSERT INTO settings(key, value) VALUES (?, ?)').run(DEMO_MARKER, new Date(now).toISOString());
    if (isDemoSetup()) demoFirstStart(d);
    d.exec('COMMIT');
    return bans;
  } catch (e) {
    try { d.exec('ROLLBACK'); } catch { /* keep the original error */ }
    throw e;
  }
}

/** the demo account always signs in with the current demo password, without a forced change */
function ensureDemoAccount(d: DatabaseSync) {
  const u = d.prepare('SELECT id, pw_hash FROM users WHERE email = ?').get(DEMO_EMAIL) as { id: number; pw_hash: string } | undefined;
  if (!u) return;
  const pw = demoPassword();
  const ok = u.pw_hash.startsWith('scrypt$') && verifyPassword(pw, u.pw_hash);
  d.prepare('UPDATE users SET must_change = 0, disabled_at = NULL, role_id = 1, pw_hash = ? WHERE id = ?').run(ok ? u.pw_hash : hashPassword(pw), u.id);
}

// ── live traffic ──────────────────────────────────────────────
interface LiveBan { ip: string; until: number }
function live(dir: string, bans: Bans) {
  const r = mulberry32(Date.now() & 0x7fffffff);
  const d = db();
  const w = new Writer({
    req: d.prepare('INSERT INTO requests(ts, ip, cc, method, uri, proto, status, bytes, rt, geo, ban, mode, allow, host, ua, uar, bot) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)'),
    waf: d.prepare('INSERT INTO waf(ts, unique_id, ip, cc, method, uri, http_code, rule_id, msg, severity, data, matched, host) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)'),
    f2b: d.prepare('INSERT INTO f2b_events(ts, jail, action, ip, cc) VALUES (?,?,?,?,?)'),
    err: d.prepare('INSERT INTO nginx_errors(ts, level, msg, client, modsec) VALUES (?,?,?,?,0)'),
  }, r);
  const banned = () => (bans.permanent.length ? bans.permanent[Math.floor(r() * bans.permanent.length)] : null);
  const liveBans: LiveBan[] = [];
  let nextBan = Date.now() + 60000;
  const files = () => {
    write(path.join(dir, 'blocklist', 'fail2ban.conf'), list([...bans.temporary, ...liveBans.map((b) => b.ip)]));
    writeF2bDb(path.join(dir, 'fail2ban', 'db', 'fail2ban.sqlite3'), bans.bips);
  };
  const tick = () => {
    const now = Date.now();
    d.exec('BEGIN');
    try {
      const n = Math.round(perSecond(now) * 4 * (0.6 + 0.8 * r()));
      for (let i = 0; i < n; i++) w.any(now - r() * 4000, banned);
      // something worth seeing on the map almost every tick
      const x = r();
      if (x < 0.3) w.geoBlocked(now - r() * 3000);
      else if (x < 0.45) w.probe(now - r() * 3000);
      else if (x < 0.55) w.threat(now - r() * 3000);
      else if (x < 0.62) w.attack(now - r() * 3000, w.offender());
      else if (x < 0.66) w.rate(now - r() * 3000);
      let changed = false;
      if (now >= nextBan) {
        const ip = w.offender();
        if (!bans.permanent.includes(ip) && !bans.manual.includes(ip) && !bans.temporary.includes(ip) && !liveBans.some((b) => b.ip === ip)) {
          for (let i = 0; i < 5; i++) { w.probe(now - (5 - i) * 2500, ip); w.f2b(now - (5 - i) * 2500 + 200, 'cordon-probe', 'found', ip); }
          w.f2b(now, 'cordon-probe', 'ban', ip);
          liveBans.push({ ip, until: now + 600000 });
          bans.bips = [...bans.bips.filter((b) => b.ip !== ip), { ip, jail: 'cordon-probe', timeofban: Math.floor(now / 1000), bantime: 600, bancount: 1 }];
          changed = true;
        }
        nextBan = now + (90 + r() * 150) * 1000;
      }
      for (const b of liveBans.filter((x) => x.until <= now)) {
        w.f2b(now, 'cordon-probe', 'unban', b.ip);
        liveBans.splice(liveBans.indexOf(b), 1);
        changed = true;
      }
      d.exec('COMMIT');
      if (changed) files();
    } catch (e) {
      try { d.exec('ROLLBACK'); } catch { /* keep the original error */ }
      console.error('[demo] live data:', (e as Error).message);
    }
  };
  setInterval(tick, 4000).unref();
  // target health as the agent would write it every minute (older than 5 minutes it counts as unknown)
  const downSince = Date.now() - 7 * 60000;
  const health = () => { try { write(path.join(dir, 'control', 'health.json'), `${JSON.stringify(demoHealth(Date.now(), downSince), null, 2)}\n`); } catch (e) { console.error('[demo] health:', (e as Error).message); } };
  health();
  setInterval(health, 60000).unref();
}

/** called once when the server starts (instrumentation.ts); a no-op unless DEMO_MODE=1 */
export function startDemo() {
  if (!isDemo() || g.__cordonDemo) return;
  g.__cordonDemo = true;
  const d = db();
  const now = Date.now();
  const t0 = Date.now();
  const s = prepareDemo(d, now);
  if (s.status === 'refused') { checkDemoConflict(d); return; } // logged; no seed, no files, no live data, no sign-in
  if (s.status === 'seeded') console.log(`[demo] invented data seeded in ${((Date.now() - t0) / 1000).toFixed(1)} s`);
  ensureDemoAccount(d);
  const bans = s.bans;
  const dir = demoEdgeDir();
  writeDemoFiles(dir, now, bans, s.status === 'seeded');
  seedDemoVulns(d, now);
  setInterval(() => { try { seedDemoVulns(d, Date.now()); } catch (e) { console.error('[demo] vulnerabilities:', (e as Error).message); } }, 3600000).unref();
  demoPool();
  live(dir, bans);
  console.log(`[demo] demo mode – sign in as ${DEMO_EMAIL}; the control agent is not contacted, changes are refused`);
}
