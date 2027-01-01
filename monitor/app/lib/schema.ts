// Versioned schema steps on top of the base SCHEMA in lib/db.ts, tracked with PRAGMA user_version.
// Step N is applied exactly once, inside its own transaction, together with the version bump.
import type { DatabaseSync } from 'node:sqlite';
import { PRESETS } from './threat-presets.ts';
import { ROLLUP_SCHEMA } from './rollup.ts';
import { hideSecretValues } from './waf-redact.ts';
import { addLockColumns, addOsTables, VULN_SCHEMA } from './vulns-store.ts';
import { UPLOAD_SCHEMA } from './vulns-upload.ts';
import { WATCH_SCHEMA } from './waf-watch.ts';

export const ROLE_ADMIN = 1;
export const ROLE_OPERATOR = 2;
export const ROLE_VIEWER = 3;

type Step = (d: DatabaseSync, now: number) => void;

const STEPS: Step[] = [
  // 1: roles, user columns, session columns, invitation/reset tokens
  (d, now) => {
    d.exec(`
CREATE TABLE roles (
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL UNIQUE COLLATE NOCASE,
  permissions TEXT NOT NULL DEFAULT '[]',   -- JSON array of catalogue keys
  builtin INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);`);
    d.prepare('INSERT INTO roles VALUES (?, ?, ?, ?, ?, ?)').run(
      ROLE_ADMIN, 'Admin', '["bans","threat_lists","abuse","modes","services","ban_rules","countries","admin"]', 1, now, now);
    d.prepare('INSERT INTO roles VALUES (?, ?, ?, ?, ?, ?)').run(ROLE_OPERATOR, 'Operator', '["bans","threat_lists","abuse"]', 0, now, now);
    d.prepare('INSERT INTO roles VALUES (?, ?, ?, ?, ?, ?)').run(ROLE_VIEWER, 'Viewer', '[]', 0, now, now);
    d.exec(`
ALTER TABLE users ADD COLUMN role_id INTEGER REFERENCES roles(id);   -- NULL = no permissions
ALTER TABLE users ADD COLUMN disabled_at INTEGER;
ALTER TABLE users ADD COLUMN last_login_at INTEGER;
ALTER TABLE users ADD COLUMN last_login_ip TEXT;
UPDATE users SET role_id = ${ROLE_ADMIN};                            -- everyone who exists today is admin
CREATE INDEX users_role ON users(role_id);
ALTER TABLE sessions ADD COLUMN ip TEXT;
ALTER TABLE sessions ADD COLUMN last_seen INTEGER;
CREATE TABLE user_tokens (
  id TEXT PRIMARY KEY,                -- SHA-256 of the token
  kind TEXT NOT NULL CHECK (kind IN ('invite','reset')),
  email TEXT NOT NULL COLLATE NOCASE,
  user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,   -- reset only
  role_id INTEGER REFERENCES roles(id),                      -- invite only
  created_by TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  used_at INTEGER
);
CREATE INDEX user_tokens_email ON user_tokens(email);
CREATE INDEX user_tokens_user ON user_tokens(user_id);`);
  },
  // 2: per-person activity (users-admin activity(): actor = ? COLLATE NOCASE ORDER BY ts) – the index carries the
  //    column's lookup collation, otherwise SQLite would scan the whole audit table
  (d) => {
    d.exec('CREATE INDEX audit_actor_ts ON audit(actor COLLATE NOCASE, ts);');
  },
  // 3: allowlist flags of a request (access log `allow=`; NULL = not allowlisted or logged before the field existed).
  //    A nullable column without default is a metadata-only change in SQLite – no table rewrite. The base SCHEMA always
  //    creates `requests` before migrating; a database without it (tests of the user steps) has nothing to extend.
  (d) => {
    if (d.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'requests'").get()) d.exec('ALTER TABLE requests ADD COLUMN allow TEXT;');
  },
  // 4: ModSecurity lines in the nginx error log that start with "[client …] ModSecurity:" were stored as plain nginx
  //    errors (modsec = 0) and showed up under "nginx errors". Mark them like the parser now does; the WAF hits
  //    themselves come from the audit log.
  (d) => {
    if (d.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'nginx_errors'").get()) {
      d.exec("UPDATE nginx_errors SET modsec = 1 WHERE modsec = 0 AND (msg LIKE 'ModSecurity: %' OR (msg LIKE '[client %] ModSecurity: %' AND instr(msg, '] ModSecurity: ') <= 66));");
    }
  },
  // 5: the Tor exit node list is on by default (new and existing installs, once): added unless its address is already
  //    there; it can be switched off or deleted on Threat lists like any other list
  (d, now) => {
    if (!d.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'threat_lists'").get()) return;
    const tor = PRESETS.find((p) => p.id === 'tor');
    if (!tor) return;
    d.prepare('INSERT INTO threat_lists(name, url, interval_h, enabled, created_at) VALUES (?, ?, ?, 1, ?) ON CONFLICT(url) DO NOTHING')
      .run(tor.name, tor.url, tor.interval_h, now);
  },
  // 6: user-agent rule and bot check of a request (access log `uar=` / `bot=`; NULL = no such field on the line, for
  //    bot also "no check"). Nullable columns without default: metadata only, no table rewrite. The base SCHEMA creates
  //    them for a new database, so each is added only where it is missing.
  (d) => {
    if (!d.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'requests'").get()) return;
    const have = new Set((d.prepare('PRAGMA table_info(requests)').all() as { name: string }[]).map((c) => c.name));
    if (!have.has('uar')) d.exec('ALTER TABLE requests ADD COLUMN uar INTEGER;');
    if (!have.has('bot')) d.exec('ALTER TABLE requests ADD COLUMN bot TEXT;');
  },
  // 7: hourly sums of the request log for the long ranges of the overview (lib/rollup.ts). Only creates the empty
  //    tables (safe to run twice) – they are filled bit by bit while the monitor runs, so the start is not held up by a
  //    large request log.
  (d) => {
    d.exec(ROLLUP_SCHEMA);
  },
  // 8: Cordon 1.0 – the stack's names changed from edge-* to cordon-* (the one-time switch renames the log files, the
  //    mounts moved from /edge/… to /cordon/…). Read positions keep their place (same inode, new path), the ban history
  //    and the alert state follow the new jail and container names. Rows of a fresh database are untouched.
  (d) => {
    const has = (t: string) => !!d.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?").get(t);
    if (has('offsets')) {
      const rows = d.prepare("SELECT file FROM offsets WHERE file LIKE '/edge/%'").all() as { file: string }[];
      const del = d.prepare('DELETE FROM offsets WHERE file = ?');
      const move = d.prepare('UPDATE offsets SET file = ? WHERE file = ?');
      for (const { file } of rows) {
        const to = cordonLogPath(file);
        // a position already saved under the new path wins (the new monitor ran before the step) – keep only that one
        if (d.prepare('SELECT 1 FROM offsets WHERE file = ?').get(to)) del.run(file); else move.run(to, file);
      }
    }
    if (has('f2b_events')) d.exec(`UPDATE f2b_events SET jail = 'cordon-' || substr(jail, 6) WHERE jail IN (${OLD_JAILS})`);
    if (has('alert_state')) {
      for (const c of OLD_CONTAINERS) {
        const n = `cordon-${c.slice(5)}`;
        d.prepare('DELETE FROM alert_state WHERE key = ?').run(`service_down|${n}`);
        d.prepare('UPDATE alert_state SET key = ?, subject = ? WHERE key = ?').run(`service_down|${n}`, n, `service_down|${c}`);
      }
    }
  },
  // 9: the action log on Control needs its own permission (`action_log`). Before, every signed-in person saw it, so
  //    every existing role gets the permission once – nothing changes until an admin takes it away. Roles created
  //    later start without it. A role whose stored list is not a JSON array is left as it is (it has no permissions).
  (d) => {
    if (!d.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'roles'").get()) return;
    const rows = d.prepare('SELECT id, permissions FROM roles').all() as { id: number; permissions: string }[];
    const set = d.prepare('UPDATE roles SET permissions = ? WHERE id = ?');
    for (const r of rows) {
      let v: unknown;
      try { v = JSON.parse(r.permissions); } catch { continue; }
      if (!Array.isArray(v) || v.includes('action_log')) continue;
      set.run(JSON.stringify([...v, 'action_log']), r.id);
    }
  },
  // 10: WAF hits stored before v1.1.2 may quote the value of a cookie, a sign-in header or a password field. The parser
  //     hides them now; the same is done once for the stored rows. secure_delete: the old text is overwritten in the
  //     file, not only released.
  (d) => {
    if (!d.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'waf'").get()) return;
    d.exec('PRAGMA secure_delete = ON');
    const set = d.prepare('UPDATE waf SET data = ?, matched = ? WHERE id = ?');
    const page = d.prepare('SELECT id, data, matched FROM waf WHERE id > ? ORDER BY id LIMIT 5000');
    for (let last = -1; ;) {
      const rows = page.all(last) as { id: number; data: string | null; matched: string | null }[];
      if (!rows.length) break;
      for (const r of rows) {
        const h = hideSecretValues(r.data, r.matched);
        if (h.data !== r.data || h.matched !== r.matched) set.run(h.data, h.matched, r.id);
      }
      last = rows[rows.length - 1].id;
    }
    d.exec('PRAGMA secure_delete = OFF');
  },
  // 11: "sign in only with a passkey" per role (lib/passkey-rule.ts), off everywhere. sessions.method: how the session was
  //     opened ('password' | 'passkey'; NULL = before this step, counts as password).
  (d) => {
    if (!d.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'roles'").get()) return;
    const has = (t: string, c: string) => (d.prepare(`PRAGMA table_info(${t})`).all() as { name: string }[]).some((x) => x.name === c);
    if (!has('roles', 'passkey_only')) d.exec('ALTER TABLE roles ADD COLUMN passkey_only INTEGER NOT NULL DEFAULT 0;');
    if (!has('sessions', 'method')) d.exec('ALTER TABLE sessions ADD COLUMN method TEXT;');
  },
  // 12: a channel that hears about stopped services also hears about missing backups (new event, v1.1.2)
  (d) => {
    if (!d.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'settings'").get()) return;
    const row = d.prepare("SELECT value FROM settings WHERE key = 'notify_channels'").get() as { value: string } | undefined;
    let list: unknown;
    try { list = JSON.parse(row?.value ?? ''); } catch { return; }
    if (!Array.isArray(list)) return;
    for (const c of list) {
      if (Array.isArray(c?.events) && c.events.includes('service_down') && !c.events.includes('backup_overdue')) c.events.push('backup_overdue');
    }
    d.prepare("UPDATE settings SET value = ? WHERE key = 'notify_channels'").run(JSON.stringify(list));
  },
  // 13: known vulnerabilities in the apps behind Cordon (lib/vulns-store.ts): empty tables, filled by the first check. A
  //     channel that hears about stopped services or new versions also hears about them, one that hears about stopped services
  //     also about a refused firewall update (new events, v1.1.3). v1.1.2 ignores all of it.
  (d) => {
    d.exec(VULN_SCHEMA);
    if (!d.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'settings'").get()) return;
    const row = d.prepare("SELECT value FROM settings WHERE key = 'notify_channels'").get() as { value: string } | undefined;
    let list: unknown;
    try { list = JSON.parse(row?.value ?? ''); } catch { return; }
    if (!Array.isArray(list)) return;
    for (const c of list) {
      if (Array.isArray(c?.events) && c.events.includes('service_down') && !c.events.includes('waf_update_failed')) c.events.push('waf_update_failed');
      if (Array.isArray(c?.events) && (c.events.includes('service_down') || c.events.includes('update_available')) && !c.events.includes('app_vulnerability')) c.events.push('app_vulnerability');
    }
    d.prepare("UPDATE settings SET value = ? WHERE key = 'notify_channels'").run(JSON.stringify(list));
  },
  // 14: hits only the watch level of the WAF noticed (lib/waf-watch.ts): an empty table. A channel that hears about stopped
  //     services also hears about a used tripwire (new event, v1.2.0). v1.1.4 ignores both.
  (d) => {
    d.exec(WATCH_SCHEMA);
    if (!d.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'settings'").get()) return;
    const row = d.prepare("SELECT value FROM settings WHERE key = 'notify_channels'").get() as { value: string } | undefined;
    let list: unknown;
    try { list = JSON.parse(row?.value ?? ''); } catch { return; }
    if (!Array.isArray(list)) return;
    for (const c of list) {
      if (Array.isArray(c?.events) && c.events.includes('service_down') && !c.events.includes('tripwire_hit')) c.events.push('tripwire_hit');
    }
    d.prepare("UPDATE settings SET value = ? WHERE key = 'notify_channels'").run(JSON.stringify(list));
  },
  // 15: sign-in from a new country (lib/login-country.ts) and log forwarding (lib/forward-store.ts). login_countries: cc '' = own
  //     network, alerted/ip = when and from where the country was last found to be new. site_signins: sign-ins on sites, written
  //     only while they are forwarded. A channel that hears about stopped services also hears about the two new events (v1.2.0).
  (d) => {
    d.exec(`
CREATE TABLE IF NOT EXISTS login_countries (
  site TEXT NOT NULL, cc TEXT NOT NULL, first INTEGER NOT NULL, last INTEGER NOT NULL, alerted INTEGER, ip TEXT,
  PRIMARY KEY (site, cc)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS site_signins (
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, site TEXT NOT NULL, host TEXT NOT NULL, ip TEXT NOT NULL, cc TEXT,
  status INTEGER NOT NULL, ok INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS site_signins_ts ON site_signins(ts);`);
    if (!d.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'settings'").get()) return;
    const row = d.prepare("SELECT value FROM settings WHERE key = 'notify_channels'").get() as { value: string } | undefined;
    let list: unknown;
    try { list = JSON.parse(row?.value ?? ''); } catch { return; }
    if (!Array.isArray(list)) return;
    for (const c of list) {
      if (!Array.isArray(c?.events) || !c.events.includes('service_down')) continue;
      for (const e of ['login_new_country', 'forward_failed']) if (!c.events.includes(e)) c.events.push(e);
    }
    d.prepare("UPDATE settings SET value = ? WHERE key = 'notify_channels'").run(JSON.stringify(list));
  },
  // 16: host name of a WAF hit (lib/method-refusals.ts), written by ModSecurity into the audit log. Nullable without
  //     default: metadata only, no table rewrite. v1.2.2 ignores the column.
  (d) => {
    if (!d.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'waf'").get()) return;
    if (!(d.prepare('PRAGMA table_info(waf)').all() as { name: string }[]).some((c) => c.name === 'host')) d.exec('ALTER TABLE waf ADD COLUMN host TEXT;');
  },
  // 17: lockfiles for the vulnerability check (lib/vulns-upload.ts, addLockColumns). v1.2.4 ignores the new columns.
  (d) => { d.exec(VULN_SCHEMA); addLockColumns(d); d.exec(UPLOAD_SCHEMA); },
  // 18: webhook paths (lib/hook-senders.ts): senders seen there, and requests.edge = the proxy answered itself. Nullable without
  //     default: metadata only, no table rewrite. The two new events are off everywhere until a channel asks for them. v1.2.5
  //     ignores all of it.
  (d) => {
    d.exec(`CREATE TABLE IF NOT EXISTS hook_senders (
  site TEXT NOT NULL, path TEXT NOT NULL, ip TEXT NOT NULL, cc TEXT, first INTEGER NOT NULL, last INTEGER NOT NULL, alerted INTEGER,
  PRIMARY KEY (site, path, ip)
) WITHOUT ROWID;`);
    if (!d.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'requests'").get()) return;
    if (!(d.prepare('PRAGMA table_info(requests)').all() as { name: string }[]).some((c) => c.name === 'edge')) d.exec('ALTER TABLE requests ADD COLUMN edge INTEGER;');
  },
  // 19: the dashboard's own domain (lib/access.ts). via/rp: null = every way there was before, else the domain a session was
  //     opened under or a passkey was made for. Nullable without default. v1.2.6 ignores all of it: it would count a passkey
  //     of the domain as one, but cannot be reached under that domain.
  (d) => {
    const add = (table: string, col: string) => {
      if (!d.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?").get(table)) return;
      if (!(d.prepare(`PRAGMA table_info(${table})`).all() as { name: string }[]).some((c) => c.name === col)) d.exec(`ALTER TABLE ${table} ADD COLUMN ${col} TEXT;`);
    };
    add('sessions', 'via'); add('passkeys', 'rp');
    d.exec(`CREATE TABLE IF NOT EXISTS access_links (
  id TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, host TEXT NOT NULL,
  created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, used_at INTEGER
);`);
  },
  // 20: complete export of the settings (lib/transfer-run.ts): a channel that hears about failed sign-ins also hears about it.
  //     v1.2.6 drops the unknown event.
  (d) => {
    if (!d.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'settings'").get()) return;
    const row = d.prepare("SELECT value FROM settings WHERE key = 'notify_channels'").get() as { value: string } | undefined;
    let list: unknown;
    try { list = JSON.parse(row?.value ?? ''); } catch { return; }
    if (!Array.isArray(list)) return;
    for (const c of list) if (Array.isArray(c?.events) && c.events.includes('login_failures') && !c.events.includes('secrets_exported')) c.events.push('secrets_exported');
    d.prepare("UPDATE settings SET value = ? WHERE key = 'notify_channels'").run(JSON.stringify(list));
  },
  // 21: packages of the operating system for the vulnerability check (lib/vulns-store.ts). v1.2.6 ignores the column and the table.
  (d) => addOsTables(d),
];

const OLD_JAILS = ['probe', 'notfound', 'limit', 'auth', 'modsec', 'trap', 'recidive'].map((j) => `'edge-${j}'`).join(', ');
const OLD_CONTAINERS = ['edge-nginx', 'edge-fail2ban', 'edge-acme', 'edge-monitor', 'edge-control'];
/** /edge/logs/edge.access.log → /cordon/logs/cordon.access.log (folder and file names of the stack before Cordon 1.0) */
export function cordonLogPath(file: string): string {
  if (!file.startsWith('/edge/')) return file;
  return `/cordon/${file.slice(6)}`.replace(/\/edge([.-])([^/]*)$/, '/cordon$1$2');
}

export const SCHEMA_VERSION = STEPS.length;

const readVersion = (d: DatabaseSync) => (d.prepare('PRAGMA user_version').get() as { user_version: number }).user_version;

/** Applies all pending steps; returns the resulting user_version. Safe against concurrent starters. */
export function migrate(d: DatabaseSync, now: number = Date.now()): number {
  for (let v = 0; v < STEPS.length; v++) {
    if (readVersion(d) > v) continue; // cheap check; re-checked under the write lock below
    d.exec('BEGIN IMMEDIATE');
    try {
      // another process may have applied this step while we waited for the lock
      if (readVersion(d) <= v) {
        STEPS[v](d, now);
        d.exec(`PRAGMA user_version = ${v + 1}`);
      }
      d.exec('COMMIT');
    } catch (e) {
      try { d.exec('ROLLBACK'); } catch { /* keep the original error */ }
      throw e;
    }
  }
  return readVersion(d);
}
