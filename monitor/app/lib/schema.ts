// Versioned schema steps on top of the base SCHEMA in lib/db.ts, tracked with PRAGMA user_version.
// Step N is applied exactly once, inside its own transaction, together with the version bump.
import type { DatabaseSync } from 'node:sqlite';
import { PRESETS } from './threat-presets.ts';
import { ROLLUP_SCHEMA } from './rollup.ts';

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
