// SQLite (built into Node) – one file in DATA_DIR, WAL mode, one shared handle per process
import { DatabaseSync } from 'node:sqlite';
import fs from 'node:fs';
import path from 'node:path';
import { migrate } from './schema.ts';

export const DATA_DIR = process.env.DATA_DIR || path.join(process.cwd(), 'data');

export const SCHEMA = `
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY,
  email TEXT NOT NULL UNIQUE COLLATE NOCASE,
  pw_hash TEXT NOT NULL,
  must_change INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
  id TEXT PRIMARY KEY,               -- SHA-256 of the cookie value
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  agent TEXT
);
CREATE INDEX IF NOT EXISTS sessions_user ON sessions(user_id);
CREATE TABLE IF NOT EXISTS login_failures (
  id INTEGER PRIMARY KEY,
  ts INTEGER NOT NULL,
  ip TEXT NOT NULL,
  email TEXT
);
CREATE INDEX IF NOT EXISTS login_failures_ts ON login_failures(ts);

CREATE TABLE IF NOT EXISTS requests (
  id INTEGER PRIMARY KEY,
  ts INTEGER NOT NULL,               -- ms since epoch
  ip TEXT NOT NULL,
  cc TEXT,                           -- country (ISO), LAN, VPN or NULL
  method TEXT,
  uri TEXT,
  proto TEXT,
  status INTEGER NOT NULL,
  bytes INTEGER,
  rt REAL,
  geo INTEGER,
  ban INTEGER,
  mode INTEGER,
  host TEXT,
  ua TEXT,
  uar INTEGER,                       -- user-agent rule: 0 none, 1 blocked, 2 bot check, 3 attack tool; NULL = line without the field
  bot TEXT                           -- bot check: c page shown, d refused, p passed, f forged; NULL = none
);
CREATE INDEX IF NOT EXISTS requests_ts ON requests(ts);
CREATE INDEX IF NOT EXISTS requests_ip_ts ON requests(ip, ts);
CREATE INDEX IF NOT EXISTS requests_status_ts ON requests(status, ts);
-- only turned-away requests (444, 429, 400): the WAF key figures look up "was this hit's request turned away" here (lib/waf-kpis.ts)
CREATE INDEX IF NOT EXISTS requests_rejected_ip_ts ON requests(ip, ts) WHERE status IN (444, 429, 400);

CREATE TABLE IF NOT EXISTS waf (
  id INTEGER PRIMARY KEY,
  ts INTEGER NOT NULL,
  unique_id TEXT,
  ip TEXT NOT NULL,
  cc TEXT,
  method TEXT,
  uri TEXT,
  http_code INTEGER,
  rule_id TEXT NOT NULL,
  msg TEXT,
  severity TEXT,
  data TEXT,
  matched TEXT,
  host TEXT                          -- host name of the request; NULL = stored before v1.2.3
);
CREATE INDEX IF NOT EXISTS waf_ts ON waf(ts);
CREATE INDEX IF NOT EXISTS waf_rule_ts ON waf(rule_id, ts);
CREATE INDEX IF NOT EXISTS waf_ip_ts ON waf(ip, ts);

CREATE TABLE IF NOT EXISTS f2b_events (
  id INTEGER PRIMARY KEY,
  ts INTEGER NOT NULL,
  jail TEXT NOT NULL,
  action TEXT NOT NULL,              -- ban | unban | found | restore
  ip TEXT NOT NULL,
  cc TEXT
);
CREATE INDEX IF NOT EXISTS f2b_ts ON f2b_events(ts);
CREATE INDEX IF NOT EXISTS f2b_ip_ts ON f2b_events(ip, ts);

CREATE TABLE IF NOT EXISTS nginx_errors (
  id INTEGER PRIMARY KEY,
  ts INTEGER NOT NULL,
  level TEXT NOT NULL,
  msg TEXT NOT NULL,
  client TEXT,
  modsec INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS nginx_errors_ts ON nginx_errors(ts);

CREATE TABLE IF NOT EXISTS audit (
  id INTEGER PRIMARY KEY,
  ts INTEGER NOT NULL,
  actor TEXT NOT NULL,
  action TEXT NOT NULL,
  target TEXT,
  reason TEXT,
  ok INTEGER NOT NULL,
  detail TEXT
);
CREATE INDEX IF NOT EXISTS audit_ts ON audit(ts);

CREATE TABLE IF NOT EXISTS passkeys (
  id TEXT PRIMARY KEY,               -- credential id (base64url)
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  public_key BLOB NOT NULL,
  counter INTEGER NOT NULL DEFAULT 0,
  transports TEXT,
  name TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  last_used INTEGER
);
CREATE INDEX IF NOT EXISTS passkeys_user ON passkeys(user_id);

CREATE TABLE IF NOT EXISTS webauthn_challenges (
  id TEXT PRIMARY KEY,               -- SHA-256 of the cookie value
  kind TEXT NOT NULL,                -- reg | auth
  user_id INTEGER,
  challenge TEXT NOT NULL,
  expires_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS threat_lists (
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL,
  url TEXT NOT NULL UNIQUE,
  interval_h INTEGER NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL,
  last_run INTEGER,                  -- last attempt (ms)
  last_ok INTEGER,                   -- last successful download (ms)
  last_error TEXT,
  entries INTEGER NOT NULL DEFAULT 0,
  skipped INTEGER NOT NULL DEFAULT 0,
  etag TEXT,
  last_modified TEXT
);

CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS alert_state (
  key TEXT PRIMARY KEY,
  event TEXT NOT NULL,
  subject TEXT,
  active INTEGER NOT NULL,
  since INTEGER NOT NULL,
  last_sent INTEGER,
  data TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS notifications (
  id INTEGER PRIMARY KEY,
  ts INTEGER NOT NULL,
  event TEXT NOT NULL,
  subject TEXT,
  channel_id TEXT NOT NULL,
  channel_name TEXT NOT NULL,
  kind TEXT NOT NULL,
  recovered INTEGER NOT NULL,
  attempts INTEGER NOT NULL,
  next_try INTEGER,
  result TEXT NOT NULL,              -- pending, sent, failed or held
  error TEXT,
  payload TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_notifications_ts ON notifications(ts);
CREATE INDEX IF NOT EXISTS idx_notifications_due ON notifications(result, next_try);

CREATE TABLE IF NOT EXISTS offsets (
  file TEXT PRIMARY KEY,
  ino TEXT NOT NULL,
  pos INTEGER NOT NULL
);
`;

type G = { __cordonDb?: DatabaseSync };
const g = globalThis as G;

export function db(): DatabaseSync {
  if (g.__cordonDb) return g.__cordonDb;
  fs.mkdirSync(DATA_DIR, { recursive: true });
  const file = path.join(DATA_DIR, 'monitor.db'), d = new DatabaseSync(file);
  // password hashes and the request log: for nobody else on the server (SQLite gives its side files the same mode)
  for (const f of [file, `${file}-wal`, `${file}-shm`]) try { fs.chmodSync(f, 0o600); } catch { /* not there, or a file system without modes */ }
  d.exec('PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;');
  d.exec(SCHEMA);
  migrate(d);
  g.__cordonDb = d;
  return d;
}

export type Row = Record<string, unknown>;
export type SqlValue = string | number | null | Uint8Array;
export function all<T = Row>(sql: string, ...params: SqlValue[]): T[] {
  return db().prepare(sql).all(...params) as T[];
}
export function get<T = Row>(sql: string, ...params: SqlValue[]): T | undefined {
  return db().prepare(sql).get(...params) as T | undefined;
}
export function setting(key: string): string | null {
  return get<{ value: string }>('SELECT value FROM settings WHERE key = ?', key)?.value ?? null;
}
export function setSetting(key: string, value: string | null) {
  if (value === null) run('DELETE FROM settings WHERE key = ?', key);
  else run('INSERT INTO settings(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value', key, value);
}
export function run(sql: string, ...params: SqlValue[]) {
  return db().prepare(sql).run(...params);
}
