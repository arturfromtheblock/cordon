// Fail2Ban database (written by the Fail2Ban container, shared folder). SQLite cannot be handed a checked descriptor:
// given /proc/self/fd/N it resolves the link back to the path and opens the file and "<db>-journal" again by name,
// blocking and without a type check – a FIFO planted there stops the whole dashboard. So the bytes are read through
// one checked descriptor into a private copy (fresh 0700 folder in the container's own tmpfs) and SQLite only ever
// sees that copy. The result is cached until the file changes. Pure Node, tested in test/f2b-db.test.ts.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { SAFE_READ_FLAGS } from './safe-file.ts';

export interface Bip { ip: string; name: string; timeofban: number; bantime: number; bancount: number }

const MAX_BYTES = 64 * 1024 * 1024;
const MAX_ROWS = 200000;

/** The copy's schema comes from the Fail2Ban container too: only a plain table "bips" is read. A view (or generated
 *  columns) would let the file run any amount of SQL inside the dashboard's process – a recursive view in a 4 KiB file
 *  keeps the synchronous query busy for days (audit run 5). */
export function plainBipsTable(d: DatabaseSync): boolean {
  const rows = d.prepare("SELECT type, sql FROM sqlite_schema WHERE name = 'bips' COLLATE NOCASE").all() as { type?: unknown; sql?: unknown }[];
  if (rows.length !== 1 || rows[0].type !== 'table' || typeof rows[0].sql !== 'string') return false;
  const sql = rows[0].sql;
  return /^\s*CREATE\s+TABLE\b/i.test(sql) && !/\bGENERATED\b|\bAS\s*\(/i.test(sql);
}
const g = globalThis as { __cordonF2bDb?: { key: string; map: Map<string, Bip> } };

/** bytes of a regular file read through one descriptor (no link, no FIFO); null when it changed while reading */
function snapshot(file: string): { key: string; buf: Buffer } | { key: string; buf: null } | null {
  const fd = fs.openSync(file, SAFE_READ_FLAGS);
  try {
    const st = fs.fstatSync(fd);
    if (!st.isFile() || st.size > MAX_BYTES) return null;
    const key = `${st.dev}:${st.ino}:${st.size}:${st.mtimeMs}`;
    if (g.__cordonF2bDb?.key === key) return { key, buf: null };
    const buf = Buffer.alloc(st.size);
    let off = 0;
    while (off < buf.length) {
      const n = fs.readSync(fd, buf, off, buf.length - off, off);
      if (n === 0) break;
      off += n;
    }
    const after = fs.fstatSync(fd);
    // written to while copying – skip this round instead of parsing a torn copy
    if (off !== st.size || after.size !== st.size || after.mtimeMs !== st.mtimeMs) return null;
    return { key, buf };
  } finally { fs.closeSync(fd); }
}

function query(buf: Buffer): Map<string, Bip> {
  const map = new Map<string, Bip>();
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cordon-f2b-copy-'));
  let d: DatabaseSync | null = null;
  try {
    const copy = path.join(dir, 'fail2ban.sqlite3');
    const fd = fs.openSync(copy, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW, 0o600);
    try { fs.writeSync(fd, buf); } finally { fs.closeSync(fd); }
    d = new DatabaseSync(copy, { readOnly: true });
    if (!plainBipsTable(d)) return map;
    // newest first, bounded; walked backwards so the newest entry per address wins
    // Fail2Ban names the jail column "jail" (bips: ip, jail, timeofban, bantime, bancount, data); asking for "name" made
    // every read fail, so ban lengths and end times were never shown. Older test fixtures used "name" – both are read.
    const cols = new Set((d.prepare('PRAGMA table_info(bips)').all() as { name: string }[]).map((c) => c.name));
    const jail = cols.has('jail') ? 'jail' : cols.has('name') ? 'name' : null;
    if (!jail) return map;
    const rows = d.prepare(`SELECT ip, ${jail} AS name, timeofban, bantime, bancount FROM bips ORDER BY timeofban DESC LIMIT ?`).all(MAX_ROWS) as unknown as Bip[];
    for (let i = rows.length - 1; i >= 0; i--) map.set(rows[i].ip, rows[i]);
  } finally {
    try { d?.close(); } catch {}
    fs.rmSync(dir, { recursive: true, force: true });
  }
  return map;
}

/** IP → newest Fail2Ban ban; empty when the database is missing, not a regular file, too large, changing or unreadable */
export function readF2bBans(file: string): Map<string, Bip> {
  try {
    const s = snapshot(file);
    if (!s) return new Map();
    if (!s.buf) return g.__cordonF2bDb!.map;
    const map = query(s.buf);
    g.__cordonF2bDb = { key: s.key, map };
    return map;
  } catch {
    return new Map(); // locked, other schema, not a database – callers fall back to the log
  }
}
