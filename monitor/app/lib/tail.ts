// Reads new lines from growing log files and remembers the position in the database.
// Rotation (watch.sh: file.log → file.log.1, new file.log) is detected via the inode:
// the rest of the old file is read from ".1", then reading continues in the new file at 0.
import fs from 'node:fs/promises';
import { get, run } from './db';
import { openRegularFile } from './safe-file';

const CHUNK = 4 * 1024 * 1024;

async function statOrNull(f: string) {
  try { return await fs.stat(f); } catch { return null; }
}

/** Reads from pos to end of file (at most maxBytes) and returns complete lines + the new position */
async function readFrom(file: string, pos: number, maxBytes: number): Promise<{ lines: string[]; pos: number; more: boolean }> {
  // the log folder is writable by nginx: no links, no FIFOs (a FIFO would park the ingest loop for good)
  const fh = await openRegularFile(file);
  try {
    const { size } = await fh.stat();
    if (pos >= size) return { lines: [], pos, more: false };
    const len = Math.min(size - pos, maxBytes);
    const buf = Buffer.alloc(len);
    const { bytesRead } = await fh.read(buf, 0, len, pos);
    const nl = buf.lastIndexOf(0x0a, bytesRead - 1);
    if (nl < 0) {
      // line longer than the block (huge audit entry) – skip it so reading continues
      if (bytesRead === maxBytes) return { lines: [], pos: pos + bytesRead, more: true };
      return { lines: [], pos, more: false };
    }
    const text = buf.subarray(0, nl).toString('utf8');
    const newPos = pos + nl + 1;
    return { lines: text.split('\n').filter((l) => l.length > 0), pos: newPos, more: newPos < size };
  } finally {
    await fh.close();
  }
}

/**
 * Processes new lines of `file`. `handle` is called per block and stores in the same transaction that then also
 * saves the position – so nothing is duplicated or lost after a restart.
 */
export async function tailOnce(file: string, handle: (lines: string[]) => void, budget = 32 * 1024 * 1024): Promise<number> {
  const cur = await statOrNull(file);
  if (!cur) return 0;
  const ino = String(cur.ino);
  const saved = get<{ ino: string; pos: number }>('SELECT ino, pos FROM offsets WHERE file = ?', file);
  let total = 0;

  const commit = (lines: string[], f: string, inoVal: string, pos: number) => {
    run('BEGIN');
    try {
      if (lines.length) handle(lines);
      run('INSERT INTO offsets(file, ino, pos) VALUES(?,?,?) ON CONFLICT(file) DO UPDATE SET ino = excluded.ino, pos = excluded.pos', f, inoVal, pos);
      run('COMMIT');
    } catch (e) {
      run('ROLLBACK');
      throw e;
    }
    total += lines.length;
  };

  // 1. first run or rotation: the older file (.1) first
  if (!saved || saved.ino !== ino) {
    const old = await statOrNull(`${file}.1`);
    let startOld: number | null = null;
    if (!saved && old) startOld = 0;
    else if (saved && old && String(old.ino) === saved.ino) startOld = saved.pos;
    if (startOld !== null && old) {
      let pos = startOld, more = true;
      while (more && budget > 0) {
        const r = await readFrom(`${file}.1`, pos, CHUNK);
        budget -= r.pos - pos;
        // only switch to the new file once .1 is done – until then the old inode stays current
        commit(r.lines, file, r.more ? String(old.ino) : ino, r.more ? r.pos : 0);
        pos = r.pos; more = r.more;
      }
      if (more) return total; // rest in the next run
    } else {
      commit([], file, ino, 0);
    }
  }

  // 2. current file
  const now = get<{ ino: string; pos: number }>('SELECT ino, pos FROM offsets WHERE file = ?', file)!;
  let pos = now.ino === ino ? now.pos : 0;
  if (cur.size < pos) pos = 0; // truncated
  let more = true;
  while (more && budget > 0) {
    const r = await readFrom(file, pos, CHUNK);
    budget -= r.pos - pos;
    if (r.pos === pos && !r.lines.length) break;
    commit(r.lines, file, ino, r.pos);
    pos = r.pos; more = r.more;
  }
  return total;
}
