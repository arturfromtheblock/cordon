// Reading files from folders other containers can write (logs and certificates: nginx; block lists and the
// Fail2Ban database: Fail2Ban). Opened once without following links and without blocking, then checked on that
// same descriptor: a FIFO planted there would otherwise block the open() forever – synchronously that stops the
// whole Next.js process, asynchronously it parks the log ingest. Pure Node, tested in test/safe-file.test.ts.
import fs from 'node:fs';

export const SAFE_READ_FLAGS = fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK;

/** Contents of a regular file (no link, FIFO, device or directory), at most maxBytes; throws otherwise */
export function readRegularFileSync(file: string, maxBytes = 16 * 1024 * 1024): string {
  const fd = fs.openSync(file, SAFE_READ_FLAGS);
  try {
    const st = fs.fstatSync(fd);
    if (!st.isFile()) throw new Error('not a regular file');
    if (st.size > maxBytes) throw new Error('file too large');
    // never more than maxBytes from the descriptor, even if the file grows after the check
    const buf = Buffer.alloc(Math.min(st.size, maxBytes) + 1);
    let off = 0;
    while (off < buf.length) {
      const n = fs.readSync(fd, buf, off, buf.length - off, off);
      if (n === 0) break;
      off += n;
    }
    if (off > maxBytes) throw new Error('file too large');
    return buf.subarray(0, off).toString('utf8');
  } finally { fs.closeSync(fd); }
}

/** true when `file` is a regular file that can be opened without following a link or blocking */
export function isRegularFileSync(file: string): boolean {
  let fd: number | null = null;
  try { fd = fs.openSync(file, SAFE_READ_FLAGS); return fs.fstatSync(fd).isFile(); } catch { return false; } finally { if (fd !== null) fs.closeSync(fd); }
}

/** Async open for streaming reads (log tailing): same flags, throws unless the descriptor is a regular file */
export async function openRegularFile(file: string): Promise<fs.promises.FileHandle> {
  const fh = await fs.promises.open(file, SAFE_READ_FLAGS);
  try {
    if (!(await fh.stat()).isFile()) throw new Error('not a regular file');
    return fh;
  } catch (e) { await fh.close(); throw e; }
}
