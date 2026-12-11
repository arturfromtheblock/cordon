// Country filter as chosen (control/geo.policy, written by the agent) and as applied (first line of geo/allow.conf,
// written by geo-update.sh in the nginx container). Both folders are shared with other containers – read without
// following links and without blocking (lib/safe-file.ts).
import fs from 'node:fs';
import path from 'node:path';
import { CORDON_CONTROL, CORDON_GEO } from './paths.ts';
import { readRegularFileSync, SAFE_READ_FLAGS } from './safe-file.ts';
import { parseGeoHeader, parseGeoPolicy, type GeoApplied, type GeoPolicy } from './geo-policy.ts';

export function readGeoPolicy(): GeoPolicy | null {
  try { return parseGeoPolicy(readRegularFileSync(path.join(CORDON_CONTROL, 'geo.policy'), 8192)); } catch { return null; }
}

/** only the first line – the list itself can be several megabytes.
 *  'unavailable' = the geo folder is not mounted or not readable (the monitor cannot tell what nginx uses),
 *  null = readable, but no country list reported yet */
export function readGeoApplied(): GeoApplied | null | 'unavailable' {
  let fd: number | null = null;
  try {
    fd = fs.openSync(path.join(CORDON_GEO, 'allow.conf'), SAFE_READ_FLAGS);
    if (!fs.fstatSync(fd).isFile()) return 'unavailable';
    const buf = Buffer.alloc(2048);
    const n = fs.readSync(fd, buf, 0, buf.length, 0);
    return parseGeoHeader(buf.subarray(0, n).toString('utf8').split('\n')[0]);
  } catch (e) {
    // a missing file in a mounted folder only means "not written yet"; anything else (folder missing, no permission,
    // link, FIFO) means the state is unknown
    if ((e as NodeJS.ErrnoException).code === 'ENOENT' && isDir(CORDON_GEO)) return null;
    return 'unavailable';
  } finally { if (fd !== null) fs.closeSync(fd); }
}

function isDir(p: string): boolean {
  try { return fs.lstatSync(p).isDirectory(); } catch { return false; }
}
