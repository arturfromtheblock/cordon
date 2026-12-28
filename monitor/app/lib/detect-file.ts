// detect.json as the control agent wrote it, for readers that must not wait for the agent: the reason text "decoy path"
// in the event lists and the notification about a tripwire. Server only. The folder is written by another container:
// read without following links and without blocking (lib/safe-file.ts).
import path from 'node:path';
import { CORDON_CONTROL } from './paths.ts';
import { readRegularFileSync } from './safe-file.ts';
import { cleanDetect, type DetectView } from './detect.ts';

/** null when there is no such file (older agent, or nothing written yet) or it cannot be read */
export function readDetectFile(): DetectView | null {
  try { return cleanDetect(JSON.parse(readRegularFileSync(path.join(CORDON_CONTROL, 'detect.json'), 256 * 1024))); } catch { return null; }
}
/** the decoy paths of all sites */
export const decoyPaths = (): string[] => Object.values(readDetectFile()?.paths ?? {});
