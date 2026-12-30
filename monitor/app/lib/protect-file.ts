// protect.json as the control agent wrote it, for readers that must not wait for the agent: the automatic (every 10 s), the
// hint in the header and the notification. Server only; read without following links (lib/safe-file.ts).
import path from 'node:path';
import { CORDON_CONTROL } from './paths.ts';
import { readRegularFileSync } from './safe-file.ts';
import { cleanProtect, protectDefaultView, type ProtectView } from './protect.ts';

/** the defaults when nothing was saved yet; null when the file cannot be read (nothing is known then) */
export function readProtectFile(now: number = Date.now()): ProtectView | null {
  try { return cleanProtect(JSON.parse(readRegularFileSync(path.join(CORDON_CONTROL, 'protect.json'), 256 * 1024)), now); } catch (e) {
    return (e as NodeJS.ErrnoException | null)?.code === 'ENOENT' ? protectDefaultView() : null;
  }
}
