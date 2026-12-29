// The saved list of local networks as the control agent wrote it (control/local-nets.txt), for the label LAN/VPN of an
// address: asked for every log line, so the file is looked at every few seconds at most. Server only, read without
// following links and without blocking (lib/safe-file.ts).
import fs from 'node:fs';
import path from 'node:path';
import { labeller, parseLocalNets } from './local-nets.ts';
import { CORDON_CONTROL } from './paths.ts';
import { readRegularFileSync } from './safe-file.ts';

export const LOCAL_NETS_CHECK_MS = 3000;
type Label = (ip: string) => 'LAN' | 'VPN' | null;
type State = { at: number; text: string | null; label: Label | null };
const g = globalThis as { __cordonLocalNets?: State };

/** the label by the saved list; null = no list saved (or not readable), the caller goes by the rules from before the list */
export function savedLabel(file = path.join(CORDON_CONTROL, 'local-nets.txt'), now = Date.now()): Label | null {
  const c = g.__cordonLocalNets;
  if (c && now >= c.at && now - c.at < LOCAL_NETS_CHECK_MS) return c.label;
  let text: string | null = null, label: Label | null = null;
  try {
    if (fs.lstatSync(file, { throwIfNoEntry: false })) text = readRegularFileSync(file, 64 * 1024);
    if (c && c.text === text) { c.at = now; return c.label; }
    if (text !== null) {
      const find = labeller(parseLocalNets(text));
      const known = new Map<string, 'LAN' | 'VPN' | null>();
      label = (ip) => {
        let l = known.get(ip);
        if (l === undefined) { l = find(ip); if (known.size > 20000) known.clear(); known.set(ip, l); }
        return l;
      };
    }
  } catch (e) {
    if (!c || c.text !== text || c.label) console.error('[local-nets] saved list not readable:', (e as Error).message);
  }
  g.__cordonLocalNets = { at: now, text, label };
  return label;
}
