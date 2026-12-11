// Reads the allowlist from the control agent (single source: its allowlist.json). Server side only.
import path from 'node:path';
import { agent } from './control.ts';
import { cleanEntries, type AllowEntry } from './allowlist.ts';
import { CORDON_CONTROL } from './paths.ts';
import { readRegularFileSync } from './safe-file.ts';

/** 'unavailable' when the agent cannot be reached or answers without a list – callers show "unknown", never an empty list */
export async function readAllowlist(): Promise<{ entries: AllowEntry[] } | 'unavailable'> {
  const r = await agent<{ entries?: unknown }>('GET', '/allowlist', undefined, 15000);
  if (!r.ok) return 'unavailable';
  const entries = cleanEntries(r.data);
  return entries ? { entries } : 'unavailable';
}

/** number of live entries for the navigation figures, read from the agent's file in the shared control folder (no agent
 *  call on every page); null when it cannot be read. The allowlist page itself always asks the agent. */
export function allowlistCount(): number | null {
  try {
    return cleanEntries(JSON.parse(readRegularFileSync(path.join(CORDON_CONTROL, 'allowlist.json'), 1024 * 1024)))?.length ?? null;
  } catch { return null; }
}
