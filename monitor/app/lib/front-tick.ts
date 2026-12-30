// Once a day, while the protection service in front is switched on and is Cloudflare: fetch the networks it publishes and hand
// them to the agent, which refuses a list that looks unlike the one in force. Without an answer the last list stays. Started
// once per process from instrumentation.ts, not in demo mode. A change goes into the action log (actor "Cordon").
import type { DtAgentFn } from './detect-run.ts';
import { fetchText, type Fetch } from './front-check.ts';
import { FRONT_AGENT, readFront } from './front-run.ts';
import { splitNets } from './front.ts';

export const RANGE_URLS = ['https://www.cloudflare.com/ips-v4', 'https://www.cloudflare.com/ips-v6'] as const;
const DAY_MS = 86400000, RETRY_MS = 3600000, FIRST_MS = 90000;
export interface RangeDeps {
  agent: DtAgentFn; get: Fetch; log: (line: string) => void;
  audit: (actor: string, action: string, target: string | null, reason: string | null, ok: boolean, detail?: string | null) => void;
}
/** → false when it should be tried again soon */
export async function refreshRanges(x: RangeDeps): Promise<boolean> {
  const v = await readFront(x.agent);
  if (typeof v === 'string') return false;
  if (!v.set.enabled || v.set.provider !== 'cloudflare') return true;
  let nets: string[];
  try { nets = (await Promise.all(RANGE_URLS.map((u) => x.get(u, AbortSignal.timeout(20000))))).flatMap(splitNets); } catch { x.log('[front] networks of the service could not be fetched'); return false; }
  const r = await x.agent('POST', FRONT_AGENT.ranges, { nets, meta: { by: 'Cordon' } }, FRONT_AGENT.writeMs);
  if (!r.ok) {
    x.log(`[front] networks of the service refused: agent answered ${r.status}`);
    if (r.status === 422) x.audit('Cordon', 'Networks of the protection service', null, null, false, 'the fetched list differs too much from the one in force');
    return r.status === 422;
  }
  if (r.data.changed === true) x.audit('Cordon', 'Networks of the protection service', `${r.data.before} → ${r.data.now}`, null, true, null);
  return true;
}

const g = globalThis as { __cordonFront?: boolean };
export function startFrontRanges(): void {
  if (g.__cordonFront) return;
  g.__cordonFront = true;
  const run = async () => {
    let ok = false;
    try {
      const [{ audit }, { agent }] = await Promise.all([import('./audit'), import('./control')]);
      ok = await refreshRanges({ agent, audit, get: fetchText, log: (l) => console.warn(l) });
    } catch (e) { console.error('[front] check failed:', e instanceof Error ? e.name : 'error'); }
    setTimeout(run, ok ? DAY_MS : RETRY_MS).unref?.();
  };
  setTimeout(run, FIRST_MS).unref?.();
}
