// Timer of the vulnerability check: looks every 10 minutes whether something is due (lib/vulns-run.ts), started once per
// process from instrumentation.ts (not in demo mode). Runs never overlap. The agent has no internet access and only says
// what is installed; the questions to OSV.dev and the list of CISA go out from here.
import { db } from './db';
import { agent } from './control';
import { parseSoftware } from './vulns';
import { safeFetch } from './vulns-osv';
import { runCheck } from './vulns-run';
import { vulnCheckOn } from './vulns-store';

const TICK_MS = 10 * 60_000;
const FIRST_MS = 90_000;
/** the agent reads up to 200 small files per app, a few at a time */
const AGENT_MS = 180_000;

type G = { __cordonVulns?: { busy: boolean; seen: Set<string>; tick?: () => Promise<void> } };
const g = globalThis as G;

export function startVulnCheck(): void {
  if (g.__cordonVulns) return;
  const me: NonNullable<G['__cordonVulns']> = { busy: false, seen: new Set() };
  g.__cordonVulns = me;
  const tick = async () => {
    if (me.busy || !vulnCheckOn(db())) return;
    me.busy = true;
    try {
      await runCheck({
        d: db(),
        software: async () => { const r = await agent('GET', '/software', undefined, AGENT_MS); return r.ok ? parseSoftware(r.data) : null; },
        fetch: safeFetch(),
        // the same failure once, not every half hour
        log: (l) => { if (me.seen.size > 100) me.seen.clear(); if (!me.seen.has(l)) { me.seen.add(l); console.warn(l); } },
      }, Date.now());
    } catch (e) {
      console.error('[vulns] run failed:', e instanceof Error ? e.name : 'error');
    } finally { me.busy = false; }
  };
  me.tick = tick;
  setInterval(() => void tick(), TICK_MS).unref?.();
  setTimeout(() => void tick(), FIRST_MS).unref?.();
}

/** after an upload: looks at once instead of within ten minutes; while a run is going on, the next look takes it */
export const kickVulnCheck = (): void => { void g.__cordonVulns?.tick?.(); };
