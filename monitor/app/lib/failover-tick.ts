// Timer of the DNS failover: one run every 30 s (lib/failover-run.ts), started once per process from instrumentation.ts
// (not in demo mode). Runs never overlap: the "Check now" button waits for a running one. Every switch goes into the action
// log (actor "Cordon"); a new error category is logged once (category only, never the token or a remote answer).
import { db } from './db';
import { audit } from './audit';
import { httpsCall, type Http } from './failover-desec';
import { CHECK_MS, type Line } from './failover';
import { step, type StepResult } from './failover-run';
import { failoverToken, readFailoverConfig, readFailoverState, writeFailoverState } from './failover-store';

export const SWITCH_ACTION: Record<Line, string> = { main: 'DNS failover: main line', failover: 'DNS failover: failover line' };

type G = { __cordonFailover?: { running: Promise<StepResult | null> | null; lastError: string | null } };
const g = globalThis as G;

async function runOnce(force: boolean, http: Http = httpsCall): Promise<StepResult | null> {
  const d = db();
  const c = readFailoverConfig(d);
  if (!c.enabled) return null;
  const r = await step(c, failoverToken(d), readFailoverState(d), http, Date.now(), { force });
  writeFailoverState(d, r.state);
  if (r.switched) {
    const sw = r.switched;
    audit('Cordon', SWITCH_ACTION[sw.to], c.mode === 'auto' ? 'automatic' : 'set by hand', null, true, `from ${sw.from ?? 'unknown'} to ${sw.to}`);
    console.warn(`[failover] record now points at the ${sw.to} line (${sw.by})`);
  }
  const me = g.__cordonFailover;
  if (me && r.state.error !== me.lastError) {
    me.lastError = r.state.error;
    if (r.state.error) console.warn(`[failover] ${r.state.error}`);
  }
  return r;
}

/** one run now (or the result of the one already running); `force` also reads the record back */
export function failoverNow(force = true): Promise<StepResult | null> {
  const me = (g.__cordonFailover ??= { running: null, lastError: null });
  if (me.running) return me.running;
  me.running = runOnce(force).catch((e) => { console.error('[failover] run failed:', e instanceof Error ? e.name : 'error'); return null; })
    .finally(() => { me.running = null; });
  return me.running;
}

export function startFailover(): void {
  const me = (g.__cordonFailover ??= { running: null, lastError: null });
  if ((me as { timer?: unknown }).timer) return;
  const timer = setInterval(() => { if (!me.running) void failoverNow(false); }, CHECK_MS);
  timer.unref?.();
  (me as { timer?: unknown }).timer = timer;
  setTimeout(() => { if (!me.running) void failoverNow(false); }, 20_000).unref?.();
}
