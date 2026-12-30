// The automatic of the attack protection: looks every 10 s at the requests of the last minute and asks the agent for the
// attack mode when they pass the threshold (lib/protect.ts, decide). Started once per process from instrumentation.ts, not in
// demo mode. The agent ends the mode by itself, so a dashboard that is gone never leaves it on. Switching it on goes into the
// action log (actor "Cordon"), as does its end.
import type { DatabaseSync } from 'node:sqlite';
import type { DtAgentFn } from './detect-run.ts';
import { CHECK_MS, decide, type ProtectView } from './protect.ts';
import { AUTO_MIN } from './protect-limits.ts';
import { PROTECT_AGENT } from './protect-run.ts';
import { requestsLastMinute } from './protect-traffic.ts';

export interface AutoState { hot: number; running: boolean; error: string | null }
export interface AutoDeps {
  read: () => ProtectView | null; d: () => DatabaseSync; agent: DtAgentFn; now: () => number;
  audit: (actor: string, action: string, target: string | null, reason: string | null, ok: boolean, detail?: string | null) => void;
  log: (line: string) => void;
}
/** one look; `st` is kept between looks */
export async function protectLook(st: AutoState, x: AutoDeps): Promise<void> {
  const v = x.read();
  if (!v) { st.hot = 0; return; }
  // paused = switched off by hand, which the action log has already
  const auto = v.attack?.auto === true;
  if (st.running && !v.attack && !v.pausedUntil) x.audit('Cordon', 'Attack mode off', 'automatic', null, true, null);
  st.running = auto;
  if (!v.set.auto) { st.hot = 0; return; }
  const now = x.now(), n = requestsLastMinute(x.d(), now);
  const { act, hot } = decide(v, n, st.hot, now);
  st.hot = hot;
  if (!act) return;
  const r = await x.agent('POST', PROTECT_AGENT.attack, { on: true, auto: true, minutes: AUTO_MIN, meta: { by: 'Cordon' } }, PROTECT_AGENT.writeMs);
  const ok = r.ok && r.data.ok !== false;
  const error = ok ? null : `agent answered ${r.status}`;
  if (act === 'start' && ok && (r.data.attack as { auto?: unknown } | null | undefined)?.auto === true) {
    st.running = true;
    x.audit('Cordon', 'Attack mode on', `${n} requests in one minute`, null, true, `threshold ${v.set.perMinute}`);
  }
  if (error && error !== st.error) {
    x.audit('Cordon', 'Attack mode on', `${n} requests in one minute`, null, false, error);
    x.log(`[protect] attack mode could not be switched on: ${error}`);
  }
  st.error = error;
}

type G = { __cordonProtect?: { busy: boolean; timer: ReturnType<typeof setInterval> } };
const g = globalThis as G;
export function startProtect(): void {
  if (g.__cordonProtect) return;
  const st: AutoState = { hot: 0, running: false, error: null };
  const timer = setInterval(async () => {
    const me = g.__cordonProtect;
    if (!me || me.busy) return;
    me.busy = true;
    try {
      const [{ db }, { audit }, { agent }, { readProtectFile }] = await Promise.all([import('./db'), import('./audit'), import('./control'), import('./protect-file')]);
      await protectLook(st, { read: readProtectFile, d: db, agent, now: Date.now, audit, log: (l) => console.warn(l) });
    } catch (e) { console.error('[protect] check failed:', e instanceof Error ? e.name : 'error'); }
    finally { me.busy = false; }
  }, CHECK_MS);
  timer.unref?.();
  g.__cordonProtect = { busy: false, timer };
}
