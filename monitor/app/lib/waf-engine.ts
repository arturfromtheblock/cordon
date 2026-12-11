// The ModSecurity engine the edge really runs with: agent GET /stack → current.MODSEC_RULE_ENGINE (docker inspect of
// the nginx container). Cached for 60 s (a failed read for 10 s) and one read at a time, so the overview and the
// firewall page do not ask Docker on every load. null = unknown (agent not reachable, nginx missing) – callers must
// never present that as "On". In demo mode lib/control.ts answers with the demo value.
import type { AgentFn } from './sites-client.ts';

export type WafEngine = 'On' | 'DetectionOnly' | null;
const OK_MS = 60000;
const FAIL_MS = 10000;
const READ_MS = 5000;

/** the engine from a GET /stack answer, null when missing or not one of the two values */
export function engineOf(data: unknown): WafEngine {
  const cur = data && typeof data === 'object' ? (data as { current?: unknown }).current : null;
  const v = cur && typeof cur === 'object' ? (cur as Record<string, unknown>).MODSEC_RULE_ENGINE : null;
  return v === 'On' || v === 'DetectionOnly' ? v : null;
}

type Cache = { at: number; ttl: number; value: WafEngine };
type G = { __cordonWafEngine?: Cache; __cordonWafEngineRead?: Promise<WafEngine> };
const g = globalThis as G;

/** forget the cached value (tests) */
export function resetWafEngine() { g.__cordonWafEngine = undefined; g.__cordonWafEngineRead = undefined; }

/** the engine in effect (cached); `agentFn` is injected by the caller (lib/control.ts agent) */
export async function wafEngine(agentFn: AgentFn, now = Date.now()): Promise<WafEngine> {
  const c = g.__cordonWafEngine;
  if (c && now - c.at < c.ttl) return c.value;
  if (g.__cordonWafEngineRead) return g.__cordonWafEngineRead;
  const read = (async () => {
    let value: WafEngine = null;
    try {
      const r = await agentFn('GET', '/stack', undefined, READ_MS);
      value = r.ok ? engineOf(r.data) : null;
    } catch { value = null; }
    g.__cordonWafEngine = { at: now, ttl: value ? OK_MS : FAIL_MS, value };
    return value;
  })();
  g.__cordonWafEngineRead = read;
  try { return await read; } finally { g.__cordonWafEngineRead = undefined; }
}
