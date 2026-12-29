// Demo mode switch. Only DEMO_MODE=1 turns it on (anything else – unset, "0", "true", "yes" – is off), so a real
// install can never slip into it by a typo. Pure, no imports beyond node:path – read by lib/paths.ts, lib/control.ts,
// lib/auth.ts and others at their boundary to the agent and the edge files. Tested in test/demo.test.ts.
import path from 'node:path';

type Env = Record<string, string | undefined>;

export const isDemo = (env: Env = process.env): boolean => env.DEMO_MODE === '1';
/** `npm run demo -- --setup`: the demo as a new installation – assistant open, optional features off (lib/demo.ts, demo-agent.ts) */
export const isDemoSetup = (env: Env = process.env): boolean => isDemo(env) && env.DEMO_SETUP === '1';

export const DEMO_EMAIL = 'demo@example.com';
export const DEMO_DEFAULT_PASSWORD = 'cordon-demo';
const MIN = 8;

/** the demo account's password: DEMO_PASSWORD when it is long enough, else the default */
export function demoPassword(env: Env = process.env): string {
  const p = env.DEMO_PASSWORD ?? '';
  return p.length >= MIN && p.length <= 200 ? p : DEMO_DEFAULT_PASSWORD;
}

/** the invented edge folders (logs, block lists, control, certificates …) of the demo, inside DATA_DIR */
export function demoEdgeDir(env: Env = process.env): string {
  return path.join(env.DATA_DIR || path.join(process.cwd(), 'data'), 'demo-edge');
}

/** writes that still work in the demo: per-person conveniences (language, appearance) that change nothing shared */
export function demoRefuses(opts: { demoOk?: boolean } = {}, env: Env = process.env): boolean {
  return isDemo(env) && opts.demoOk !== true;
}
