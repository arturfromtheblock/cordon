// Gathers what lib/ban-path-check.ts judges a ban path by (sites file, agent, request log) and answers for many paths at
// once. Server only. A source that cannot be read is named (gaps, partial) instead of counting as "not needed".
import { agent } from './control';
import { db } from './db';
import { banPathStop, parseAppRoutes, routeGaps, usedPathsReader, type BpFacts, type BpStop } from './ban-path-check';
import { sitePaths } from './ban-paths-run';
import { readSitesFile } from './sites-view';

/** the agent answers within 15 s (it keeps the lists for a minute) */
const ROUTES_MS = 20_000;
type G = { __cordonUsedPaths?: ReturnType<typeof usedPathsReader> };
const g = globalThis as G;

export async function bpFacts(): Promise<BpFacts> {
  const sites = (readSitesFile() ?? []).filter((s) => s.enabled);
  g.__cordonUsedPaths ??= usedPathsReader(db);
  const [r, used] = await Promise.all([agent('GET', '/routes', undefined, ROUTES_MS), g.__cordonUsedPaths()]);
  return { sites: sitePaths(readSitesFile()), routes: parseAppRoutes(r.ok ? r.data : null, sites.map((s) => s.id)), used };
}

export interface BpVerdicts { stops: Map<string, BpStop>; gaps: string[]; partial: boolean }

export async function bpVerdicts(paths: readonly string[]): Promise<BpVerdicts> {
  const facts = await bpFacts();
  const stops = new Map<string, BpStop>();
  for (const p of paths) {
    const s = banPathStop(p, facts);
    if (s) stops.set(p, s);
    await new Promise((ok) => setImmediate(ok)); // many rules over many paths: other requests get their turn
  }
  return { stops, gaps: routeGaps(facts.routes), partial: facts.used.partial };
}
