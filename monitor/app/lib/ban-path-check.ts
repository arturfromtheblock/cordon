// OK or STOP for a ban path before it is saved: does a site need a path it hits? Three sources, the first that finds
// something decides:
//   site   the paths entered for the sites in Cordon (sign-in, special, hidden, health …)
//   route  the pages and API paths of the app itself, read from its Next.js build (agent, GET /routes)
//   log    paths an app answered with content (2xx, 304) within the kept request log. A redirect is no proof: an app
//          behind a sign-in sends every unknown path to its sign-in page
// "site" and "route" are certain. "log" can be wrong (an app that answers any path with its start page), so a person may
// add that one path anyway; a template never adds a stopped path. An app without a readable list is named as a gap.
import type { DatabaseSync } from 'node:sqlite';
import { banPathMatcher, siteConflict, type SitePaths } from './ban-paths.ts';
import { uriPath } from './ban-path-preview.ts';

export interface BpStop { why: 'site' | 'route' | 'log'; site: string; path: string; n: number }
export interface AppRoutes { site: string; routes: string[] | null }
export interface UsedPath { n: number; host: string }
export interface UsedPaths { paths: Map<string, UsedPath>; partial: boolean }
export interface BpFacts { sites: readonly SitePaths[]; routes: readonly AppRoutes[]; used: UsedPaths }

const isObj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v);

/** the agent's answer to GET /routes, per site; a site the answer does not name (older agent) has no list */
export function parseAppRoutes(raw: unknown, siteIds: readonly string[]): AppRoutes[] {
  const by = new Map<string, string[]>();
  for (const a of isObj(raw) && Array.isArray(raw.apps) ? raw.apps : []) {
    if (!isObj(a) || a.status !== 'ok' || !Array.isArray(a.routes) || !Array.isArray(a.sites)) continue;
    const routes = a.routes.filter((r): r is string => typeof r === 'string' && r.startsWith('/') && r.length <= 300).slice(0, 3000);
    // a list that was cut short is no list: what is missing in it would read as "not needed"
    if (routes.length && a.partial !== true) for (const s of a.sites) if (typeof s === 'string') by.set(s, routes);
  }
  return siteIds.map((site) => ({ site, routes: by.get(site) ?? null }));
}

/** addresses a route stands for: "[id]" and ":id" are one part, "[...x]" and ":x*" any number of them */
export function routeSamples(route: string): string[] {
  const out: string[] = [];
  let at = '';
  for (const seg of route.split('/').slice(1)) {
    if (/^\[\[\.\.\..*\]\]$/.test(seg) || /^:.*[*]$/.test(seg)) { out.push(at || '/', `${at}/x/x`); at += '/x'; continue; }
    if (/^\[\.\.\..*\]$/.test(seg) || /^:.*\+$/.test(seg)) { out.push(`${at}/x/x`); at += '/x'; continue; }
    // route groups "(x)" and slots "@x" are not part of the address
    if (/^\(.*\)$/.test(seg) || seg.startsWith('@')) continue;
    at += `/${seg.replace(/\[[^\]]*\]/g, 'x').replace(/:[A-Za-z0-9_]+(?:\([^)]*\))?\??/g, 'x')}`;
  }
  out.push(at || '/');
  return [...new Set(out)];
}

/** the first reason a site needs a path this pattern hits, or null (OK) */
export function banPathStop(path: string, facts: BpFacts): BpStop | null {
  const c = siteConflict(path, facts.sites);
  if (c) { const i = c.indexOf(': '); return { why: 'site', site: c.slice(0, i), path: c.slice(i + 2), n: 0 }; }
  const hits = banPathMatcher(path);
  for (const a of facts.routes) for (const r of a.routes ?? []) if (routeSamples(r).some(hits)) return { why: 'route', site: a.site, path: r, n: 0 };
  let best: BpStop | null = null;
  for (const [p, u] of facts.used.paths) if ((!best || u.n > best.n) && hits(p)) best = { why: 'log', site: u.host, path: p, n: u.n };
  return best;
}

/** the sites whose app gave no list of its paths */
export const routeGaps = (routes: readonly AppRoutes[]): string[] => routes.filter((r) => r.routes === null).map((r) => r.site);

// ── paths in use, from the request log ──

/** distinct paths kept at most; more than that and the answer says it is incomplete */
export const USED_MAX = 50_000;
const SLICE = 10_000;
/** counted anew after this time, so paths whose requests left the log go too */
const REBUILD_MS = 12 * 3600_000;

/** Reads the log once and afterwards only what is new. The log can hold millions of lines and the process has one thread:
 *  it is read in slices with a pause for other requests in between. */
export function usedPathsReader(db: () => DatabaseSync, clock: () => number = Date.now, slice = SLICE, max = USED_MAX) {
  let state = { last: 0, since: -Infinity, paths: new Map<string, UsedPath>(), partial: false };
  let going: Promise<UsedPaths> | null = null;
  const run = async (): Promise<UsedPaths> => {
    const fresh = clock() - state.since > REBUILD_MS || clock() < state.since;
    const s = fresh ? { last: 0, since: clock(), paths: new Map<string, UsedPath>(), partial: false } : state;
    const top = (db().prepare('SELECT MAX(id) AS m FROM requests').get() as { m: number | null }).m ?? 0;
    const first = (db().prepare('SELECT MIN(id) AS m FROM requests').get() as { m: number | null }).m ?? 1;
    const st = db().prepare('SELECT uri, host, status FROM requests WHERE id > ? AND id <= ?');
    for (let from = Math.max(s.last, first - 1); from < top; from += slice) {
      for (const r of st.all(from, Math.min(from + slice, top)) as { uri: string | null; host: string | null; status: number }[]) {
        if (!((r.status >= 200 && r.status < 300) || r.status === 304)) continue;
        const p = uriPath(r.uri);
        const u = s.paths.get(p);
        if (u) u.n++;
        else if (s.paths.size < max) s.paths.set(p, { n: 1, host: r.host ?? '' });
        else s.partial = true;
      }
      await new Promise((ok) => setImmediate(ok));
    }
    s.last = Math.max(s.last, top);
    state = s;
    return { paths: s.paths, partial: s.partial };
  };
  return () => (going ??= run().finally(() => { going = null; }));
}
