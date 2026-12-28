// The pages and API paths of the apps behind the sites (GET /routes), so the dashboard can refuse a ban path an app needs.
// Read like the installed software (software.mjs): plain files through Docker's archive API, nothing runs in the app.
// Only Next.js keeps such a list in its build (.next/*-manifest.json); every other app is "unknown" with a reason, never
// "has no routes". What an app writes there is untrusted: only plain paths, limited in length and number, leave here.
import path from 'node:path';
import { appDirs, CONTAINER_ID, nameOf, readFile } from './software.mjs';

export const MAX_ROUTES = 3000;
export const MAX_MANIFEST = 4 * 1024 * 1024;
const ROUTE = /^\/[A-Za-z0-9\-._~!$&'()+,;=:@/[\]*?]{0,299}$/;
const isObj = (v) => !!v && typeof v === 'object' && !Array.isArray(v);

export const noRoutes = (reason, container = null) => ({ container, status: 'unknown', reason, routes: [], partial: false });

/** the paths of the three lists a build has: App Router, Pages Router, redirects and rewrites */
export function routesOf({ app, pages, routes }) {
  const out = new Set();
  const add = (v) => { if (typeof v === 'string' && ROUTE.test(v)) out.add(v); };
  // the app's error pages ("/_not-found", "/404", "/500") are no addresses anyone asks for
  const page = (v) => { if (typeof v === 'string' && !v.startsWith('/_') && v !== '/404' && v !== '/500') add(v); };
  if (isObj(app)) Object.values(app).forEach(page);
  if (isObj(pages)) Object.keys(pages).forEach(page);
  if (isObj(routes)) {
    const rw = isObj(routes.rewrites) ? Object.values(routes.rewrites).flat() : routes.rewrites;
    for (const r of [...(Array.isArray(routes.redirects) ? routes.redirects : []), ...(Array.isArray(rw) ? rw : [])])
      if (isObj(r) && r.internal !== true) add(r.source);
  }
  const all = [...out].sort();
  return { routes: all.slice(0, MAX_ROUTES), partial: all.length > MAX_ROUTES };
}

/** the routes of one container (its inspect answer) */
export async function readRoutes(docker, c, limits = {}) {
  const container = nameOf(c);
  const id = String(c?.Id ?? '');
  if (!CONTAINER_ID.test(id)) return noRoutes('docker', container);
  const signal = AbortSignal.timeout(limits.ms ?? 15_000);
  const json = async (file) => {
    const b = await readFile(docker, id, file, signal, MAX_MANIFEST);
    return b ? JSON.parse(b.toString('utf8')) : null;
  };
  try {
    for (const dir of appDirs(c.Config)) {
      const at = (f) => json(path.posix.join(dir, '.next', f));
      const [app, pages, routes] = [await at('app-path-routes-manifest.json'), await at('server/pages-manifest.json'), await at('routes-manifest.json')];
      if (!app && !pages) continue;
      const r = routesOf({ app, pages, routes });
      return r.routes.length ? { container, status: 'ok', reason: null, ...r } : noRoutes('unreadable', container);
    }
  } catch (e) { return noRoutes(e.code === 'timeout' || e.code === 'docker' ? e.code : 'unreadable', container); }
  return noRoutes('no_list', container);
}
