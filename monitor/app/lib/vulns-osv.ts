// The two public sources of the vulnerability check: OSV.dev (which entries concern a package version, and their details)
// and CISA's list of exploited vulnerabilities (mirror on GitHub). Fixed https addresses, no redirects, every address checked
// and pinned as for the threat lists (threat-download.ts), size and time limits. Only package names and versions are sent.
// Every failure throws: the caller keeps its last result, a failed check is never "nothing found".
import { blockedNetworks, dnsLookup } from './notify/dest.ts';
import { checkedAddresses, checkUrl, getFirstReachable, pinnedGet, type DownloadDeps } from './threat-download.ts';
import { idOk, parseEntry, parseKev, type Entry, type Query } from './vulns.ts';

export const OSV_API = 'https://api.osv.dev/v1';
export const KEV_URL = 'https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json';
const CALL_MS = 30_000;
const MB = 1024 * 1024;
export const BATCH = 500;
/** answers in pages: more rounds than this are not normal */
const MAX_PAGES = 20;
/** entries of one check; a real app has some dozens */
export const MAX_IDS = 3000;
/** a full image of a distribution that nobody updates has thousands */
export const MAX_OS_IDS = 8000;
const PARALLEL = 6;

export type Fetch = (url: string, opts: { body?: unknown; maxBytes: number }) => Promise<{ status: number; json: unknown }>;

/** the real transport; `deps` for tests */
export function safeFetch(deps: DownloadDeps = {}): Fetch {
  return async (raw, { body, maxBytes }) => {
    const signal = AbortSignal.timeout(CALL_MS);
    const url = checkUrl(raw);
    const addresses = await checkedAddresses(url, deps.lookup ?? dnsLookup, deps.internalCidrs ?? blockedNetworks());
    const res = await getFirstReachable(deps.get ?? pinnedGet, addresses, {
      url, signal, maxBytes, headers: { 'User-Agent': 'cordon-monitor (vulnerability check)', Accept: 'application/json', ...(body === undefined ? {} : { 'Content-Type': 'application/json' }) },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    });
    if (res.status !== 200) { res.discard(); return { status: res.status, json: null }; }
    return { status: 200, json: JSON.parse(await res.text()) as unknown };
  };
}

const bad = (what: string) => new Error(`${what}: unexpected answer`);
const isObj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v);
export interface Ref { id: string; modified: string }

/** which entries concern each query, in the order of the queries */
export async function queryAll(fetch: Fetch, queries: readonly Query[]): Promise<Ref[][]> {
  const out: Ref[][] = queries.map(() => []);
  let todo: { i: number; token?: string }[] = queries.map((_, i) => ({ i }));
  for (let page = 0; todo.length; page++) {
    if (page >= MAX_PAGES) throw bad('OSV pages');
    const next: typeof todo = [];
    for (let at = 0; at < todo.length; at += BATCH) {
      const part = todo.slice(at, at + BATCH);
      const r = await fetch(`${OSV_API}/querybatch`, { maxBytes: 20 * MB, body: { queries: part.map(({ i, token }) => ({
        package: { name: queries[i].name, ecosystem: queries[i].ecosystem }, version: queries[i].version, ...(token ? { page_token: token } : {}) })) } });
      const results = r.status === 200 && isObj(r.json) ? r.json.results : null;
      if (!Array.isArray(results) || results.length !== part.length) throw bad('OSV query');
      results.forEach((one: unknown, k) => {
        if (!isObj(one)) throw bad('OSV query');
        if (one.vulns !== undefined && !Array.isArray(one.vulns)) throw bad('OSV query');
        for (const v of (one.vulns as unknown[] | undefined) ?? []) {
          if (!isObj(v) || !idOk(v.id)) throw bad('OSV query');
          out[part[k].i].push({ id: v.id, modified: typeof v.modified === 'string' ? v.modified.slice(0, 40) : '' });
        }
        if (typeof one.next_page_token === 'string' && one.next_page_token) next.push({ i: part[k].i, token: one.next_page_token });
      });
    }
    todo = next;
  }
  return out;
}

/** The details of `refs`; known ones come from `cached` (same id and same change date), new ones are handed to `store` at
 *  once, so a run that fails half way goes on from there next time. An entry OSV lists but cannot show is kept by its id. */
export async function loadEntries(fetch: Fetch, refs: readonly Ref[], cached: (r: Ref) => Entry | null, store: (r: Ref, e: Entry) => void, max = MAX_IDS): Promise<Map<string, Entry>> {
  const unique = [...new Map(refs.map((r) => [r.id, r])).values()];
  if (unique.length > max) throw bad('OSV entries');
  const out = new Map<string, Entry>();
  const todo = unique.filter((r) => { const e = cached(r); if (e) out.set(r.id, e); return !e; });
  let failed: unknown = null;
  await Promise.all(Array.from({ length: Math.min(PARALLEL, todo.length) }, async () => {
    for (let r; !failed && (r = todo.shift());) {
      try {
        const a = await fetch(`${OSV_API}/vulns/${encodeURIComponent(r.id)}`, { maxBytes: 5 * MB });
        if (a.status === 404) {
          out.set(r.id, { id: r.id, aliases: [], severity: r.id.startsWith('MAL-') ? 'critical' : 'unknown', summary: '', withdrawn: false, affected: [] });
          continue;
        }
        const e = a.status === 200 ? parseEntry(r.id, a.json) : null;
        if (!e) throw bad('OSV entry');
        store(r, e);
        out.set(r.id, e);
      } catch (e) { failed ??= e; }
    }
  }));
  if (failed) throw failed;
  return out;
}

/** CVE numbers known to be exploited */
export async function loadKev(fetch: Fetch): Promise<string[]> {
  const r = await fetch(KEV_URL, { maxBytes: 15 * MB });
  const ids = r.status === 200 ? parseKev(r.json) : null;
  if (!ids) throw bad('KEV list');
  return ids;
}
