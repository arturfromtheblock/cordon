// Known vulnerabilities in the apps behind Cordon: types and pure rules. The agent reports what is installed
// (monitor/control/software.mjs, GET /software), OSV.dev says which entries concern a version, CISA's list says which of
// them are exploited. Everything from outside is checked field by field here; nothing of it is trusted to be well formed.
// Pure – test/vulns.test.ts. Network: vulns-osv.ts, storage: vulns-store.ts, one run: vulns-run.ts.
import { cvss3Score } from './cvss.ts';
import { APK_ORDER, DEB_ORDER, ecosystemOf, isDistro, osNameOk, osVersionOk, type DistroEcosystem } from './vulns-distro.ts';
import { matchRanges, SEMVER_ORDER, type Order, type RangeEvent } from './vulns-range.ts';

export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'unknown'] as const;
export type Severity = (typeof SEVERITIES)[number];
export const NODE_PACKAGE = 'Node.js';
/** key of the dashboard itself among the apps (a target is always host:port, so it can never collide) */
export const SELF_APP = '_cordon';
/** why an app cannot be checked, as the agent reports it */
export const REASONS = ['not_found', 'not_node', 'unreadable', 'timeout', 'docker'] as const;
export type Reason = (typeof REASONS)[number];
export const MAX_APPS = 60;
export const MAX_PACKAGES = 200;
export const MAX_INDIRECT = 5000;
export const MAX_OS_PACKAGES = 3000;

const NAME = /^(?:@[a-z0-9~-][a-z0-9._~-]*\/)?[A-Za-z0-9~-][A-Za-z0-9._~-]*$/;
const VERSION = /^\d{1,10}\.\d{1,10}\.\d{1,10}(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;
const ID = /^[A-Z][A-Za-z0-9]*-[A-Za-z0-9][A-Za-z0-9._-]{1,80}$/;
const CVE = /^CVE-\d{4}-\d{4,7}$/;
const NVD = /^https:\/\/nvd\.nist\.gov\/vuln\/detail\/(CVE-\d{4}-\d{4,7})$/;
const isObj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v);
const arr = (v: unknown): unknown[] => (Array.isArray(v) ? v : []);
export const nameOk = (v: unknown): v is string => typeof v === 'string' && v.length <= 214 && NAME.test(v);
export const versionOk = (v: unknown): v is string => typeof v === 'string' && v.length <= 80 && VERSION.test(v);
export const idOk = (v: unknown): v is string => typeof v === 'string' && ID.test(v);

// ── what the agent reports ──
export interface Pkg { name: string; version: string }
/** brought along by a direct one; via: the first direct one it was reached through ('' = not named) */
export interface IndirectPkg extends Pkg { via: string }
/** the lockfile in the app's image: used, not agreeing with what is installed, or not readable */
export interface LockInfo { file: string; state: 'ok' | 'stale' | 'unreadable' }
/** the lockfile uploaded for the site: waiting = Docker did not answer, unneeded = the image has its own; checked = the
 *  container showed versions to compare the file with */
export interface UploadInfo { state: 'used' | 'stale' | 'waiting' | 'unneeded'; at: number; checked: boolean }
/** the operating system in the container: its source packages (monitor/control/os-packages.mjs) */
export interface OsInfo { id: string; version: string | null; name: string; state: 'ok' | 'unsupported' | 'unreadable' }
export interface OsSoftware extends OsInfo { packages: Pkg[] }
export interface AppSoftware {
  /** host:port, or SELF_APP */
  app: string; sites: string[]; container: string | null; status: 'ok' | 'unknown'; reason: Reason | null;
  node: string | null; packages: Pkg[];
  /** could not be read · left out on purpose (not from npm: never named to the outside) */
  skipped: number; excluded: number;
  /** not one package of the app was read: "nothing found" would say nothing about it */
  partial: boolean;
  /** from a lockfile: what the direct ones bring along */
  indirect?: IndirectPkg[];
  /** names of direct ones whose version is not known (shown to the person, never sent) */
  missing?: string[];
  lock?: LockInfo | null; upload?: UploadInfo | null;
  /** null = the image has no system, undefined = no answer about it */
  os?: OsSoftware | null;
}

export const parseIndirect = (v: unknown): IndirectPkg[] => arr(v).slice(0, MAX_INDIRECT)
  .flatMap((p) => (isObj(p) && nameOk(p.name) && versionOk(p.version) ? [{ name: p.name, version: p.version, via: nameOk(p.via) ? p.via : '' }] : []));
export const parseLockInfo = (v: unknown): LockInfo | null => {
  const state = isObj(v) ? (['ok', 'stale', 'unreadable'] as const).find((s) => s === v.state) : undefined;
  return isObj(v) && state && typeof v.file === 'string' && /^[a-z.-]{1,40}$/.test(v.file) ? { file: v.file, state } : null;
};

export function parseOsInfo(v: unknown): OsInfo | null {
  const state = isObj(v) ? (['ok', 'unsupported', 'unreadable'] as const).find((s) => s === v.state) : undefined;
  if (!isObj(v) || !state || typeof v.id !== 'string' || !/^[a-z0-9._-]{1,40}$/.test(v.id)) return null;
  return { id: v.id, version: typeof v.version === 'string' && /^[0-9A-Za-z._-]{1,40}$/.test(v.version) ? v.version : null, state,
    name: typeof v.name === 'string' && /^[A-Za-z0-9][A-Za-z0-9 ./()_-]{0,59}$/.test(v.name) ? v.name : v.id };
}
function parseOs(v: unknown): OsSoftware | null | undefined {
  if (v === null) return null;
  const o = parseOsInfo(v);
  if (!o || !isObj(v)) return undefined;
  const packages = o.state === 'ok' ? arr(v.packages).slice(0, MAX_OS_PACKAGES).flatMap((p) => (isObj(p) && osNameOk(p.name) && osVersionOk(p.version) ? [{ name: p.name, version: p.version }] : [])) : [];
  // edge, sid: no release, so no database
  const state = o.state !== 'ok' ? o.state : ecosystemOf(o.id, o.version) === null ? 'unsupported' : packages.length ? 'ok' : 'unreadable';
  return { ...o, state, packages: state === 'ok' ? packages : [] };
}

/** the agent's answer, checked again; null when it is not such an answer (older agent, error) */
const count = (v: unknown): number => (typeof v === 'number' && Number.isInteger(v) && v > 0 ? Math.min(v, 100000) : 0);
export function parseSoftware(data: unknown): AppSoftware[] | null {
  if (!isObj(data) || !Array.isArray(data.apps)) return null;
  const out = new Map<string, AppSoftware>();
  for (const a of data.apps.slice(0, MAX_APPS)) {
    if (!isObj(a)) return null;
    const app = a.self === true ? SELF_APP : a.upstream;
    if (typeof app !== 'string' || !app || app.length > 300 || out.has(app)) return null;
    const ok = a.status === 'ok';
    out.set(app, {
      app, sites: arr(a.sites).filter((s): s is string => typeof s === 'string' && /^[a-z][a-z0-9-]{0,30}$/.test(s)),
      container: typeof a.container === 'string' && /^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/.test(a.container) ? a.container : null,
      status: ok ? 'ok' : 'unknown', reason: ok ? null : REASONS.find((r) => r === a.reason) ?? 'unreadable',
      node: ok && versionOk(a.node) ? a.node : null,
      packages: ok ? arr(a.packages).slice(0, MAX_PACKAGES).flatMap((p) => (isObj(p) && nameOk(p.name) && versionOk(p.version) ? [{ name: p.name, version: p.version }] : [])) : [],
      skipped: count(a.skipped), excluded: count(a.excluded), partial: ok && a.partial === true,
      indirect: ok ? parseIndirect(a.indirect) : [], missing: ok ? arr(a.missing).filter(nameOk).slice(0, MAX_PACKAGES) : [], lock: ok ? parseLockInfo(a.lock) : null, os: parseOs(a.os),
    });
  }
  return [...out.values()];
}

// ── queries ──
export type Ecosystem = 'npm' | 'Bitnami' | DistroEcosystem;
/** via: only for an indirect package (IndirectPkg) */
export interface Query { ecosystem: Ecosystem; name: string; version: string; via?: string }
export const queryKey = (q: Query): string => `${q.ecosystem}|${q.name}|${q.version}`;
/** what is asked for one app: its packages, and the Node runtime (OSV has no npm entry for it; Bitnami's covers every
 *  release line, with ordinary version ranges) */
export const queriesOf = (a: AppSoftware): Query[] => [
  ...(a.node ? [{ ecosystem: 'Bitnami' as const, name: 'node', version: a.node }] : []),
  ...a.packages.map((p) => ({ ecosystem: 'npm' as const, name: p.name, version: p.version })),
  ...(a.indirect ?? []).map((p) => ({ ecosystem: 'npm' as const, name: p.name, version: p.version, via: p.via })),
];

/** the same for the packages of its operating system */
export function osQueriesOf(os: OsSoftware | null | undefined): Query[] {
  const ecosystem = os?.state === 'ok' ? ecosystemOf(os.id, os.version) : null;
  return os && ecosystem ? os.packages.map((p) => ({ ecosystem, name: p.name, version: p.version })) : [];
}

// ── entries of OSV.dev ──
/** what is kept of one entry */
export interface Entry {
  id: string; aliases: string[]; severity: Severity; summary: string; withdrawn: boolean;
  /** none: the distribution sees no danger in it for its package */
  affected: { ecosystem: string; name: string; ranges: RangeEvent[][]; none?: true }[];
}

const WORDS: Record<string, Severity> = { critical: 'critical', high: 'high', moderate: 'medium', medium: 'medium', low: 'low' };
const word = (v: unknown): Severity | null => (typeof v === 'string' && Object.hasOwn(WORDS, v.toLowerCase()) ? WORDS[v.toLowerCase()] : null);
const fromScore = (s: number): Severity => (s >= 9 ? 'critical' : s >= 7 ? 'high' : s >= 4 ? 'medium' : s > 0 ? 'low' : 'unknown');

function severityOf(id: string, j: Record<string, unknown>): Severity {
  if (id.startsWith('MAL-')) return 'critical'; // malware in the package itself
  const own = word(isObj(j.database_specific) ? j.database_specific.severity : null);
  if (own) return own;
  // Ubuntu rates what an entry means for its packages
  const ubuntu = arr(j.severity).find((v) => isObj(v) && v.type === 'Ubuntu');
  if (isObj(ubuntu) && typeof ubuntu.score === 'string') return ubuntu.score === 'negligible' ? 'low' : word(ubuntu.score) ?? 'unknown';
  const vectors = [...arr(j.severity), ...arr(j.affected).flatMap((a) => (isObj(a) ? arr(a.severity) : []))];
  const scores = vectors.map((v) => (isObj(v) ? cvss3Score(v.score) : null)).filter((s): s is number => s !== null);
  return scores.length ? fromScore(Math.max(...scores)) : 'unknown';
}

/** one line of plain text without control or direction characters */
const line = (v: unknown, max: number): string => {
  const s = typeof v === 'string' ? v.slice(0, 2000).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, ' ').replace(/\s+/g, ' ').trim() : '';
  return s.length > max ? `${s.slice(0, max - 1).trimEnd()}…` : s;
};

const OF_DISTRO = /^(?:DEBIAN|ALPINE|UBUNTU|DSA|DLA|DTSA|USN|LSN)-/;
/** security notices: one covers many vulnerabilities, which all have entries of their own */
const NOTICE = /^(?:DSA|DLA|DTSA|USN|LSN)-/;

/** an entry of GET /v1/vulns/{id}; null when it is not the entry asked for */
export function parseEntry(id: string, j: unknown): Entry | null {
  if (!isObj(j) || j.id !== id || !idOk(id)) return null;
  // GitHub's entry for a CVE that was assigned twice names the valid number only as its NVD advisory link. Only when there is no
  // number otherwise and one single link: an entry may also link the vulnerability it is a follow-up of
  // the entries of a distribution name the vulnerability they are about as "upstream"
  const upstream = OF_DISTRO.test(id) ? arr(j.upstream).flatMap((u) => (typeof u === 'string' && u.length < 60 ? /(?:^|-)(CVE-\d{4}-\d{4,7})$/.exec(u)?.[1] ?? [] : [])) : [];
  const own = [...arr(j.aliases).filter(idOk), ...upstream];
  const links = arr(j.references).flatMap((r) => { const m = isObj(r) && r.type === 'ADVISORY' && typeof r.url === 'string' ? NVD.exec(r.url) : null; return m ? [m[1]] : []; });
  const refs = own.some((a) => CVE.test(a)) || new Set(links).size !== 1 ? [] : links;
  return {
    id, aliases: [...new Set([...own, ...refs])].filter((a) => a !== id).slice(0, 300), severity: severityOf(id, j),
    summary: line(j.summary, 200) || line(j.details, 200), withdrawn: typeof j.withdrawn === 'string' && j.withdrawn !== '',
    // kept in the database: only what is asked for (queriesOf), nothing long
    affected: arr(j.affected).slice(0, 5000).flatMap((a) => {
      if (!isObj(a) || !isObj(a.package) || typeof a.package.name !== 'string' || (a.package.ecosystem !== 'npm' && a.package.ecosystem !== 'Bitnami' && !isDistro(a.package.ecosystem))) return [];
      const ranges = arr(a.ranges).flatMap((r) => (isObj(r) && (r.type === 'SEMVER' || r.type === 'ECOSYSTEM') ? [arr(r.events).slice(0, 500).flatMap((e): RangeEvent[] => {
        if (!isObj(e)) return [];
        for (const k of ['introduced', 'fixed', 'last_affected'] as const) { const v = e[k]; if (typeof v === 'string' && v.length <= 100) return [{ [k]: v } as RangeEvent]; }
        return [];
      })] : []));
      const none = isObj(a.ecosystem_specific) && a.ecosystem_specific.urgency === 'unimportant';
      return [{ ecosystem: a.package.ecosystem, name: a.package.name.slice(0, 214), ranges, ...(none ? { none } : {}) }];
    }).slice(0, 200),
  };
}

/** the CVE numbers of CISA's catalogue; null when the file is not that catalogue (or implausibly short) */
export function parseKev(j: unknown, min = 500): string[] | null {
  if (!isObj(j) || !Array.isArray(j.vulnerabilities)) return null;
  const ids = [...new Set(j.vulnerabilities.flatMap((v) => (isObj(v) && typeof v.cveID === 'string' && CVE.test(v.cveID) ? [v.cveID] : [])))];
  return ids.length >= min ? ids : null;
}

// ── findings ──
export interface Finding { id: string; cve: string | null; package: string; version: string;
  /** the version that fixes this one · the one that fixes everything fixable in this package; null = none known */
  fixed: string | null; safe: string | null; severity: Severity; exploited: boolean; summary: string;
  /** set for an indirect package: the direct one that brings it along ('' = not named) */
  via?: string }

const rankOf = (id: string) => (id.startsWith('GHSA-') ? 0 : id.startsWith('MAL-') ? 1 : id.startsWith('BIT-') ? 2 : 3);
const worse = (a: Severity, b: Severity): Severity => {
  // "unknown" never hides a known word
  if (a === 'unknown') return b;
  if (b === 'unknown') return a;
  return SEVERITIES.indexOf(a) <= SEVERITIES.indexOf(b) ? a : b;
};

const orderOf = (e: Ecosystem): Order<unknown> => (e === 'npm' || e === 'Bitnami' ? SEMVER_ORDER : e.startsWith('Alpine') ? APK_ORDER : DEB_ORDER) as Order<unknown>;

const highest = (list: readonly (string | null)[], o: Order<unknown>): string | null =>
  list.reduce<string | null>((a, b) => { const x = a === null ? null : o.parse(a), y = b === null ? null : o.parse(b); return y === null ? a : x === null || o.compare(y, x) > 0 ? b : a; }, null);

/** The version that fixes all of them: the highest single fix may itself lie in a later branch of another entry that is
 *  still vulnerable ("fixed in 13.5.9", but 14.0.0 to 14.2.24 affected again), then the search goes on from there. */
function safeVersion(fixes: readonly (string | null)[], ranges: readonly (readonly RangeEvent[][])[], o: Order<unknown>): string | null {
  let v = highest(fixes, o);
  for (let n = 0; v !== null && n < 200; n++) {
    const hit = ranges.map((r) => matchRanges(v!, r, o)).filter((m) => m.inside);
    if (!hit.length) return v;
    if (hit.some((m) => m.fixed === null)) return null;
    v = highest(hit.map((m) => m.fixed), o);
  }
  return null;
}

/** The findings of one package version: withdrawn entries left out, entries for the same vulnerability (shared alias)
 *  joined into one, with the worst severity and the highest fix (a follow-up entry needs the later one). */
export function findingsFor(q: Query, entries: readonly Entry[], kev: ReadonlySet<string>): Finding[] {
  const o = orderOf(q.ecosystem);
  const mine = (e: Entry) => e.affected.filter((a) => a.ecosystem === q.ecosystem && a.name === q.name);
  const groups: { ids: Set<string>; list: Entry[] }[] = [];
  for (const e of [...entries].sort((a, b) => rankOf(a.id) - rankOf(b.id) || (a.id < b.id ? -1 : 1))) {
    if (e.withdrawn || (NOTICE.test(e.id) && e.aliases.some((a) => CVE.test(a)))) continue;
    const about = mine(e);
    if (about.length && about.every((a) => a.none)) continue;
    const ids = new Set([e.id, ...e.aliases]);
    const same = groups.filter((g) => [...ids].some((i) => g.ids.has(i)));
    const into = same[0] ?? { ids: new Set<string>(), list: [] };
    if (!same.length) groups.push(into);
    for (const g of same.slice(1)) { // this entry connects groups that looked separate before
      for (const i of g.ids) into.ids.add(i);
      into.list.push(...g.list);
      groups.splice(groups.indexOf(g), 1);
    }
    for (const i of ids) into.ids.add(i);
    if (!into.list.some((x) => x.id === e.id)) into.list.push(e);
  }
  const rangesOf = (e: Entry) => mine(e).flatMap((a) => a.ranges);
  const fixOf = groups.map((g) => highest(g.list.map((e) => matchRanges(q.version, rangesOf(e), o).fixed), o));
  const safe = safeVersion(fixOf, groups.flatMap((g, i) => (fixOf[i] === null ? [] : g.list.map(rangesOf))), o);
  return groups.map(({ ids, list }, i) => {
    const cves = [...ids].filter((i) => CVE.test(i));
    return {
      id: list[0].id, cve: cves.find((c) => kev.has(c)) ?? cves[0] ?? null, package: q.ecosystem === 'Bitnami' ? NODE_PACKAGE : q.name, version: q.version,
      fixed: fixOf[i], safe, severity: list.reduce<Severity>((s, e) => worse(s, e.severity), 'unknown'),
      exploited: cves.some((c) => kev.has(c)), summary: list.find((e) => e.summary)?.summary ?? '', ...(q.via === undefined ? {} : { via: q.via }),
    };
  });
}

/** of the system's packages only these are counted and announced: without a fix nothing can be done but to wait, and a
 *  distribution lists many such entries for every image */
export const isFixable = (f: Pick<Finding, 'fixed' | 'exploited'>): boolean => f.fixed !== null || f.exploited;
export const isNotable = (f: Pick<Finding, 'severity' | 'exploited'>): boolean => f.exploited || f.severity === 'critical' || f.severity === 'high';

/** exploited first, then by severity, then by package and id */
export function bySeverity(a: Finding, b: Finding): number {
  return Number(b.exploited) - Number(a.exploited) || SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity)
    || (a.package < b.package ? -1 : a.package > b.package ? 1 : 0) || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0);
}

export interface Counts { total: number; exploited: number; critical: number; high: number; notable: number }
export function countFindings(list: readonly Pick<Finding, 'severity' | 'exploited'>[]): Counts {
  const n = (f: (x: Pick<Finding, 'severity' | 'exploited'>) => boolean) => list.filter(f).length;
  return { total: list.length, exploited: n((x) => x.exploited), critical: n((x) => x.severity === 'critical'), high: n((x) => x.severity === 'high'), notable: n(isNotable) };
}

export interface PackageGroup { package: string; version: string; counts: Counts;
  /** the version that fixes every finding with a known fix (null: none, or no single one does); `open`: findings without one */
  fixed: string | null; open: number; items: Finding[] }
/** findings by installed package, worst package first – one update usually closes a whole group */
export function groupByPackage(list: readonly Finding[]): PackageGroup[] {
  const m = new Map<string, Finding[]>();
  for (const f of [...list].sort(bySeverity)) { const k = `${f.package}@${f.version}`; m.set(k, [...(m.get(k) ?? []), f]); }
  return [...m.values()].map((items) => {
    const open = items.filter((f) => f.fixed === null).length;
    return { package: items[0].package, version: items[0].version, counts: countFindings(items), fixed: open === items.length ? null : items[0].safe, open, items };
  });
}
