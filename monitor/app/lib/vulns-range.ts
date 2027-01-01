// Semantic versions against the version ranges of an OSV entry: is a version inside, and which fix comes next. Pure –
// test/vulns.test.ts. Order as in semver 2.0 (a pre-release comes before its release, build data is ignored);
// OSV's "0" stands for "from the first version on". The version order is passed in: packages of an operating system have
// their own (vulns-distro.ts).

export interface Semver { nums: [number, number, number]; pre: (string | number)[] }
const RE = /^v?(\d{1,10})(?:\.(\d{1,10}))?(?:\.(\d{1,10}))?(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z.-]+)?$/;

/** "1.2.3-rc.1" → its parts; short forms ("0", "1.2") count as 0.0.0, 1.2.0. null for anything else. */
export function parseSemver(v: string): Semver | null {
  const m = v.length <= 100 ? RE.exec(v) : null;
  if (!m) return null;
  return { nums: [Number(m[1]), Number(m[2] ?? 0), Number(m[3] ?? 0)], pre: m[4] ? m[4].split('.').map((p) => (/^\d+$/.test(p) ? Number(p) : p)) : [] };
}

export function compareSemver(a: Semver, b: Semver): number {
  for (let i = 0; i < 3; i++) if (a.nums[i] !== b.nums[i]) return a.nums[i] - b.nums[i];
  if (!a.pre.length || !b.pre.length) return b.pre.length - a.pre.length;
  for (let i = 0; i < Math.max(a.pre.length, b.pre.length); i++) {
    const x = a.pre[i], y = b.pre[i];
    if (x === undefined) return -1;
    if (y === undefined) return 1;
    if (x === y) continue;
    if (typeof x === 'number' && typeof y === 'number') return x - y;
    if (typeof x === 'number') return -1;
    if (typeof y === 'number') return 1;
    return x < y ? -1 : 1;
  }
  return 0;
}

/** how versions of one kind are read and ordered; `zero` comes before all of them */
export interface Order<V> { zero: V; parse: (text: string) => V | null; compare: (a: V, b: V) => number }
/** "0" is below everything, also below 0.0.0-0 */
export const SEMVER_ORDER: Order<Semver> = { zero: { nums: [-1, 0, 0], pre: [] }, parse: parseSemver, compare: compareSemver };

export type RangeEvent = { introduced: string } | { fixed: string } | { last_affected: string };

/** Where `version` stands in the ranges of an entry: `inside` one of them, and the smallest fixed version above it (null:
 *  no fix known). Several branches in one range ("fixed 20.19.2, introduced 21.0.0, fixed 22.15.1") are followed in order. */
export function matchRanges(version: string, ranges: readonly (readonly RangeEvent[])[]): { inside: boolean; fixed: string | null };
export function matchRanges<V>(version: string, ranges: readonly (readonly RangeEvent[])[], o: Order<V>): { inside: boolean; fixed: string | null };
export function matchRanges<V>(version: string, ranges: readonly (readonly RangeEvent[])[], o = SEMVER_ORDER as unknown as Order<V>): { inside: boolean; fixed: string | null } {
  const v = o.parse(version);
  if (v === null) return { inside: false, fixed: null };
  let inside = false;
  let best: { text: string; ver: V } | null = null;
  for (const events of ranges) {
    // at the same version an end comes before a new start, except "last affected", which still includes its version
    const order = { fixed: 0, introduced: 1, last: 2 } as const;
    const list = events.flatMap((e) => {
      const kind = 'fixed' in e ? 'fixed' as const : 'introduced' in e ? 'introduced' as const : 'last' as const;
      const text = 'fixed' in e ? e.fixed : 'introduced' in e ? e.introduced : e.last_affected;
      const ver = text === '0' ? o.zero : o.parse(text);
      return ver !== null ? [{ kind, text, ver }] : [];
    }).sort((a, b) => o.compare(a.ver, b.ver) || order[a.kind] - order[b.kind]);
    let open: V | null = null;
    for (const e of list) {
      if (e.kind === 'introduced') { open ??= e.ver; continue; }
      if (open === null) continue;
      const from: V = open;
      open = null;
      if (o.compare(from, v) > 0) continue;
      const c = o.compare(v, e.ver);
      if (e.kind === 'last') { if (c <= 0) inside = true; continue; }
      if (c >= 0) continue;
      inside = true;
      if (!best || o.compare(e.ver, best.ver) < 0) best = { text: e.text, ver: e.ver };
    }
    if (open !== null && o.compare(open, v) <= 0) inside = true;
  }
  return { inside, fixed: best?.text ?? null };
}
