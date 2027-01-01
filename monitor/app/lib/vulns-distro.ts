// Operating systems of the containers for the vulnerability check: which database of OSV.dev belongs to a release, until when it
// gets security updates, and the version order of dpkg and apk. What is installed comes from the agent
// (monitor/control/os-packages.mjs). Pure – test/vulns-os.test.ts.
import type { Order } from './vulns-range.ts';

export const DISTROS = ['alpine', 'debian', 'ubuntu'] as const;
export type Distro = (typeof DISTROS)[number];
export type DistroEcosystem = `Alpine:v${string}` | `Debian:${string}` | `Ubuntu:${string}`;
/** plain releases only: fixes that need a subscription (Ubuntu:Pro, FIPS, …) are none for an ordinary image */
const ECOSYSTEM = /^(?:Alpine:v\d{1,2}\.\d{1,2}|Debian:\d{1,2}|Ubuntu:\d{2}\.\d{2}(?::LTS)?)$/;
export const isDistro = (e: unknown): e is DistroEcosystem => typeof e === 'string' && ECOSYSTEM.test(e);

/** "3.23", "12", "24.04"; null for a rolling or unnamed release (edge, sid) */
function release(id: string, version: string | null): string | null {
  const m = version === null ? null : id === 'alpine' ? /^(\d{1,2}\.\d{1,2})(?:\.\d{1,3})?$/.exec(version) : id === 'debian' ? /^(\d{1,2})(?:\.\d{1,2})?$/.exec(version) : id === 'ubuntu' ? /^(\d{2}\.\d{2})$/.exec(version) : null;
  return m?.[1] ?? null;
}

/** the database for a system; null = there is none */
export function ecosystemOf(id: string, version: string | null): DistroEcosystem | null {
  const r = release(id, version);
  if (r === null) return null;
  if (id === 'alpine') return `Alpine:v${r}`;
  if (id === 'debian') return `Debian:${r}`;
  // an .04 of an even year is a long-term release
  return r.endsWith('.04') && Number(r.slice(0, 2)) % 2 === 0 ? `Ubuntu:${r}:LTS` : `Ubuntu:${r}`;
}

/** last day with free security updates (Debian: of the LTS team). The databases drop a release after its end, so "nothing found"
 *  would say nothing. Sources: alpinelinux.org/releases, debian.org/releases, ubuntu.com/about/release-cycle (January 2027). */
const ENDS: Record<Distro, Record<string, string>> = {
  alpine: { '3.20': '2026-04-01', '3.21': '2026-11-01', '3.22': '2027-05-01', '3.23': '2027-11-01', '3.24': '2028-06-01', '3.25': '2028-11-01' },
  debian: { 11: '2026-08-31', 12: '2028-06-30', 13: '2030-06-30' },
  ubuntu: { '22.04': '2027-06-30', '24.04': '2029-06-30', '25.10': '2026-07-31', '26.04': '2031-05-31' },
};
/** the oldest release in the list: everything before it has ended */
const OLDEST: Record<Distro, number> = { alpine: 20, debian: 11, ubuntu: 2204 };
const rank = (id: Distro, r: string): number => (id === 'alpine' ? (Number(r.split('.')[0]) - 3) * 100 + Number(r.split('.')[1]) : id === 'debian' ? Number(r) : Number(r.replace('.', '')));

/** Does the release still get security updates? An interim Ubuntu has nine months; a newer release than the list knows
 *  counts as supported. */
export function supportEnded(id: string, version: string | null, now: number): boolean {
  const r = release(id, version);
  const d = DISTROS.find((x) => x === id);
  if (r === null || !d) return false;
  const end = Object.hasOwn(ENDS[d], r) ? ENDS[d][r] : null;
  if (end) return now > Date.parse(`${end}T23:59:59Z`);
  if (rank(d, r) < OLDEST[d]) return true;
  if (d !== 'ubuntu' || ecosystemOf(d, version)?.endsWith(':LTS')) return false;
  const [y, m] = r.split('.').map(Number);
  return now > Date.UTC(2000 + y, m - 1 + 10, 1);
}

// ── version order ──
const num = (a: string, b: string): number => {
  const x = a.replace(/^0+/, ''), y = b.replace(/^0+/, '');
  return x.length - y.length || (x < y ? -1 : x > y ? 1 : 0);
};

/** dpkg: ~ before the end, the end before letters, letters before everything else; runs of digits as numbers */
function part(a: string, b: string): number {
  const w = (c: string | undefined) => (c === undefined || /\d/.test(c) ? 0 : c === '~' ? -1 : /[A-Za-z]/.test(c) ? c.charCodeAt(0) : c.charCodeAt(0) + 256);
  let i = 0, j = 0;
  while (i < a.length || j < b.length) {
    while ((i < a.length && !/\d/.test(a[i])) || (j < b.length && !/\d/.test(b[j]))) {
      const d = w(a[i]) - w(b[j]);
      if (d) return d;
      i++; j++;
    }
    const x = /^\d*/.exec(a.slice(i))![0], y = /^\d*/.exec(b.slice(j))![0];
    const d = num(x, y);
    if (d) return d;
    i += x.length; j += y.length;
  }
  return 0;
}
const DEB = /^(?:(\d{1,9}):)?([A-Za-z0-9.+~:-]+?)(?:-([A-Za-z0-9.+~]+))?$/;
export function compareDeb(a: string, b: string): number {
  const x = DEB.exec(a), y = DEB.exec(b);
  if (!x || !y) return 0;
  return num(x[1] ?? '', y[1] ?? '') || part(x[2], y[2]) || part(x[3] ?? '', y[3] ?? '');
}

/** apk: numbers, a letter, suffixes (_rc before, _p after the release), commit, revision; what ends first comes first */
const APK = /^(\d+)((?:\.\d+)*)([a-z]?)((?:_(?:alpha|beta|pre|rc|cvs|svn|git|hg|p)\d*)*)(~[0-9a-f]+)?(?:-r(\d+))?$/;
const SUFFIX = ['alpha', 'beta', 'pre', 'rc', '', 'cvs', 'svn', 'git', 'hg', 'p'];
type Token = [type: number, value: string];
function apkTokens(v: string): Token[] | null {
  const m = APK.exec(v);
  if (!m) return null;
  const out: Token[] = [[0, m[1]], ...m[2].split('.').slice(1).map((d): Token => [1, d])];
  if (m[3]) out.push([2, m[3]]);
  for (const s of m[4].split('_').slice(1)) { const p = /^([a-z]+)(\d*)$/.exec(s)!; out.push([3, p[1]]); if (p[2]) out.push([4, p[2]]); }
  if (m[5]) out.push([5, m[5]]);
  if (m[6]) out.push([6, m[6]]);
  out.push([7, '']);
  return out;
}
export function compareApk(a: string, b: string): number {
  const x = apkTokens(a), y = apkTokens(b);
  if (!x || !y) return 0;
  let i = 0;
  for (; x[i][0] === y[i][0] && x[i][0] !== 7; i++) {
    const [type, p] = x[i], q = y[i][1];
    // ".05" is a fraction, not five
    const text = type === 2 || type === 5 || (type === 1 && (p[0] === '0' || q[0] === '0'));
    const d = type === 3 ? SUFFIX.indexOf(p) - SUFFIX.indexOf(q) : text ? (p < q ? -1 : p > q ? 1 : 0) : num(p, q);
    if (d) return d;
  }
  const s = x[i][0], t = y[i][0], early = (k: Token) => k[0] === 3 && SUFFIX.indexOf(k[1]) < 4;
  if (s === t) return 0;
  return early(x[i]) ? -1 : early(y[i]) ? 1 : t - s;
}

const ZERO = '';
const order = (ok: (v: string) => boolean, compare: (a: string, b: string) => number): Order<string> => ({
  zero: ZERO, parse: (v) => (v.length <= 140 && ok(v) ? v : null),
  compare: (a, b) => (a === b ? 0 : a === ZERO ? -1 : b === ZERO ? 1 : compare(a, b)),
});
export const DEB_ORDER = order((v) => /^(?:\d{1,9}:)?\d/.test(v) && DEB.test(v), compareDeb);
export const APK_ORDER = order((v) => APK.test(v), compareApk);

const NAME = /^[A-Za-z0-9][A-Za-z0-9+._-]{0,127}$/;
export const osNameOk = (v: unknown): v is string => typeof v === 'string' && NAME.test(v);
export const osVersionOk = (v: unknown): v is string => typeof v === 'string' && v.length <= 140 && /^(?:\d{1,9}:)?\d[A-Za-z0-9.+~:_-]*$/.test(v);
