// Protection service in front (Settings › System): the sites' domains lead to a service such as Cloudflare. nginx then takes
// the visitor's address from a header of that service. The agent (monitor/control/front.mjs) owns the setting
// (data/control/front.json) and checks it again – same rules, order and messages; shared cases in
// test/fixtures/front-cases.json. Pure and without imports of Node, so the browser can use it. Tested in test/front.test.ts.
import type { TKey, Vars } from './i18n/index.ts';
import { insideNet, isPublicNet, toNet, type ANet } from './local-nets.ts';

export const PROVIDERS = ['cloudflare', 'other'] as const;
export type Provider = (typeof PROVIDERS)[number];
export const HEADERS = ['X-Forwarded-For', 'X-Real-IP', 'True-Client-IP', 'Fastly-Client-IP', 'CF-Connecting-IP'] as const;
export type FrontHeader = (typeof HEADERS)[number];
export const MAX_NETS = 500, MAX_ONLY = 50;
export const MIN_PREFIX = { 4: 12, 6: 24 } as const;

export interface FrontSet { enabled: boolean; provider: Provider; header: FrontHeader; nets: string[]; only: string[] }
export const FRONT_DEFAULT: Readonly<FrontSet> = { enabled: false, provider: 'cloudflare', header: 'X-Forwarded-For', nets: [], only: [] };
/** `inForce`: the networks nginx trusts while it is on */
export interface FrontView { set: FrontSet; inForce: string[]; rangesAt: string | null; updated: string | null; updatedBy: string | null }

/** a rule violation; `message` is neutral English text (frontMessage translates it) */
export class FrontError extends Error {}
const err = (message: string) => new FrontError(message);
const SITE_ID = /^[a-z][a-z0-9-]{0,30}$/;
const ISO_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?Z$/;
const isObj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v);
const oneOf = <T extends string>(list: readonly T[], v: unknown): v is T => (list as readonly unknown[]).includes(v);
const NEVER = ['0.0.0.0/8', '127.0.0.0/8', '169.254.0.0/16', '224.0.0.0/3', '::/8', 'fe80::/10', 'ff00::/8'].map((n) => toNet(n)!);
const meets = (a: ANet, b: ANet) => insideNet(a, b) || insideNet(b, a);
// a broader network can hold a private one: MIN_PREFIX rules that out for all but 172.16.0.0/12, which is private as a whole
const isPublic = (n: ANet) => isPublicNet(n) && !NEVER.some((x) => meets(x, n));

export function checkNets(raw: unknown): string[] {
  if (!Array.isArray(raw) || raw.length > MAX_NETS) throw err(`At most ${MAX_NETS} networks`);
  const out = new Set<string>();
  for (const x of raw) {
    const s = typeof x === 'string' ? x.trim().toLowerCase() : '', n = toNet(s);
    const shown = s.replace(/[^0-9a-z.:/_-]/g, '?').slice(0, 50);
    if (!n) throw err(`Invalid network: ${shown}`);
    if (n.prefix < MIN_PREFIX[n.v]) throw err(`Network too broad: ${shown}`);
    if (!isPublic(n)) throw err(`Not a public network: ${n.text}`);
    out.add(n.text);
  }
  return [...out];
}

/** the whole setting → clean copy; throws FrontError */
export function checkFront(raw: unknown): FrontSet {
  if (!isObj(raw)) throw err('Settings missing');
  const { enabled, provider, header, only } = raw;
  if (typeof enabled !== 'boolean' || !oneOf(PROVIDERS, provider) || !oneOf(HEADERS, header)) throw err('Invalid setting');
  const nets = checkNets(raw.nets);
  if (enabled && provider === 'other' && !nets.length) throw err('Networks of the service missing');
  if (!Array.isArray(only) || only.length > MAX_ONLY || only.some((s) => typeof s !== 'string' || !SITE_ID.test(s))) throw err('Invalid list of sites');
  return { enabled, provider, header, nets, only: [...new Set(only as string[])].sort() };
}

const RULES: [RegExp, TKey, ((m: RegExpExecArray) => Vars)?][] = [
  [/^Invalid network: (.*)$/, 'front.err.net', (m) => ({ net: m[1] || '–' })],
  [/^Network too broad: (.*)$/, 'front.err.broad', (m) => ({ net: m[1] })],
  [/^Not a public network: (.*)$/, 'front.err.private', (m) => ({ net: m[1] })],
  [/^At most (\d+) networks$/, 'front.err.count', (m) => ({ n: m[1] })],
  [/^Networks of the service missing$/, 'front.err.missing'],
  [/^(?:Settings missing|Invalid setting|Invalid list of sites)$/, 'front.err.setting'],
  [/^nginx rejected/, 'front.err.nginx'],
];
/** messages of the checks here and in the agent → the person's language */
export function frontMessage(message: unknown, t: (key: TKey, vars?: Vars) => string): string {
  if (typeof message === 'string') for (const [re, key, vars] of RULES) { const m = re.exec(message); if (m) return t(key, vars?.(m)); }
  return t('front.err.failed');
}

const iso = (v: unknown) => (typeof v === 'string' && ISO_RE.test(v) && !Number.isNaN(Date.parse(v)) ? v : null);
/** the agent's answer → what the dashboard works with; null when it is no such setting */
export function cleanFront(raw: unknown): FrontView | null {
  try {
    const set = checkFront(raw), r = raw as Record<string, unknown>;
    return { set, inForce: checkNets(r.inForce ?? []), rangesAt: iso(r.rangesAt), updated: iso(r.updated), updatedBy: typeof r.updatedBy === 'string' ? r.updatedBy.slice(0, 200) : null };
  } catch { return null; }
}

/** text of the input field → networks: one per line, or separated by spaces and commas */
export const splitNets = (text: string) => text.split(/[\s,;]+/).filter(Boolean);

export type DomainState = 'service' | 'direct' | 'mixed' | 'none' | 'failed';
/** where the public addresses of a domain lead; null = the question was not answered */
export function domainState(addrs: readonly string[] | null, nets: readonly string[]): DomainState {
  if (!addrs) return 'failed';
  if (!addrs.length) return 'none';
  const list = nets.map((n) => toNet(n)).filter((n) => n !== null);
  const hits = addrs.filter((a) => { const n = toNet(a); return !!n && list.some((x) => insideNet(n, x)); }).length;
  return hits === addrs.length ? 'service' : hits ? 'mixed' : 'direct';
}

/** what changed, for the action log */
export function frontChanges(was: FrontSet, is: FrontSet): string[] {
  const out: string[] = [];
  if (was.enabled !== is.enabled) out.push(is.enabled ? 'switched on' : 'switched off');
  if (was.provider !== is.provider) out.push(`service: ${is.provider}`);
  if (was.header !== is.header) out.push(`header ${is.header}`);
  if (was.nets.join() !== is.nets.join()) out.push(`${is.nets.length} networks`);
  if (was.only.join() !== is.only.join()) out.push(is.only.length ? `only through it: ${is.only.join(', ')}` : 'every site open directly as well');
  return out;
}
