// Protection service in front (Settings › System): the sites' domains lead to a service such as Cloudflare, which passes the
// requests on. nginx then sees the addresses of the service; with this setting it takes the visitor's address from a header –
// only on connections that come from the networks of the service – so bans, country filter, limits, WAF and logs go by the
// visitor again. Pure – server.mjs stores the setting and applies it. The dashboard checks the same rules in
// monitor/app/lib/front.ts; shared cases in monitor/app/test/fixtures/front-cases.json. Off until somebody switches it on.
import { normCidr } from './sites.mjs';

export const PROVIDERS = ['cloudflare', 'other'];
/** https://www.cloudflare.com/ips-v4 and /ips-v6 as of December 2026; the dashboard brings newer ones (POST /front/ranges) */
export const CLOUDFLARE_NETS = ['173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22', '141.101.64.0/18', '108.162.192.0/18',
  '190.93.240.0/20', '188.114.96.0/20', '197.234.240.0/22', '198.41.128.0/17', '162.158.0.0/15', '104.16.0.0/13', '104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22',
  '2400:cb00::/32', '2606:4700::/32', '2803:f800::/32', '2405:b500::/32', '2405:8100::/32', '2a06:98c0::/29', '2c0f:f248::/32'];
const CLOUDFLARE_HEADER = 'CF-Connecting-IP';
/** headers another service may name the visitor in */
export const HEADERS = ['X-Forwarded-For', 'X-Real-IP', 'True-Client-IP', 'Fastly-Client-IP', 'CF-Connecting-IP'];
export const MAX_NETS = 500;
/** broadest network that may be trusted */
export const MIN_PREFIX = { 4: 12, 6: 24 };
export const MAX_ONLY = 50;
/** answer to a request that did not take the way it has to: "Misdirected Request", counted by no jail */
export const REFUSE_STATUS = 421;

const SITE_ID = /^[a-z][a-z0-9-]{0,30}$/;
const ISO_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?Z$/;
const RESERVED = ['0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16', '172.16.0.0/12', '192.168.0.0/16', '224.0.0.0/3', '::/8', 'fc00::/7', 'fe80::/10', 'ff00::/8'];
const isObj = (v) => !!v && typeof v === 'object' && !Array.isArray(v);
export const frontErr = (message) => Object.assign(new Error(message), { status: 422, front: true });

const split = (n) => { const [a, p] = n.split('/'), v = a.includes(':') ? 6 : 4; return { a, v, p: p === undefined ? (v === 6 ? 128 : 32) : Number(p) }; };
/** two networks (canonical text) share addresses */
const meets = (x, y) => { const a = split(x), b = split(y), p = Math.min(a.p, b.p); return a.v === b.v && normCidr(`${a.a}/${p}`) === normCidr(`${b.a}/${p}`); };

/** a list of networks → canonical, each once; throws frontErr */
export function checkNets(raw) {
  if (!Array.isArray(raw) || raw.length > MAX_NETS) throw frontErr(`At most ${MAX_NETS} networks`);
  const out = new Set();
  for (const x of raw) {
    const s = typeof x === 'string' ? x.trim().toLowerCase() : '', n = normCidr(s, MIN_PREFIX);
    if (!n) throw frontErr(`${normCidr(s) ? 'Network too broad' : 'Invalid network'}: ${s.replace(/[^0-9a-z.:/_-]/g, '?').slice(0, 50)}`);
    if (RESERVED.some((r) => meets(r, n))) throw frontErr(`Not a public network: ${n}`);
    out.add(n);
  }
  return [...out];
}

/** the whole setting → clean copy; throws frontErr (status 422) */
export function checkFront(raw) {
  if (!isObj(raw)) throw frontErr('Settings missing');
  if (typeof raw.enabled !== 'boolean' || !PROVIDERS.includes(raw.provider) || !HEADERS.includes(raw.header)) throw frontErr('Invalid setting');
  const nets = checkNets(raw.nets);
  if (raw.enabled && raw.provider === 'other' && !nets.length) throw frontErr('Networks of the service missing');
  if (!Array.isArray(raw.only) || raw.only.length > MAX_ONLY || raw.only.some((s) => typeof s !== 'string' || !SITE_ID.test(s))) throw frontErr('Invalid list of sites');
  return { enabled: raw.enabled, provider: raw.provider, header: raw.header, nets, only: [...new Set(raw.only)].sort() };
}
export const defaultFront = () => ({ enabled: false, provider: 'cloudflare', header: 'X-Forwarded-For', nets: [], only: [], ranges: null, rangesAt: null, updated: null, updatedBy: null });

const iso = (v) => (typeof v === 'string' && ISO_RE.test(v) && !Number.isNaN(Date.parse(v)) ? v : null);
/** front.json → the setting; anything invalid throws */
export function storedFront(raw) {
  const set = checkFront(raw);
  return { ...set, ranges: raw.ranges === null || raw.ranges === undefined ? null : checkRanges(raw.ranges, null), rangesAt: iso(raw.rangesAt),
    updated: iso(raw.updated), updatedBy: typeof raw.updatedBy === 'string' ? raw.updatedBy.slice(0, 200) : null };
}

/** the networks Cloudflare publishes, fetched by the dashboard. Whoever stands in this list may name any visitor address, so
 *  a list that looks unlike the one in force is refused: both families, a plausible size, and at least half of the old ones. */
export function checkRanges(raw, now) {
  const nets = checkNets(raw).sort();
  const v6 = nets.filter((n) => n.includes(':')).length;
  if (nets.length > 100 || v6 < 2 || nets.length - v6 < 5) throw frontErr('This does not look like the list of the service');
  if (now && now.filter((n) => nets.includes(n)).length * 2 < now.length) throw frontErr('The list differs too much from the one in force');
  return nets;
}

/** the networks in force */
export const frontNets = (f) => (f.provider === 'cloudflare' ? f.ranges ?? CLOUDFLARE_NETS : f.nets);
const headerOf = (f) => (f.provider === 'cloudflare' ? CLOUDFLARE_HEADER : f.header);

/** every zone a site of this installation may belong to: the domain and its parents down to two labels */
function zones(domains) {
  const out = new Set();
  for (const d of domains) { const l = d.split('.'); for (let i = 0; i <= l.length - 2; i++) out.add(l.slice(i).join('.')); }
  return [...out].sort();
}

/** control/sites/_front.conf (http context; the name cannot be a site's). The site files use $cordon_front_bad and
 *  $cordon_front_direct, so it is written, tested and put back together with them. */
export function renderFront(f, sites) {
  const nets = frontNets(f), domains = sites.filter((s) => s.enabled).flatMap((s) => s.domains);
  return [
    '# written by Cordon (Settings › System › Protection service in front) – changes here are overwritten',
    '# visitor address: from the header, only on connections from the networks of the service',
    ...nets.map((n) => `set_real_ip_from ${n};`),
    `real_ip_header ${headerOf(f)};`,
    // X-Forwarded-For: the last address the service did not add itself – what a visitor wrote in front of it never counts
    'real_ip_recursive on;',
    '# did the connection come from the service?',
    'geo $realip_remote_addr $cordon_front {', '    default 0;', ...nets.map((n) => `    ${n} 1;`), '}',
    '# addresses no visitor from the internet has, whatever the list of local networks says (a rented server has none)',
    'geo $cordon_front_local {', '    default 0;', ...RESERVED.map((n) => `    ${n} 1;`), '}',
    '# 1 = came through the service with an address nobody has there: a local one (it would skip limits and lockdown), or a',
    '# request a script of another customer sent, which may name any visitor address; or without any visitor address: then the',
    '# address is still one of the service itself (as it is for a script of an own domain, which is let through)',
    'geo $remote_addr $cordon_front_self {', '    default 0;', ...nets.map((n) => `    ${n} 1;`), '}',
    'map "$cordon_front:$cordon_internal$cordon_front_local$cordon_front_self:$http_cf_worker" $cordon_front_bad {', '    default 0;', '    "~^1:(?:1..|01.|001):" 1;',
    ...(f.provider === 'cloudflare' ? [...zones(domains).flatMap((z) => [`    "1:000:${z}" 0;`, `    "1:001:${z}" 0;`]), '    "~^1:000:." 1;'] : []), '}',
    '# 1 = neither through the service nor from a local network',
    'map "$cordon_front:$cordon_internal" $cordon_front_direct {', '    default 0;', '    "0:0" 1;', '}', '',
  ].join('\n');
}
