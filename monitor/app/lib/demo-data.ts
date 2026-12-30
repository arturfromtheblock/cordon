// Invented data of the demo mode: traffic, WAF hits, Fail2Ban bans, nginx errors, sites, allowlist, threat lists,
// people and an action log. Deterministic (seeded PRNG) for a given `now` and scale. Addresses only from the
// documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32), domains only example.com /
// example.org / example.net. Pure apart from the database handle passed in – tested in test/demo.test.ts.
import type { BanPathSet } from './ban-path-limits.ts';
import { seedDetect } from './demo-detect.ts';
import { BP_PRESETS } from './ban-path-presets.ts';
import crypto from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import type { Site } from './sites.ts';
import type { AllowEntry } from './allowlist.ts';
import type { UaRuleSet } from './ua-limits.ts';

// ── random numbers ────────────────────────────────────────────
export type Rng = () => number;
/** mulberry32: small, fast, good enough for invented traffic; same seed → same sequence */
export function mulberry32(seed: number): Rng {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
const pick = <T>(r: Rng, a: readonly T[]): T => a[Math.floor(r() * a.length)];
const between = (r: Rng, lo: number, hi: number) => lo + Math.floor(r() * (hi - lo + 1));
class Weighted<T> {
  private cum: number[] = [];
  private items: T[] = [];
  private total = 0;
  constructor(list: readonly (readonly [T, number])[]) {
    for (const [v, w] of list) { this.total += w; this.cum.push(this.total); this.items.push(v); }
  }
  pick(r: Rng): T {
    const x = r() * this.total;
    let lo = 0, hi = this.cum.length - 1;
    while (lo < hi) { const m = (lo + hi) >> 1; if (this.cum[m] > x) hi = m; else lo = m + 1; }
    return this.items[lo];
  }
}
function hash(s: string): number {
  let h = 2166136261;
  for (let i = 0; i < s.length; i++) h = Math.imul(h ^ s.charCodeAt(i), 16777619);
  return h >>> 0;
}

// ── countries and addresses ───────────────────────────────────
/** the country filter of the demo: only these are let in (DE is the home country – the map's lines end there) */
export const DEMO_ALLOWED = ['AT', 'BE', 'CH', 'CZ', 'DE', 'DK', 'ES', 'FR', 'GB', 'IT', 'LU', 'NL', 'PL', 'SE'] as const;
const ALLOWED_W: [string, number][] = [['DE', 62], ['AT', 6], ['CH', 5], ['NL', 3], ['FR', 2.5], ['GB', 2], ['IT', 1.5], ['ES', 1.2],
  ['PL', 1], ['BE', 0.8], ['DK', 0.5], ['SE', 0.5], ['CZ', 0.5], ['LU', 0.3]];
const BLOCKED_W: [string, number][] = [['US', 30], ['CN', 18], ['RU', 12], ['SG', 6], ['IN', 6], ['VN', 5], ['BR', 5], ['HK', 4], ['CA', 3],
  ['KR', 3], ['JP', 3], ['ID', 3], ['TR', 3], ['UA', 3], ['RO', 2.5], ['IR', 2], ['BG', 2], ['AU', 2], ['TW', 1.5], ['TH', 1.5], ['MX', 1.2],
  ['AR', 1], ['ZA', 1], ['PK', 1], ['BD', 1], ['PH', 0.8], ['MY', 0.8], ['EG', 0.8], ['NG', 0.8], ['HU', 0.6], ['PT', 0.6], ['AE', 0.6],
  ['CO', 0.6], ['KZ', 0.6], ['NO', 0.5], ['IE', 0.5], ['MA', 0.5], ['CL', 0.5], ['IL', 0.5], ['SA', 0.5], ['FI', 0.4], ['GR', 0.4], ['LT', 0.4]];
/** offenders (scanners, attackers, brute force) mostly sit in hosting networks of these countries */
const OFFENDER_W: [string, number][] = [['DE', 30], ['NL', 25], ['FR', 15], ['GB', 12], ['PL', 6], ['CH', 3], ['SE', 3], ['IT', 3], ['ES', 3]];

/** the dashboard's own addresses and the fixed actors – never part of the random pool */
export const DEMO_CORDON_IP = '192.0.2.11';
export const DEMO_MONITOR_IP = '192.0.2.60';
const OFFICE = ['198.51.100.2', '198.51.100.3', '198.51.100.4', '198.51.100.5', '198.51.100.6'];
const UPTIME = ['2001:db8:4f00::10', '2001:db8:4f00::11'];
const INGEST_AGENTS = ['203.0.113.70', '203.0.113.71'];

type Role = 'human' | 'offender' | 'threat' | 'blocked';
interface PoolIp { ip: string; cc: string; role: Role }
export interface Pool { list: PoolIp[]; cc: Map<string, string>; humans: Map<string, string[]>; offenders: Map<string, string[]>; blocked: Map<string, string[]>; threat: string[] }

let poolCache: Pool | null = null;
/** every invented address with its country (fixed seed – the same on every start, so live data matches the seed) */
export function demoPool(): Pool {
  if (poolCache) return poolCache;
  const r = mulberry32(0xed9e);
  const v4: string[] = [];
  for (let i = 64; i <= 254; i++) v4.push(`192.0.2.${i}`);
  for (let i = 15; i <= 254; i++) v4.push(`198.51.100.${i}`);
  for (let i = 1; i <= 254; i++) if (i < 64 || i > 95) v4.push(`203.0.113.${i}`);
  for (let i = v4.length - 1; i > 0; i--) { const j = Math.floor(r() * (i + 1)); [v4[i], v4[j]] = [v4[j], v4[i]]; }
  let next = 0;
  const take = () => v4[next++ % v4.length];
  const list: PoolIp[] = [];
  const add = (ip: string, cc: string, role: Role) => list.push({ ip, cc, role });
  ALLOWED_W.forEach(([cc, w], ci) => {
    const n4 = Math.max(2, Math.ceil(w * 2.0));
    for (let i = 0; i < n4; i++) add(take(), cc, 'human');
    const n6 = Math.ceil(w * 10);
    for (let i = 0; i < n6; i++) {
      const isp = (0x2000 + ci * 0x10 + (i % 7)).toString(16);
      add(`2001:db8:${isp}:${(0x100 + Math.floor(r() * 0xfe00)).toString(16)}::${(1 + Math.floor(r() * 0xffe)).toString(16)}`, cc, 'human');
    }
  });
  for (const [cc, w] of OFFENDER_W) { const n = Math.ceil(w * 1.8); for (let i = 0; i < n; i++) add(take(), cc, 'offender'); }
  for (const [cc, w] of BLOCKED_W) { const n = Math.max(2, Math.ceil(w * 1.4)); for (let i = 0; i < n; i++) add(take(), cc, i % 6 === 5 ? 'threat' : 'blocked'); }
  for (const ip of OFFICE) add(ip, 'DE', 'human');
  for (const ip of INGEST_AGENTS) add(ip, 'DE', 'human');
  for (const ip of UPTIME) add(ip, 'NL', 'human');
  const cc = new Map<string, string>();
  const humans = new Map<string, string[]>(), offenders = new Map<string, string[]>(), blocked = new Map<string, string[]>();
  const threat: string[] = [];
  const push = (m: Map<string, string[]>, k: string, v: string) => { const a = m.get(k); if (a) a.push(v); else m.set(k, [v]); };
  for (const p of list) {
    if (cc.has(p.ip)) continue; // the IPv4 pool wraps only if the weights above grow too much
    cc.set(p.ip, p.cc);
    if (OFFICE.includes(p.ip) || INGEST_AGENTS.includes(p.ip) || UPTIME.includes(p.ip)) continue;
    if (p.role === 'human') push(humans, p.cc, p.ip);
    else if (p.role === 'offender') push(offenders, p.cc, p.ip);
    else if (p.role === 'blocked') push(blocked, p.cc, p.ip);
    else threat.push(p.ip);
  }
  poolCache = { list, cc, humans, offenders, blocked, threat };
  return poolCache;
}

/** country of an invented address (null for anything else) */
export function demoCountry(ip: string): string | null {
  return demoPool().cc.get(ip) ?? null;
}

// ── what the visitors ask for ─────────────────────────────────
type Path = readonly [method: string, uri: string, weight: number, bytesMin: number, bytesMax: number];
const SITE_PATHS: Record<'app' | 'shop' | 'api', readonly Path[]> = {
  app: [['GET', '/', 8, 3000, 9000], ['GET', '/login', 4, 4000, 7000], ['POST', '/login', 1.2, 300, 900], ['GET', '/dashboard', 10, 9000, 30000],
    ['GET', '/reports', 4, 8000, 25000], ['GET', '/reports/daily', 3, 12000, 40000], ['GET', '/reports/weekly', 1.5, 12000, 40000],
    ['GET', '/settings', 1, 6000, 12000], ['GET', '/api/session', 9, 200, 600], ['GET', '/api/reports?range=7d', 4, 3000, 20000],
    ['POST', '/api/auth/refresh', 2, 200, 500], ['GET', '/_next/static/chunks/main-app-4f1c2a9e.js', 6, 40000, 90000],
    ['GET', '/_next/static/chunks/app/dashboard/page-91b3e0d2.js', 4, 20000, 60000], ['GET', '/_next/static/css/2b7e6a51.css', 5, 15000, 30000],
    ['GET', '/_next/image?url=%2Fimg%2Flogo.png&w=128&q=75', 3, 4000, 9000], ['GET', '/favicon.ico', 2, 1500, 1500], ['GET', '/manifest.webmanifest', 0.5, 400, 400]],
  shop: [['GET', '/', 8, 20000, 45000], ['GET', '/products', 6, 25000, 60000], ['GET', '/products/blue-mug', 3, 18000, 30000],
    ['GET', '/products/linen-tote', 2.5, 18000, 30000], ['GET', '/products/desk-lamp', 2, 18000, 30000], ['GET', '/category/kitchen', 3, 22000, 50000],
    ['GET', '/search?q=mug', 2, 15000, 35000], ['GET', '/cart', 2, 8000, 15000], ['POST', '/cart/add', 1.2, 300, 800], ['GET', '/checkout', 0.8, 10000, 20000],
    ['POST', '/checkout', 0.3, 500, 1500], ['GET', '/assets/app.3c9e1f.js', 6, 60000, 120000], ['GET', '/assets/style.8a2d4b.css', 6, 20000, 40000],
    ['GET', '/images/p/1042.webp', 5, 30000, 90000], ['GET', '/images/p/2210.webp', 4, 30000, 90000], ['GET', '/robots.txt', 0.5, 120, 120],
    ['GET', '/sitemap.xml', 0.4, 3000, 3000]],
  api: [['GET', '/v1/status', 4, 80, 120], ['GET', '/v1/orders', 3, 2000, 15000], ['GET', '/v1/orders/1042', 3, 600, 1500],
    ['POST', '/v1/orders', 1, 300, 700], ['GET', '/v1/products?page=2', 2, 4000, 12000], ['GET', '/v1/products?page=1', 2, 4000, 12000]],
};
const SITE_HOST = { app: 'app.example.com', shop: 'shop.example.com', api: 'api.example.com' } as const;
const SITE_UP = { app: 'http://app:3000', shop: 'http://shop:8080', api: 'http://api:8000' } as const;
const SITES_W = new Weighted<'app' | 'shop' | 'api'>([['app', 55], ['shop', 35], ['api', 10]]);
const PATHS_W = Object.fromEntries(Object.entries(SITE_PATHS).map(([k, v]) => [k, new Weighted(v.map((p) => [p, p[2]] as const))])) as Record<'app' | 'shop' | 'api', Weighted<Path>>;
const BROWSERS = [
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36',
  'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/19.0 Safari/605.1.15',
  'Mozilla/5.0 (iPhone; CPU iPhone OS 19_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/19.0 Mobile/15E148 Safari/604.1',
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:144.0) Gecko/20100101 Firefox/144.0',
  'Mozilla/5.0 (Linux; Android 15; Pixel 9) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Mobile Safari/537.36',
  'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36 Edg/141.0.0.0',
  'Mozilla/5.0 (iPad; CPU OS 19_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/19.0 Mobile/15E148 Safari/604.1',
];
const BOTS = ['curl/8.11.1', 'python-requests/2.32.3', 'Go-http-client/1.1', 'Mozilla/5.0 zgrab/0.x', 'Mozilla/5.0 (compatible; CensysInspect/1.1; +https://about.censys.io/)',
  'Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)', 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
  'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/116.0.0.0 Safari/537.36'];
const PROBES = ['/.env', '/.git/config', '/wp-login.php', '/xmlrpc.php', '/phpmyadmin/index.php', '/admin/config.php',
  '/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php', '/cgi-bin/luci/;stok=/locale', '/boaform/admin/formLogin', '/actuator/env',
  '/.aws/credentials', '/config.json', '/server-status', '/owa/auth/logon.aspx', '/HNAP1/', '/solr/admin/info/system', '/.DS_Store',
  '/wp-content/plugins/wp-file-manager/readme.txt', '/api/v1/pods', '/geoserver/web/', '/telescope/requests', '/backup.zip', '/db.sql',
  '/.vscode/sftp.json', '/wp-admin/setup-config.php', '/sdk', '/druid/index.html', '/console/'];
const MISSING = ['/products/item-4410', '/old/index.html', '/blog/2019/03/', '/en/about-us', '/images/banner-old.jpg', '/shop/cart.php',
  '/static/js/app.min.js', '/media/catalog/product/a.jpg', '/assets/fonts/roboto.woff', '/api/v2/users', '/sitemap_index.xml', '/feed/'];
const browserOf = (ip: string) => BROWSERS[hash(ip) % BROWSERS.length];

// ── WAF attacks (real OWASP CRS rule ids and messages) ────────
type Hit = readonly [rule: string, msg: string, severity: string, data: string | null, matched: string | null];
interface Attack { method: string; uri: string; ua?: string; site: 'app' | 'shop' | 'api'; hits: Hit[] }
const ATTACKS: readonly Attack[] = [
  { method: 'GET', site: 'shop', uri: "/products?id=1%27%20OR%20%271%27=%271", hits: [['942100', 'SQL Injection Attack Detected via libinjection', '2', "Matched Data: s&sos found within ARGS:id: 1' OR '1'='1", 'detected SQLi using libinjection.']] },
  { method: 'GET', site: 'shop', uri: '/search?q=1%20UNION%20SELECT%20username,password%20FROM%20users--', hits: [['942100', 'SQL Injection Attack Detected via libinjection', '2', 'Matched Data: 1UEok found within ARGS:q: 1 UNION SELECT username,password FROM users--', 'detected SQLi using libinjection.'], ['942190', 'Detects MSSQL code execution and information gathering attempts', '2', 'Matched Data: UNION SELECT found within ARGS:q: 1 UNION SELECT username,password FROM users--', null]] },
  { method: 'GET', site: 'app', uri: "/api/reports?range=7d%27;WAITFOR%20DELAY%20%270:0:5%27--", hits: [['942100', 'SQL Injection Attack Detected via libinjection', '2', "Matched Data: s;Tkn found within ARGS:range: 7d';WAITFOR DELAY '0:0:5'--", 'detected SQLi using libinjection.']] },
  { method: 'GET', site: 'shop', uri: '/search?q=%3Cscript%3Ealert(document.cookie)%3C/script%3E', hits: [['941100', 'XSS Attack Detected via libinjection', '2', 'Matched Data: XSS data found within ARGS:q: <script>alert(document.cookie)</script>', 'detected XSS using libinjection.'], ['941110', 'XSS Filter - Category 1: Script Tag Vector', '2', 'Matched Data: <script> found within ARGS:q: <script>alert(document.cookie)</script>', null]] },
  { method: 'GET', site: 'app', uri: '/login?next=%22%3E%3Csvg/onload=alert(1)%3E', hits: [['941100', 'XSS Attack Detected via libinjection', '2', 'Matched Data: XSS data found within ARGS:next: "><svg/onload=alert(1)>', 'detected XSS using libinjection.']] },
  { method: 'GET', site: 'app', uri: '/download?file=../../../../etc/passwd', hits: [['930100', 'Path Traversal Attack (/../) or (/.../)', '2', 'Matched Data: ../ found within ARGS:file: ../../../../etc/passwd', null], ['930120', 'OS File Access Attempt', '2', 'Matched Data: etc/passwd found within ARGS:file: ../../../../etc/passwd', null]] },
  { method: 'GET', site: 'api', uri: '/v1/export?cmd=;cat%20/etc/passwd', hits: [['932100', 'Remote Command Execution: Unix Command Injection', '2', 'Matched Data: ;cat found within ARGS:cmd: ;cat /etc/passwd', null], ['930120', 'OS File Access Attempt', '2', 'Matched Data: etc/passwd found within ARGS:cmd: ;cat /etc/passwd', null]] },
  { method: 'POST', site: 'app', uri: '/api/upload', hits: [['932160', 'Remote Command Execution: Unix Shell Code Found', '2', 'Matched Data: bin/sh found within ARGS:payload: () { :; }; /bin/sh -c id', null]] },
  { method: 'GET', site: 'shop', uri: '/index.php?s=/Index/%5Cthink%5Capp/invokefunction&function=call_user_func_array&vars[0]=md5&vars[1][]=1', hits: [['933160', 'PHP Injection Attack: High-Risk PHP Function Call Found', '2', 'Matched Data: call_user_func_array found within ARGS:function: call_user_func_array', null]] },
  { method: 'GET', site: 'app', uri: '/', ua: 'sqlmap/1.8.11#stable (https://sqlmap.org)', hits: [['913100', 'Found User-Agent associated with security scanner', '2', 'Matched Data: sqlmap found within REQUEST_HEADERS:User-Agent: sqlmap/1.8.11#stable (https://sqlmap.org)', null]] },
  { method: 'GET', site: 'shop', uri: '/login', ua: 'Mozilla/5.0 (compatible; Nuclei - Open-source project (github.com/projectdiscovery/nuclei))', hits: [['913100', 'Found User-Agent associated with security scanner', '2', 'Matched Data: nuclei found within REQUEST_HEADERS:User-Agent: mozilla/5.0 (compatible; nuclei - open-source project (github.com/projectdiscovery/nuclei))', null]] },
  // methods the sites do not allow (hint in the site form)
  { method: 'PUT', site: 'app', uri: '/api/orders/1042', hits: [['911100', 'Method is not allowed by policy', '2', 'PUT', null]] },
  { method: 'DELETE', site: 'app', uri: '/api/orders/1042', hits: [['911100', 'Method is not allowed by policy', '2', 'DELETE', null]] },
  { method: 'DELETE', site: 'api', uri: '/v1/products/77', hits: [['911100', 'Method is not allowed by policy', '2', 'DELETE', null]] },
];
const ATTACKS_W = new Weighted(ATTACKS.map((a, i) => [a, [9, 5, 3, 6, 3, 6, 3, 2, 4, 3, 2, 3, 1, 2][i]] as const));
const NUMERIC_HOST: Hit = ['920350', 'Host header is a numeric IP address', '4', `Matched Data: ${DEMO_CORDON_IP} found within REQUEST_HEADERS:Host: ${DEMO_CORDON_IP}`, null];
const NO_UA: Hit = ['920320', 'Missing User Agent Header', '5', null, null];

// ── the demo's configuration (written as files for the dashboard to read) ──
export function demoSites(now: number): Site[] {
  const iso = (ms: number) => new Date(ms).toISOString();
  return [
    { id: 'app', enabled: true, domains: ['app.example.com'], upstream: 'app:3000', profile: 'nextjs', waf: 'on', maxBodyMB: 25, cert: 'own',
      authPaths: ['/login', '/api/auth'], authFail: [401, 403], hiddenPaths: ['/api/health'], healthPath: '/', wafSets: ['nextjs'], wafTextArgs: ['q'], wafRawBodyPaths: [],
      wafExceptions: [{ rule: '942100', path: '/api/reports', target: 'ARGS:range', msg: 'SQL Injection Attack Detected via libinjection', by: 'demo@example.com', at: iso(now - 2 * 86400000) }],
      methods: [], headers: { frame: 'deny', noindex: true, permissions: true }, special: [{ path: '/api/upload', kind: 'upload', maxBodyMB: 512, timeoutS: 600 }, { path: '/api/hooks/*', kind: 'webhook', maxBodyMB: 1, timeoutS: 30, open: true }],
      uaRules: true, botCheck: { mode: 'off', ttlH: 24, skipPaths: [] }, lanOnly: false, htmlNoCache: false,
      login: null, ingest: null, updated: iso(now - 9 * 86400000), updatedBy: 'demo@example.com' },
    { id: 'shop', enabled: true, domains: ['shop.example.com', 'www.example.com'], upstream: 'shop:8080', profile: 'generic', waf: 'detect', maxBodyMB: 10, cert: 'shared',
      authPaths: ['/account/login'], authFail: [401, 422], hiddenPaths: ['/admin'], healthPath: '/', wafSets: [], wafTextArgs: ['search'], wafRawBodyPaths: [], wafExceptions: [], methods: [], headers: { frame: 'app', noindex: true, permissions: false }, special: [],
      uaRules: true, botCheck: { mode: 'suspicious', ttlH: 24, skipPaths: ['/api/webhook/*', '/feed.xml'] }, lanOnly: true, htmlNoCache: false, login: { mode: 'all', free: ['/feed.xml'] }, ingest: null, updated: iso(now - 6 * 86400000), updatedBy: 'demo@example.com' },
    { id: 'api', enabled: true, domains: ['api.example.com'], upstream: 'api:8000', profile: 'generic', waf: 'on', maxBodyMB: 4, cert: 'shared',
      authPaths: ['/v1/auth'], authFail: [401, 403], hiddenPaths: [], healthPath: '/', wafSets: [], wafTextArgs: [], wafRawBodyPaths: [], wafExceptions: [], methods: ['PUT', 'PATCH'], headers: { frame: 'app', noindex: true, permissions: false }, special: [{ path: '/v1/export', kind: 'download', timeoutS: 300 }],
      uaRules: true, botCheck: { mode: 'off', ttlH: 24, skipPaths: [] }, lanOnly: false, htmlNoCache: true, login: null,
      ingest: { enabled: true, hostname: 'ingest.example.com', paths: ['/api/ingest/batch', '/api/ingest/heartbeat'], bodyMB: 4, rate: 5, allow: ['203.0.113.64/27'], tokenSet: true },
      updated: iso(now - 4 * 86400000), updatedBy: 'demo@example.com' },
    // the login address in front of the shop (Settings › App sign-in)
    { kind: 'login', id: 'login', enabled: true, domains: ['login.example.com'], upstream: '', profile: 'generic', waf: 'on', maxBodyMB: 1, cert: 'shared',
      authPaths: ['/api/firstfactor'], authFail: [401], hiddenPaths: [], healthPath: '/', wafSets: [], wafTextArgs: [], wafRawBodyPaths: [], wafExceptions: [], methods: [], headers: { frame: 'app', noindex: true, permissions: false }, special: [],
      uaRules: true, botCheck: { mode: 'off', ttlH: 24, skipPaths: [] }, lanOnly: false, htmlNoCache: false, login: null, ingest: null, updated: iso(now - 7 * 86400000), updatedBy: 'demo@example.com' },
  ];
}

/** user-agent rules of the demo (Bans › User agents): a few scanners and one AI crawler blocked, script clients and a
 *  headless browser sent to the bot check – which only the shop has switched on */
/** ban paths of the demo: the default set (version control, secret files) plus WordPress */
export function demoBanPaths(now: number): BanPathSet {
  const at = (days: number) => `${new Date(now - days * 86400000).toISOString().slice(0, 19)}Z`;
  return {
    rules: [
      ...BP_PRESETS.filter((p) => p.id === 'vcs' || p.id === 'secrets').flatMap((p) => p.paths).map((path) => ({ path, note: 'preset', by: null, at: at(4) })),
      ...(BP_PRESETS.find((p) => p.id === 'wordpress')?.paths ?? []).map((path) => ({ path, note: 'preset', by: 'demo@example.com', at: at(2) })),
    ],
  };
}

export function demoUaRules(now: number): UaRuleSet {
  const by = 'demo@example.com';
  const at = (days: number) => `${new Date(now - days * 86400000).toISOString().slice(0, 19)}Z`;
  return {
    blockEmpty: false,
    rules: [
      { text: 'sqlmap', action: 'block', note: 'preset', by, at: at(11) },
      { text: 'nikto', action: 'block', note: 'preset', by, at: at(11) },
      { text: 'zgrab', action: 'block', note: 'preset', by, at: at(11) },
      { text: 'GPTBot', action: 'block', note: 'No training on the shop texts', by, at: at(8) },
      { text: 'python-requests', action: 'check', note: 'Price scrapers', by, at: at(5) },
      { text: 'curl/', action: 'check', note: '', by, at: at(5) },
      { text: 'HeadlessChrome', action: 'check', note: 'Automated browsers', by, at: at(3) },
    ],
  };
}
/** User-Agents the rules above block … */
const UA_BLOCKED = ['sqlmap/1.8.11#stable (https://sqlmap.org)', 'Mozilla/5.0 zgrab/0.x', 'Mozilla/5.00 (Nikto/2.5.0) (Evasions:None) (Test:Port Check)',
  'Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2; +https://openai.com/gptbot)'];
/** … and send to the bot check (the first is a browser that solves it) */
const UA_CHECKED = ['Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/131.0.0.0 Safari/537.36', 'python-requests/2.32.3', 'curl/8.11.1'];

export function demoAllowlist(now: number): AllowEntry[] {
  const iso = (ms: number) => new Date(ms).toISOString();
  return [
    { cidr: '198.51.100.0/29', note: 'Office', created: iso(now - 12 * 86400000), createdBy: 'demo@example.com', expires: null, f2b: true, rate: true, bans: true, geo: true, waf: 'on' },
    { cidr: '2001:db8:4f00::/48', note: 'Uptime checks', created: iso(now - 10 * 86400000), createdBy: 'demo@example.com', expires: null, f2b: false, rate: true, bans: false, geo: false, waf: 'on' },
  ];
}

// ── seeding the database ──────────────────────────────────────
const DAY = 86400000;
const HOUR = 3600000;
/** share of a day's traffic per local hour (0–23) */
const CURVE = [0.22, 0.16, 0.13, 0.12, 0.13, 0.2, 0.38, 0.62, 0.85, 0.98, 1, 1, 0.97, 0.95, 0.93, 0.92, 0.9, 0.88, 0.9, 0.95, 0.92, 0.78, 0.55, 0.35];
const CURVE_SUM = CURVE.reduce((a, b) => a + b, 0);
const JAILS_W = new Weighted<string>([['cordon-probe', 42], ['cordon-notfound', 15], ['cordon-limit', 12], ['cordon-auth', 11], ['cordon-modsec', 20]]);
const STAGES = [600, 3600, 86400];
/** base requests per day at full scale (before weekend, day-to-day noise and the extra traffic kinds) */
export const DAILY = 27000;
/** traffic share of the older week (days 8–14): a little lower, so the week-over-week comparison looks like a real site */
export const OLD_SHARE = 0.87;

export interface SeedOptions { now: number; days?: number; scale?: number }
export interface Bans {
  /** active temporary bans (fail2ban.conf), permanent (fail2ban-permanent.conf) and by hand (manual.conf) */
  temporary: string[]; permanent: string[]; manual: string[];
  /** newest ban per address, for the Fail2Ban database copy */
  bips: { ip: string; jail: string; timeofban: number; bantime: number; bancount: number }[];
}

type Ins = { req: ReturnType<DatabaseSync['prepare']>; waf: ReturnType<DatabaseSync['prepare']>; f2b: ReturnType<DatabaseSync['prepare']>; err: ReturnType<DatabaseSync['prepare']> };
function statements(d: DatabaseSync): Ins {
  return {
    req: d.prepare('INSERT INTO requests(ts, ip, cc, method, uri, proto, status, bytes, rt, geo, ban, mode, allow, host, ua, uar, bot) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)'),
    waf: d.prepare('INSERT INTO waf(ts, unique_id, ip, cc, method, uri, http_code, rule_id, msg, severity, data, matched, host) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)'),
    f2b: d.prepare('INSERT INTO f2b_events(ts, jail, action, ip, cc) VALUES (?,?,?,?,?)'),
    err: d.prepare('INSERT INTO nginx_errors(ts, level, msg, client, modsec) VALUES (?,?,?,?,0)'),
  };
}

/** everything that writes rows: shared by the seed and the live generator */
export class Writer {
  private n = 0;
  private s: Ins;
  private r: Rng;
  constructor(s: Ins, r: Rng) { this.s = s; this.r = r; }
  private cc(ip: string) { return demoCountry(ip); }
  req(ts: number, ip: string, method: string | null, uri: string | null, status: number, o: { bytes?: number; rt?: number; geo?: number; ban?: number; allow?: string | null; host?: string | null; ua?: string | null; proto?: string; uar?: number; bot?: string | null } = {}) {
    const r = this.r;
    const bytes = o.bytes ?? (status === 444 || status === 304 || status === 204 ? 0 : status >= 400 ? between(r, 150, 600) : between(r, 800, 30000));
    const rt = o.rt ?? (status === 444 ? 0 : Math.round((0.002 + r() * r() * 0.35) * 1000) / 1000);
    const cc = this.cc(ip);
    // geo=1: the country filter let the address in (it never does for the other countries)
    this.s.req.run(Math.round(ts), ip, cc, method, uri, method ? (o.proto ?? 'HTTP/2.0') : null, status, bytes, rt,
      o.geo ?? (cc && ALLOWED_SET.has(cc) ? 1 : 0), o.ban ?? 0, null, o.allow ?? null, o.host === undefined ? 'app.example.com' : o.host, o.ua === undefined ? browserOf(ip) : o.ua,
      o.uar ?? 0, o.bot ?? null);
  }
  waf(ts: number, ip: string, method: string, uri: string, code: number | null, hits: readonly Hit[], summary: boolean, host: string | null = null) {
    const id = `${Math.floor(ts / 1000)}.${(++this.n).toString(36)}${Math.floor(this.r() * 1e4)}`;
    for (const h of hits) this.s.waf.run(Math.round(ts), id, ip, this.cc(ip), method, uri, code, h[0], h[1], h[2], h[3], h[4], host);
    if (summary) this.s.waf.run(Math.round(ts), id, ip, this.cc(ip), method, uri, code, '949110', `Inbound Anomaly Score Exceeded (Total Score: ${hits.length * 5})`, '0', null, null, host);
  }
  f2b(ts: number, jail: string, action: string, ip: string) { this.s.f2b.run(Math.round(ts), jail, action, ip, this.cc(ip)); }
  err(ts: number, level: string, msg: string, client: string | null) { this.s.err.run(Math.round(ts), level, msg, client); }

  // ── one request of each kind ──
  human(ts: number, cc?: string) {
    const r = this.r, p = demoPool();
    const country = cc ?? ALLOWED_PICK.pick(r);
    const ips = p.humans.get(country)!;
    const ip = ips[Math.floor(ips.length * Math.pow(r(), 2.2))];
    const site = SITES_W.pick(r);
    const [method, uri, , lo, hi] = PATHS_W[site].pick(r);
    const x = r();
    let status = 200, bytes = between(r, lo, hi);
    if (x < 0.06 && method === 'GET') { status = 304; bytes = 0; }
    else if (x < 0.085 && (uri === '/' || uri === '/dashboard') && site === 'app') { status = 302; bytes = 0; }
    else if (x < 0.115) { status = 404; bytes = between(r, 400, 2000); }
    else if (x < 0.119 && site !== 'shop') status = 401;
    if (method === 'POST' && status === 200 && site === 'app' && uri === '/login') status = r() < 0.8 ? 303 : 401;
    this.req(ts, ip, method, status === 404 && r() < 0.6 ? pick(r, MISSING) : uri, status, { bytes, host: SITE_HOST[site] });
  }
  geoBlocked(ts: number) {
    const r = this.r, p = demoPool();
    const cc = BLOCKED_PICK.pick(r);
    const ips = p.blocked.get(cc)!;
    const ip = ips[Math.floor(ips.length * Math.pow(r(), 1.6))];
    const site = SITES_W.pick(r);
    const uri = r() < 0.45 ? pick(r, PROBES) : r() < 0.5 ? '/' : PATHS_W[site].pick(r)[1];
    this.req(ts, ip, 'GET', uri, 444, { geo: 0, host: r() < 0.15 ? DEMO_CORDON_IP : SITE_HOST[site], ua: r() < 0.6 ? pick(r, BOTS) : pick(r, BROWSERS) });
  }
  threat(ts: number) {
    const r = this.r, p = demoPool();
    const ip = p.threat[Math.floor(p.threat.length * Math.pow(r(), 1.4))];
    this.req(ts, ip, r() < 0.85 ? 'GET' : 'POST', r() < 0.6 ? pick(r, PROBES) : '/', 444, { geo: 0, ban: 2, host: SITE_HOST[SITES_W.pick(r)], ua: pick(r, BOTS) });
  }
  probe(ts: number, ip?: string) {
    const r = this.r;
    const who = ip ?? this.offender();
    this.req(ts, who, 'GET', pick(r, PROBES), 444, { host: r() < 0.25 ? DEMO_CORDON_IP : SITE_HOST[SITES_W.pick(r)], ua: pick(r, BOTS) });
  }
  rate(ts: number) {
    const r = this.r, p = demoPool();
    const ips = p.humans.get(r() < 0.7 ? 'DE' : ALLOWED_PICK.pick(r))!;
    const ip = ips[Math.floor(ips.length * r() * 0.1)];
    const uri = r() < 0.6 ? '/api/session' : '/api/reports?range=7d';
    this.req(ts, ip, 'GET', uri, 429, { host: 'app.example.com' });
    if (r() < 0.04) this.err(ts, 'error', `limiting requests, excess: ${(20 + r() * 4).toFixed(3)} by zone "cordon_general", client: ${ip}, server: app.example.com, request: "GET ${uri} HTTP/2.0", host: "app.example.com"`, ip);
  }
  noSni(ts: number) {
    const r = this.r, p = demoPool();
    const ip = r() < 0.5 ? pick(r, p.threat) : this.offender();
    this.req(ts, ip, null, null, 400, { host: null, ua: null, bytes: 0, rt: 0 });
  }
  attack(ts: number, ip: string, blocked = true) {
    const r = this.r;
    const a = ATTACKS_W.pick(r);
    const detect = a.site === 'shop';
    const status = detect ? (a.uri.startsWith('/search') || a.uri.startsWith('/products') ? 200 : 404) : 403;
    // a request nginx refused itself stands in the access log as GET (the error page)
    this.req(ts, ip, blocked && status === 403 ? 'GET' : a.method, a.uri, blocked ? status : 200, { host: SITE_HOST[a.site], ua: a.ua ?? pick(r, BOTS) });
    this.waf(ts + 1, ip, a.method, a.uri, blocked ? status : 200, a.hits, true, SITE_HOST[a.site]);
  }
  numericHost(ts: number) {
    const ip = this.offender();
    this.req(ts, ip, 'GET', '/', 444, { host: DEMO_CORDON_IP, ua: pick(this.r, BOTS) });
    this.waf(ts, ip, 'GET', '/', null, [NUMERIC_HOST], false);
  }
  noUa(ts: number) {
    const ip = this.offender();
    this.req(ts, ip, 'GET', '/robots.txt', 200, { host: 'shop.example.com', ua: null, bytes: 120 });
    this.waf(ts, ip, 'GET', '/robots.txt', 200, [NO_UA], false);
  }
  /** closed by a user-agent rule (444, uar=1) */
  uaBlocked(ts: number) {
    const r = this.r;
    this.req(ts, this.offender(), 'GET', r() < 0.5 ? '/' : pick(r, PROBES), 444, { host: SITE_HOST[SITES_W.pick(r)], ua: pick(r, UA_BLOCKED), uar: 1 });
  }
  /** the bot check of the shop (mode "suspicious"): the check page, then – for a real browser – the solved check and
   *  the page; a script gets the page or a refusal and gives up; now and then a forged proof */
  botCheck(ts: number) {
    const r = this.r, ip = this.offender(), host = 'shop.example.com';
    const x = r();
    if (x < 0.5) {
      const ua = UA_CHECKED[0];
      this.req(ts, ip, 'GET', '/products', 403, { host, ua, uar: 2, bot: 'c', bytes: 1900, rt: 0 });
      this.req(ts + 1400, ip, 'POST', '/__cordon-check', 204, { host, ua, uar: 2, bot: 'p', rt: 0 });
      this.req(ts + 1700, ip, 'GET', '/products', 200, { host, ua, uar: 2, bytes: 31000 });
    } else if (x < 0.8) this.req(ts, ip, 'GET', r() < 0.5 ? '/' : '/products', 403, { host, ua: pick(r, UA_CHECKED.slice(1)), uar: 2, bot: 'c', bytes: 1900, rt: 0 });
    else if (x < 0.93) this.req(ts, ip, 'POST', '/cart/add', 403, { host, ua: pick(r, UA_CHECKED.slice(1)), uar: 2, bot: 'd', bytes: 150, rt: 0 });
    else this.req(ts, ip, 'POST', '/__cordon-check', 403, { host, ua: pick(r, UA_CHECKED.slice(1)), uar: 2, bot: 'f', bytes: 150, rt: 0 });
  }
  offender(): string {
    const r = this.r, p = demoPool();
    const ips = p.offenders.get(OFFENDER_PICK.pick(r))!;
    return ips[Math.floor(ips.length * Math.pow(r(), 1.3))];
  }
  /** a background request of a random kind (shares as in a real install: mostly passed) */
  any(ts: number, banned: (ts: number) => string | null) {
    const x = this.r();
    if (x < 0.855) return this.human(ts);
    if (x < 0.93) return this.geoBlocked(ts);
    if (x < 0.952) return this.threat(ts);
    if (x < 0.972) return this.probe(ts);
    if (x < 0.98) return this.rate(ts);
    if (x < 0.983) return this.noSni(ts);
    if (x < 0.993) {
      const ip = banned(ts);
      return ip ? this.req(ts, ip, 'GET', pick(this.r, PROBES), 444, { ban: 1, host: SITE_HOST[SITES_W.pick(this.r)], ua: pick(this.r, BOTS) }) : this.geoBlocked(ts);
    }
    if (x < 0.9945) return this.attack(ts, this.offender());
    if (x < 0.9952) return this.numericHost(ts);
    if (x < 0.9955) return this.noUa(ts);
    if (x < 0.9962) return this.serverError(ts);
    if (x < 0.998) return this.uaBlocked(ts);
    if (x < 0.9992) return this.botCheck(ts);
    return this.human(ts);
  }
  serverError(ts: number) {
    const r = this.r, p = demoPool();
    const ips = p.humans.get(ALLOWED_PICK.pick(r))!;
    const ip = pick(r, ips);
    if (r() < 0.6) {
      const uri = pick(r, ['/checkout', '/products', '/cart/add']);
      const method = uri === '/products' ? 'GET' : 'POST';
      this.req(ts, ip, method, uri, 504, { host: 'shop.example.com', rt: 60, bytes: 160 });
      this.err(ts, 'error', `upstream timed out (110: Connection timed out) while reading response header from upstream, client: ${ip}, server: shop.example.com, request: "${method} ${uri} HTTP/2.0", upstream: "${SITE_UP.shop}${uri}", host: "shop.example.com"`, ip);
    } else {
      const uri = pick(r, ['/v1/orders', '/v1/orders/1042']);
      this.req(ts, ip, 'GET', uri, 502, { host: 'api.example.com', rt: 0.004, bytes: 150 });
      this.err(ts, 'error', `upstream prematurely closed connection while reading response header from upstream, client: ${ip}, server: api.example.com, request: "GET ${uri} HTTP/2.0", upstream: "${SITE_UP.api}${uri}", host: "api.example.com"`, ip);
    }
  }
}
const ALLOWED_PICK = new Weighted(ALLOWED_W);
const ALLOWED_SET = new Set<string>(DEMO_ALLOWED);
const BLOCKED_PICK = new Weighted(BLOCKED_W);
const OFFENDER_PICK = new Weighted(OFFENDER_W);

/** requests a person (or bot) per local hour of `ts`, for the live generator */
export function perSecond(ts: number, scale = 1): number {
  return (DAILY * scale * CURVE[new Date(ts).getHours()] / CURVE_SUM) / 3600;
}

/** fills an empty database with `days` days of traffic up to `now`; returns the ban state for the block list files */
export function seedDb(d: DatabaseSync, o: SeedOptions): Bans {
  const now = o.now, days = o.days ?? 14, scale = o.scale ?? 1;
  const r = mulberry32(0x5eed ^ Math.floor(now / DAY));
  const w = new Writer(statements(d), r);
  const start = Math.floor((now - days * DAY) / HOUR) * HOUR;

  // ── Fail2Ban episodes first: they decide who is banned when ──
  const eps: { ts: number; jail: string }[] = [];
  for (let day = 0; day < days; day++) {
    const n = Math.round(26 * (0.8 + 0.4 * r())); // not scaled: a small seed still has every kind of ban
    for (let i = 0; i < n; i++) eps.push({ ts: start + day * DAY + r() * DAY, jail: JAILS_W.pick(r) });
  }
  // a few recent ones, so the overview always has fresh bans
  for (const m of [3, 11, 24, 38, 52]) eps.push({ ts: now - m * 60000, jail: JAILS_W.pick(r) });
  eps.sort((a, b) => a.ts - b.ts);
  const history = new Map<string, number[]>();
  const permanent = new Map<string, number>(); // ip → since
  const newest = new Map<string, { jail: string; ts: number; bantime: number }>();
  const tempEnd = new Map<string, number>();
  for (const e of eps) {
    if (e.ts >= now) continue;
    const ip = w.offender();
    if (permanent.has(ip)) continue;
    let t = e.ts - 4 * 60000;
    // what the jail counted
    if (e.jail === 'cordon-probe') for (let i = 0; i < 5; i++) { t += between(r, 5, 40) * 1000; w.probe(t, ip); w.f2b(t + 300, e.jail, 'found', ip); }
    else if (e.jail === 'cordon-notfound') for (let i = 0; i < 40; i++) { t += between(r, 1, 4) * 1000; w.req(t, ip, 'GET', pick(r, MISSING), 404, { host: SITE_HOST[SITES_W.pick(r)], ua: pick(r, BOTS) }); if (i % 4 === 3) w.f2b(t + 200, e.jail, 'found', ip); }
    else if (e.jail === 'cordon-limit') for (let i = 0; i < 22; i++) { t += between(r, 100, 900); w.req(t, ip, 'GET', '/api/session', 429, { ua: pick(r, BOTS) }); if (i % 2) w.f2b(t + 100, e.jail, 'found', ip); }
    else if (e.jail === 'cordon-auth') for (let i = 0; i < 6; i++) { t += between(r, 3, 20) * 1000; w.req(t, ip, 'POST', '/login', i < 4 ? 401 : 429, { ua: pick(r, BOTS) }); w.f2b(t + 300, e.jail, 'found', ip); }
    else for (let i = 0; i < 3 + between(r, 0, 2); i++) { t += between(r, 10, 90) * 1000; w.attack(t, ip); w.f2b(t + 500, e.jail, 'found', ip); }
    const ban = t + 1500;
    if (ban >= now) continue;
    const prior = (history.get(ip) ?? []).filter((x) => x > ban - 7 * DAY);
    const bantime = STAGES[Math.min(2, prior.length)];
    w.f2b(ban, e.jail, 'ban', ip);
    history.set(ip, [...prior, ban]);
    newest.set(ip, { jail: e.jail, ts: ban, bantime });
    tempEnd.set(ip, ban + bantime * 1000);
    // knocking while banned
    const knocks = between(r, 1, 5);
    for (let i = 0; i < knocks; i++) {
      const k = ban + r() * Math.min(bantime * 1000, 3 * HOUR);
      if (k < now) w.req(k, ip, 'GET', pick(r, PROBES), 444, { ban: 1, host: SITE_HOST[SITES_W.pick(r)], ua: pick(r, BOTS) });
    }
    if (ban + bantime * 1000 < now) w.f2b(ban + bantime * 1000, e.jail, 'unban', ip);
    if (prior.length >= 3) {
      w.f2b(ban + 30000, 'cordon-recidive', 'ban', ip);
      permanent.set(ip, ban + 30000);
      newest.set(ip, { jail: 'cordon-recidive', ts: ban + 30000, bantime: -1 });
    }
  }
  // banned by hand from the dashboard (the action log has the matching rows)
  const manual: string[] = [];
  for (const [ip] of history) {
    if (manual.length >= 3) break;
    if (!permanent.has(ip) && (tempEnd.get(ip) ?? 0) < now) manual.push(ip);
  }
  const permList = [...permanent.keys()];
  const bannedAt = (ts: number) => {
    const ip = permList.length ? pick(r, permList) : null;
    return ip && permanent.get(ip)! < ts ? ip : manual.length ? pick(r, manual) : null;
  };

  // ── background traffic, hour by hour ──
  for (let h = start; h < now; h += HOUR) {
    const day = new Date(h);
    const weekend = day.getDay() === 0 || day.getDay() === 6;
    // days 8–14 feed the week-over-week comparison and the 30-day view; the database stays small through DAILY
    const old = h < now - 7 * DAY ? OLD_SHARE : 1;
    const base = DAILY * scale * old * (weekend ? 0.78 : 1) * (0.85 + 0.3 * mulberry32(Math.floor(h / DAY))());
    const span = Math.min(HOUR, now - h);
    const n = Math.round((base * CURVE[day.getHours()] / CURVE_SUM) * (span / HOUR) * (0.93 + 0.14 * r()));
    for (let i = 0; i < n; i++) w.any(h + r() * span, bannedAt);
    // staff in the office (allowlisted), business hours on weekdays
    const lh = day.getHours();
    if (!weekend && lh >= 8 && lh < 18) {
      const k = Math.round(70 * scale * old * (0.7 + 0.6 * r()));
      for (let i = 0; i < k; i++) {
        const ip = pick(r, OFFICE);
        const [method, uri, , lo, hi] = PATHS_W.app.pick(r);
        w.req(h + r() * span, ip, method, uri, 200, { bytes: between(r, lo, hi), allow: 'frbg' });
      }
    }
    // uptime checks every two minutes (allowlisted for the rate limit), API ingest agents every minute
    for (let m = 0; m < span; m += 120000) {
      for (const [i, ip] of UPTIME.entries()) w.req(h + m + i * 7000 + r() * 2000, ip, 'GET', '/', 200, { host: i ? 'shop.example.com' : 'app.example.com', allow: 'r', ua: 'uptime-check/1.0', bytes: i ? 31000 : 5200 });
    }
    for (let m = 0; m < span; m += 60000) {
      for (const [i, ip] of INGEST_AGENTS.entries()) {
        const ts = h + m + i * 13000 + r() * 1500;
        if (ts >= now) continue;
        const batch = Math.floor(ts / 300000) !== Math.floor((ts - 60000) / 300000);
        w.req(ts, ip, 'POST', batch ? '/api/ingest/batch' : '/api/ingest/heartbeat', batch ? 200 : 204, { host: 'ingest.example.com', ua: 'ingest-agent/2.4.1', bytes: batch ? 64 : 0, rt: batch ? 0.08 + r() * 0.2 : 0.004 });
      }
    }
    // TLS handshakes that fail, now and then
    if (r() < 0.35) { const ip = pick(r, demoPool().threat); w.err(h + r() * span, 'crit', `SSL_do_handshake() failed (SSL: error:0A00006C:SSL routines::bad key share) while SSL handshaking, client: ${ip}, server: 0.0.0.0:443`, ip); }
    if (r() < 0.04) { const ip = w.offender(); w.err(h + r() * span, 'error', `client intended to send too large body: 31457281 bytes, client: ${ip}, server: app.example.com, request: "POST /api/session HTTP/2.0", host: "app.example.com"`, ip); }
  }

  // ── one short outage: the API restarted (refused connections for a few minutes, three days ago) ──
  const out = Math.floor((now - 3 * DAY) / HOUR) * HOUR + 14 * 60000;
  if (out > start) {
    w.err(out, 'warn', `upstream server temporarily disabled while connecting to upstream, client: ${OFFICE[0]}, server: api.example.com, request: "GET /v1/orders HTTP/2.0", upstream: "${SITE_UP.api}/v1/orders", host: "api.example.com"`, OFFICE[0]);
    for (let i = 0; i < Math.max(4, Math.round(60 * scale)); i++) {
      const ts = out + r() * 4 * 60000;
      const ip = pick(r, demoPool().humans.get('DE')!);
      w.req(ts, ip, 'GET', '/v1/orders', 502, { host: 'api.example.com', rt: 0.001, bytes: 150 });
      if (i % 3 === 0) w.err(ts, 'error', `connect() failed (111: Connection refused) while connecting to upstream, client: ${ip}, server: api.example.com, request: "GET /v1/orders HTTP/2.0", upstream: "${SITE_UP.api}/v1/orders", host: "api.example.com"`, ip);
    }
  }

  // ── block lists ──
  const temporary = [...tempEnd].filter(([ip, end]) => end > now && !permanent.has(ip)).map(([ip]) => ip);
  const bips = [...newest].map(([ip, b]) => ({ ip, jail: b.jail, timeofban: Math.floor(b.ts / 1000), bantime: b.bantime, bancount: history.get(ip)?.length ?? 1 }));
  const bans: Bans = { temporary, permanent: permList, manual, bips };
  const pool = demoPool();
  seedDetect(d, { now, rng: mulberry32(0xdec0 ^ Math.floor(now / DAY)), offenders: [...pool.offenders.values()].flat(), people: pool.humans.get('DE') ?? [], cc: demoCountry, bans });
  return bans;
}

/** people, threat lists, settings and the action log */
export function seedConfig(d: DatabaseSync, o: { now: number; hash: (pw: string) => string; password: string; bans: Bans }) {
  const { now } = o;
  const user = d.prepare('INSERT INTO users(email, pw_hash, must_change, created_at, updated_at, role_id, last_login_at, last_login_ip) VALUES (?,?,0,?,?,?,?,?)');
  user.run('demo@example.com', o.hash(o.password), now - 13 * DAY, now - 13 * DAY, 1, now - 2 * HOUR, OFFICE[0]);
  // the other two have random passwords nobody knows (the demo blocks every change anyway)
  const other = () => o.hash(crypto.randomBytes(18).toString('base64url'));
  user.run('operator@example.com', other(), now - 11 * DAY, now - 11 * DAY, 2, now - 20 * HOUR, OFFICE[1]);
  user.run('viewer@example.com', other(), now - 8 * DAY, now - 8 * DAY, 3, now - 3 * DAY, OFFICE[2]);

  const tl = d.prepare('INSERT INTO threat_lists(name, url, interval_h, enabled, created_at, last_run, last_ok, last_error, entries, skipped) VALUES (?,?,?,?,?,?,?,NULL,?,?)');
  tl.run('FireHOL level 1', 'https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset', 24, 1, now - 12 * DAY, now - 3 * HOUR, now - 3 * HOUR, 4471, 12);
  tl.run('IPsum level 3', 'https://raw.githubusercontent.com/stamparm/ipsum/master/levels/3.txt', 24, 1, now - 12 * DAY, now - 5 * HOUR, now - 5 * HOUR, 13958, 3);
  // the Tor list is on by default (schema step 5): the demo shows it as downloaded
  d.prepare('DELETE FROM threat_lists WHERE url = ?').run('https://check.torproject.org/torbulkexitlist');
  tl.run('Tor exit nodes', 'https://check.torproject.org/torbulkexitlist', 1, 1, now - 12 * DAY, now - 40 * 60000, now - 40 * 60000, 1287, 0);
  const set = d.prepare('INSERT INTO settings(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value');
  set.run('threat_state', JSON.stringify({ count: 19640, at: now - 3 * HOUR, error: null, excepted: 2, truncated: 0 }));
  set.run('threat_exceptions', '# partner networks that appear in public lists\n203.0.113.96/28\n');
  // own public addresses: scans that call the proxy by its address show as "own line" under Requests
  set.run('monitor:ownAddresses', DEMO_CORDON_IP);

  const a = d.prepare('INSERT INTO audit(ts, actor, action, target, reason, ok, detail) VALUES (?,?,?,?,?,?,?)');
  const me = 'demo@example.com';
  const [m1, m2, m3] = o.bans.manual;
  const rows: [number, string, string, string | null, string | null, number, string | null][] = [
    [13 * DAY, me, 'Signed in', OFFICE[0], null, 1, null],
    [12.9 * DAY, me, 'Threat list added', 'FireHOL level 1', null, 1, null],
    [12.9 * DAY - 60000, me, 'Threat list added', 'IPsum level 3', null, 1, null],
    [12.8 * DAY, me, 'Allowlist entry added', '198.51.100.0/29 frbg never', 'Office', 1, null],
    [12 * DAY, me, 'Country filter changed', `allow only ${DEMO_ALLOWED.join(' ')}`, null, 1, null],
    [11 * DAY, me, 'Invitation sent', 'operator@example.com', null, 1, 'Operator'],
    [10 * DAY, me, 'Allowlist entry added', '2001:db8:4f00::/48 r never', 'Uptime checks', 1, null],
    [9 * DAY, me, 'Site changed', 'app', null, 1, 'app.example.com'],
    [9 * DAY - 120000, me, 'Certificate requested', 'app', null, 1, null],
    [8 * DAY, me, 'Invitation sent', 'viewer@example.com', null, 1, 'Viewer'],
    [6 * DAY, me, 'Site added', 'shop', null, 1, 'shop.example.com www.example.com'],
    [5 * DAY, 'operator@example.com', 'IP banned permanently', m1 ?? null, 'Scanning the shop for backups', 1, null],
    [4 * DAY, me, 'Site added', 'api', null, 1, 'api.example.com'],
    [4 * DAY - 300000, me, 'Ingest files uploaded', 'api', null, 1, 'serverCrt serverKey caCrt caCrl'],
    [4 * DAY - 360000, me, 'Ingest token set', 'api', null, 1, 'generated'],
    [3 * DAY - 40 * 60000, me, 'Mode: Lockdown', 'lockdown', 'Attack wave from one hosting network', 1, null],
    [3 * DAY - 25 * 60000, me, 'Mode: Normal', 'normal', 'Wave over', 1, null],
    [2 * DAY, 'operator@example.com', 'IP banned permanently', m2 ?? null, 'Brute force on /login', 1, null],
    [1.5 * DAY, me, 'Ban rules changed', 'cordon-fail2ban', null, 1, null],
    [1 * DAY, me, 'Container restarted', 'cordon-fail2ban', 'After changing the ban rules', 1, null],
    [20 * HOUR, 'operator@example.com', 'Signed in', OFFICE[1], null, 1, null],
    [19 * HOUR, 'operator@example.com', 'IP banned permanently', m3 ?? null, null, 1, null],
    [5 * HOUR, me, 'nginx tested', 'cordon-nginx', null, 1, null],
    [2 * HOUR, me, 'Signed in', OFFICE[0], null, 1, null],
  ];
  for (const [ago, actor, action, target, reason, ok, detail] of rows) a.run(now - Math.round(ago), actor, action, target, reason, ok, detail);
  seedNotify(d, now);
  seedSignInsAndForward(d, now);
}

/** countries of earlier sign-ins (v1.2.0) and a log receiver that works; nothing is sent in the demo, so the positions stand
 *  far ahead and no backlog piles up */
function seedSignInsAndForward(d: DatabaseSync, now: number) {
  const c = d.prepare('INSERT INTO login_countries(site, cc, first, last) VALUES (?, ?, ?, ?)');
  for (const [site, cc, first, last] of [['app', 'DE', 80, 0], ['app', 'AT', 40, 2], ['app', 'BR', 0, 0], ['shop', 'DE', 5, 1], ['_dashboard', '', 90, 0]] as const) c.run(site, cc, now - first * DAY - HOUR, now - last * DAY - HOUR);
  const set = d.prepare('INSERT INTO settings(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value');
  set.run('login_country:filled', String(now));
  set.run('forward:config', JSON.stringify({ enabled: true, host: 'logs.example.com', port: 6514, transport: 'tls', kinds: { bans: true, waf: true, signins: true, actions: true }, ca: null, rev: 1 }));
  const far = Number.MAX_SAFE_INTEGER;
  set.run('forward:state', JSON.stringify({ cursors: { bans: far, waf: far, signins: far, audit: far }, lastOk: now - 40 * 1000 }));
}

// ── notifications (v0.13.0): three channels and their last deliveries; the engine does not run in the demo ──
const MIN = 60000;
export const DEMO_CHANNELS = [
  { id: 'demo-mail', kind: 'email', name: 'Ops mail', enabled: true, lang: 'en', quiet: null, secret_enc: null,
    events: ['target_down', 'cert_expiring', 'cert_renew_failed', 'service_down', 'attack_spike', 'mode_changed', 'update_available', 'login_failures', 'tripwire_hit', 'login_new_country', 'forward_failed', 'hook_new_sender', 'hook_refused'],
    email: { to: ['ops@example.com', 'oncall@example.com'] } },
  // the token is shown only as "stored": a placeholder, never opened (the demo sends nothing)
  { id: 'demo-phone', kind: 'ntfy', name: 'Phone', enabled: true, lang: 'en', quiet: { from: '22:00', to: '07:00' }, secret_enc: 'demo-placeholder',
    events: ['target_down', 'cert_expiring', 'cert_renew_failed', 'service_down', 'attack_spike', 'login_failures', 'tripwire_hit'],
    ntfy: { url: 'https://ntfy.sh', topic: 'cordon-alerts-demo', hasToken: true } },
  { id: 'demo-hook', kind: 'webhook', name: 'Chat hook', enabled: true, lang: 'de', quiet: null, secret_enc: null,
    events: ['target_down', 'cert_renew_failed', 'service_down', 'attack_spike', 'tripwire_hit'],
    webhook: { url: 'https://chat.example.com/hooks/ops', headerName: null, hasSecret: false } },
] as const;

/** the channels and the last deliveries: sent, one failing with its next try, a failed one, rows folded into a digest */
function seedNotify(d: DatabaseSync, now: number) {
  d.prepare('INSERT INTO settings(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value').run('notify_channels', JSON.stringify(DEMO_CHANNELS));
  const mode = d.prepare("SELECT id FROM audit WHERE action = 'Mode: Normal' ORDER BY id DESC LIMIT 1").get() as { id: number } | undefined;
  const ins = d.prepare(`INSERT INTO notifications(ts, event, subject, channel_id, channel_name, kind, recovered, attempts, next_try, result, error, payload)
    VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?, '{"subject":"demo","text":"demo"}')`);
  const ch = (id: string) => DEMO_CHANNELS.find((c) => c.id === id)!;
  const row = (ago: number, event: string, subject: string | null, id: string, result: string, error: string | null = null, attempts = 1, next: number | null = null) =>
    ins.run(now - ago, event, subject, id, ch(id).name, ch(id).kind, attempts, next, result, error);
  row(3 * DAY - 24 * MIN, 'mode_changed', mode ? String(mode.id) : null, 'demo-mail', 'failed', 'rejected', 4);
  row(5 * DAY, 'update_available', 'v0.13.0', 'demo-mail', 'sent');
  row(10 * HOUR, 'login_failures', null, 'demo-phone', 'sent', 'digest', 0);
  row(9 * HOUR, 'cert_expiring', '_main', 'demo-phone', 'sent', 'digest', 0);
  row(7 * HOUR, 'digest', null, 'demo-phone', 'sent');
  row(26 * HOUR, 'hook_new_sender', 'app', 'demo-mail', 'sent');
  row(60 * MIN, 'login_new_country', `app|BR|${now - HOUR}`, 'demo-mail', 'sent');
  row(27 * MIN, 'attack_spike', 'waf_blocks', 'demo-mail', 'sent');
  row(27 * MIN, 'attack_spike', 'waf_blocks', 'demo-hook', 'failed', 'connection', 4);
  row(3 * MIN, 'target_down', 'shop', 'demo-hook', 'pending', 'connection', 2, now + 2 * MIN);
  row(3 * MIN, 'target_down', 'shop', 'demo-mail', 'sent');
  row(3 * MIN, 'target_down', 'shop', 'demo-phone', 'sent');
}

/** health.json as the agent writes it: app answers, shop is down since `downSince`, api has not been checked yet */
export function demoHealth(now: number, downSince: number) {
  const iso = (ms: number) => new Date(ms).toISOString();
  return {
    version: 1, written: iso(now),
    sites: {
      app: { state: 'up', fails: 0, since: iso(now - 2 * DAY), status: 200, ms: 42, checked: iso(now - 5000) },
      shop: { state: 'down', fails: Math.max(3, Math.round((now - downSince) / MIN) + 3), since: iso(downSince), status: null, ms: null, checked: iso(now - 5000) },
      login: { state: 'up', fails: 0, since: iso(now - 7 * DAY), status: 200, ms: 11, checked: iso(now - 5000) },
    },
  };
}
