// Invented data of Bans › Detection for the demo mode: the setting, and what each part of it hit in the last days. Uses
// its own random numbers and runs after the other traffic, so the rest of the demo stays the same. Tested in
// test/demo-detect.test.ts.
import type { DatabaseSync } from 'node:sqlite';
import type { Bans, Rng } from './demo-data.ts';

const MIN = 60000, HOUR = 60 * MIN, DAY = 24 * HOUR;
const PATHS = { app: '/backup-4c1e90b7/', shop: '/archive-d27a5f03/', api: '/internal-08be3c96/' } as const;
const HOST = { app: 'app.example.com', shop: 'shop.example.com', api: 'api.example.com' } as const;
const LOGIN = { app: '/login', shop: '/account/login', api: '/v1/auth' } as const;
type SiteId = keyof typeof PATHS;
const SITES = Object.keys(PATHS) as SiteId[];
const NAMES = ['admin', 'administrator', 'root', 'wp-admin', 'postgres'];
const USED = 'backup-5e0c71ad';

/** the agent's answer to GET /detect */
export function demoDetect(now: number) {
  const by = 'demo@example.com';
  const at = (days: number) => `${new Date(now - days * DAY).toISOString().slice(0, 19)}Z`;
  return {
    bots: { attack: true, scraper: false, seo: false, ai: true },
    decoyPath: true, decoyPaths: { ...PATHS }, decoyNames: NAMES,
    tripwires: [
      { name: USED, note: 'Backup server, deploy notes', by, at: at(9) },
      { name: 'svc-91f4d2be', note: 'Team wiki, page "Accounts"', by, at: at(9) },
      { name: 'reports-c36a08f1', note: '', by, at: at(2) },
    ],
    watch: true, botCounts: { attack: 93, scraper: 178, seo: 167, ai: 64 }, updated: at(2), updatedBy: by,
  };
}

const TOOLS = ['sqlmap/1.8.11#stable (https://sqlmap.org)', 'Mozilla/5.0 (compatible; Nuclei - Open-source project (github.com/projectdiscovery/nuclei))',
  'WPScan v3.8.28 (https://wpscan.com/wordpress-security-scanner)', 'masscan/1.3 (https://github.com/robertdavidgraham/masscan)', 'feroxbuster/2.11.0'];
const WORDPRESS = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36';
/** what the stricter level notices (rules of paranoia level 2), ordinary requests among them */
const WATCHED: readonly [weight: number, site: SiteId, method: string, uri: string, status: number, hits: readonly [string, string, string][]][] = [
  [9, 'shop', 'GET', '/search?q=men%27s%20shoes%20--%20size%2042', 200, [['942440', 'SQL Comment Sequence Detected', "Matched Data: --  found within ARGS:q: men's shoes -- size 42"]]],
  [7, 'shop', 'GET', '/products?sort=price&order=desc%20limit', 200, [['942360', 'Detects concatenated basic SQL injection and SQLLFI attempts', 'Matched Data: desc limit found within ARGS:order: desc limit']]],
  [6, 'app', 'GET', '/api/reports?filter=status=1%20or%20owner=2', 200, [['942130', 'SQL Injection Attack: SQL Boolean-based attack detected', 'Matched Data: 1 or owner=2 found within ARGS:filter: status=1 or owner=2'], ['942390', 'SQL Injection Attack', 'Matched Data: or owner=2 found within ARGS:filter: status=1 or owner=2']]],
  [4, 'api', 'GET', '/v1/orders?note=$(id)', 200, [['932236', 'Remote Command Execution: Unix Command Injection (command without evasion)', 'Matched Data: id found within ARGS:note: $(id)']]],
  [3, 'app', 'GET', '/files?path=~/notes/%2Ahidden', 200, [['932200', 'RCE Bypass Technique', 'Matched Data: *hidden found within ARGS:path: ~/notes/*hidden']]],
];

type Stmt = { run: (...p: (string | number | null)[]) => unknown };
export function seedDetect(d: DatabaseSync, o: { now: number; rng: Rng; offenders: readonly string[]; people: readonly string[]; cc: (ip: string) => string | null; bans: Bans }) {
  const { now, rng: r, cc } = o;
  const req = d.prepare('INSERT INTO requests(ts, ip, cc, method, uri, proto, status, bytes, rt, geo, ban, host, ua, uar) VALUES (?,?,?,?,?,?,?,?,?,1,0,?,?,?)') as Stmt;
  const row = (table: string) => d.prepare(`INSERT INTO ${table}(ts, unique_id, ip, cc, method, uri, http_code, rule_id, msg, severity, data) VALUES (?,?,?,?,?,?,?,?,?,?,?)`) as Stmt;
  const waf = row('waf'), watch = row('waf_watch');
  const f2b = d.prepare('INSERT INTO f2b_events(ts, jail, action, ip, cc) VALUES (?,?,?,?,?)') as Stmt;
  const pick = <V,>(list: readonly V[]): V => list[Math.floor(r() * list.length)];
  let n = 0;
  const id = (ts: number) => `${Math.floor(ts / 1000)}.d${(++n).toString(36)}`;
  // one address per hit: the first one already bans it, the block list files stay as they are (the bans are over)
  const taken = new Set([...o.bans.temporary, ...o.bans.permanent, ...o.bans.manual, ...o.bans.bips.map((b) => b.ip)]);
  const free = o.offenders.filter((ip) => !taken.has(ip));
  if (!free.length) return;
  const ban = (ts: number, ip: string) => {
    f2b.run(ts + 400, 'cordon-decoy', 'found', ip, cc(ip));
    f2b.run(ts + 900, 'cordon-decoy', 'ban', ip, cc(ip));
    f2b.run(ts + 900 + 10 * MIN, 'cordon-decoy', 'unban', ip, cc(ip));
  };
  const closed = (ts: number, ip: string, site: SiteId, uri: string, ua: string, uar: number) => {
    req.run(ts, ip, cc(ip), 'GET', uri, 'HTTP/1.1', 444, 0, 0, HOST[site], ua, uar);
    ban(ts, ip);
  };
  const signIn = (ts: number, ip: string, site: SiteId, rule: string, name: string) => {
    req.run(ts, ip, cc(ip), 'POST', LOGIN[site], 'HTTP/1.1', 403, 412, 0.002, HOST[site], WORDPRESS, 0);
    waf.run(ts + 1, id(ts), ip, cc(ip), 'POST', LOGIN[site], 403, rule, rule === '12101' ? 'Tripwire name on a sign-in path' : 'Decoy name on a sign-in path', null, name);
    ban(ts, ip);
  };
  // every hit is at least 15 minutes old, so its ten-minute ban has ended
  for (let day = 0; day < 6; day++) {
    const at = () => Math.round(now - 15 * MIN - day * DAY - r() * (DAY - 16 * MIN));
    for (let i = 0; i < 14; i++) closed(at(), pick(free), pick(SITES), pick(['/', '/', '/login', '/robots.txt']), pick(TOOLS), 3);
    for (let i = 0; i < 3; i++) { const s = pick(SITES); closed(at(), pick(free), s, PATHS[s] + pick(['', '', 'db.sql', 'index.php']), WORDPRESS, 0); }
    for (let i = 0; i < 5; i++) signIn(at(), pick(free), pick(SITES), '12100', pick(['admin', 'admin', 'root', 'administrator', 'wp-admin']));
  }
  signIn(Math.round(now - 2 * DAY - 3 * HOUR), free[0], 'app', '12101', USED);

  // watch level: mostly people whose search text looks odd, and one address that tries many things
  const bag = WATCHED.flatMap((w) => Array.from({ length: w[0] }, () => w));
  const curious = free[free.length - 1];
  for (let i = 0; i < 260; i++) {
    const ts = Math.round(now - 5 * MIN - r() * 6 * DAY);
    const [, site, method, uri, status, hits] = pick(bag);
    const ip = i % 5 === 0 || !o.people.length ? curious : pick(o.people);
    req.run(ts, ip, cc(ip), method, uri, 'HTTP/2.0', status, 5200, 0.04, HOST[site], WORDPRESS, 0);
    const uid = id(ts);
    for (const [rule, msg, data] of hits) watch.run(ts + 1, uid, ip, cc(ip), method, uri, status, rule, msg, '2', data);
  }
}
