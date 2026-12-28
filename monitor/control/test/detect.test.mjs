// Detection: the setting (shared cases in monitor/app/test/fixtures/detect-cases.json), the shipped user-agent list, the
// part of it that stands in a site file, and that the Fail2Ban filters and the scripts know the same names.
// Run: node --test 'monitor/control/test/*.test.mjs'
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  BOT_COUNTS, BOT_GROUPS, BOT_LIST, checkDetect, DECOY_PATH_RE, DECOY_WORDS, defaultDetect, FETCHERS, newDecoyPath, renderBotList, siteDetect, storedDetect, withPaths, wordPatterns,
} from '../detect.mjs';
import { checkUaRule } from '../ua-rules.mjs';
import { decoyRules, renderSite, ruleGroups } from '../sites.mjs';

const ROOT = new URL('../../../', import.meta.url);
const read = (p) => readFileSync(new URL(p, ROOT), 'utf8');
const F = JSON.parse(read('monitor/app/test/fixtures/detect-cases.json'));
const build = (c) => {
  const o = { ...structuredClone(F.base), ...(c.patch ?? {}) };
  for (const k of Object.keys(o)) if (o[k] === null) delete o[k];
  if (c.names) o.decoyNames = Array.from({ length: c.names }, (_, i) => `name-${i}`);
  if (c.tripwires) o.tripwires = Array.from({ length: c.tripwires }, (_, i) => ({ name: `svc-${i}` }));
  return o;
};
for (const c of F.cases) {
  test(`setting: ${c.name}`, () => {
    if (!c.ok) return assert.throws(() => checkDetect(build(c)), (e) => e.status === 422 && e.detect === true && e.message === c.error);
    const r = checkDetect(build(c));
    for (const [k, v] of Object.entries(c.want ?? {})) assert.deepEqual(r[k], v);
    assert.deepEqual(checkDetect(r), r, 'a clean copy stays as it is');
  });
}

test('stored: defaults are valid; paths, user and date survive, a foreign path is dropped', () => {
  const d = defaultDetect();
  assert.deepEqual(d.bots, { attack: true, scraper: false, seo: false, ai: false });
  assert.deepEqual(storedDetect(JSON.parse(JSON.stringify(d))), d);
  const r = storedDetect({ ...d, updated: '2026-12-28T10:00:00.000Z', updatedBy: 'a@example.com', paths: { app: '/backup-7f3a91c2/', b: '/";}', 'C!': '/backup-7f3a91c2/' } });
  assert.deepEqual([r.updated, r.updatedBy, r.paths], ['2026-12-28T10:00:00.000Z', 'a@example.com', { app: '/backup-7f3a91c2/' }]);
});

test('decoy paths: one per site, stable, in the form the site file and the filter expect', () => {
  const a = withPaths({}, ['app', 'shop']);
  assert.ok(Object.values(a).every((p) => DECOY_PATH_RE.test(p)) && a.app !== a.shop);
  assert.equal(withPaths(a, ['shop', 'app']), a, 'nothing missing: the same object');
  const b = withPaths(a, ['app', 'shop', 'new']);
  assert.deepEqual([b.app, b.shop], [a.app, a.shop]);
  for (let i = 0; i < 50; i++) assert.match(newDecoyPath(), DECOY_PATH_RE);
  const probe = read('fail2ban/filter.d/cordon-probe.conf');
  assert.ok(probe.includes(`/(?:${DECOY_WORDS.join('|')})-[0-9a-f]{8}(?:`), 'cordon-probe.conf knows the same words');
});

test('list: counts, every text a valid rule, none twice; notices for the sources', () => {
  for (const g of BOT_GROUPS) assert.equal(BOT_COUNTS[g], BOT_LIST[g].length);
  // short texts and texts made of hex digits turn up in hashes and other words
  for (const t of BOT_LIST.attack) assert.ok((t.length >= 5 || t === 'zmeu') && !/^[0-9a-f]+$/i.test(t), t);
  const all = BOT_GROUPS.flatMap((g) => BOT_LIST[g]);
  for (const text of all) checkUaRule({ text, action: 'block' });
  assert.equal(new Set(all.map((t) => t.toLowerCase())).size, all.length);
  const n = read('THIRD_PARTY_NOTICES');
  for (const s of ['nginx-ultimate-bad-bot-blocker', 'awesome-lists', 'coreruleset', 'ai.robots.txt', 'MIT License', 'Apache License']) assert.ok(n.includes(s), s);
  assert.match(read('monitor/control/Dockerfile'), /detect\.mjs bot-list\.json/);
});

const ALL = { attack: true, scraper: true, seo: true, ai: true };
const lines = (b) => renderBotList({ attack: false, scraper: false, seo: false, ai: false, ...b }).split('\n').filter((l) => l && !l.startsWith('#'));
/** what the rendered map gives for a User-Agent (nginx takes the first expression that matches) */
const valueOf = (list) => { const m = list.map((l) => /^"~\*(.*)" (\d);$/.exec(l)).map((x) => [new RegExp(x[1], 'i'), x[2]]); return (ua) => m.find(([re]) => re.test(`1:${ua}`))?.[1] ?? '0'; };

test('list: rendered only for groups that are on, attack tools first with a value of their own, no entry near 4096 bytes', () => {
  assert.deepEqual(lines({}), []);
  const all = lines(ALL), value = valueOf(all);
  // nothing in an entry can end the quoted string or start a variable; 1 is the value of an own rule and never used here
  for (const l of all) { assert.match(l, /^"~\*\^1:\.\{0,500\}(?:\(\?<!\[a-z0-9\]\))?\(\?:[A-Za-z0-9\\|]+\)(?:\(\?!\[a-z\]\))?" [34];$/); assert.ok(l.length < 3000); }
  assert.ok(all[0].endsWith(' 3;') && all.at(-1).endsWith(' 4;'));
  for (const [g, list] of Object.entries(BOT_LIST)) for (const t of list) assert.notEqual(value(`Mozilla/5.0 (${t.toUpperCase()})`), '0', `${g}: ${t}`);
});

test('list: attack tools as they name themselves', () => {
  const value = valueOf(lines({ attack: true }));
  for (const ua of ['sqlmap/1.9', 'sqlmap/1.8.11#stable (https://sqlmap.org)', 'Mozilla/5.0 (compatible; Nuclei - Open-source project (github.com/projectdiscovery/nuclei))', 'Nuclei - Open-source project (github.com/projectdiscovery/nuclei)',
    'Mozilla/5.0 zgrab/0.x', 'masscan/1.3 (https://github.com/robertdavidgraham/masscan)', 'Mozilla/5.00 (Nikto/2.1.6) (Evasions:None) (Test:000001)', 'Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)',
    'WPScan v3.8.28 (https://wpscan.com/wordpress-security-scanner)', 'gobuster/3.6', 'feroxbuster/2.11.0', 'Fuzz Faster U Fool v2.1.0-dev', 'Wfuzz/3.1.0', 'DirBuster-1.0-RC1 (http://www.owasp.org/index.php/Category:OWASP_DirBuster_Project)',
    'WhatWeb/0.5.5', 'commix/v3.9 (https://commixproject.com)', 'Arachni/v1.5.1', 'ZmEu', 'fimap.sourceforge.net/v1.00', 'Mozilla/5.0 [en] (X11, U; OpenVAS-VT 21.4.4)', 'libredtail-http', 'Mozilla/5.0 (compatible; CensysInspect/1.1; +https://about.censys.io/)'])
    assert.equal(value(ua), '3', ua);
});

test('list: ordinary user agents – no browser, preview, webhook sender, package tool, monitor or app is an attack tool', () => {
  const attack = valueOf(lines({ attack: true })), all = valueOf(lines(ALL));
  const CH = 'AppleWebKit/537.36 (KHTML, like Gecko)', IOS = 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko)';
  // nothing of the whole list
  const ORDINARY = [
    `Mozilla/5.0 (Windows NT 10.0; Win64; x64) ${CH} Chrome/142.0.0.0 Safari/537.36`, `Mozilla/5.0 (Windows NT 10.0; Win64; x64) ${CH} Chrome/142.0.0.0 Safari/537.36 Edg/142.0.0.0`,
    'Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:145.0) Gecko/20100101 Firefox/145.0', 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.5 Safari/605.1.15',
    `${IOS} Version/18.5 Mobile/15E148 Safari/604.1`, `Mozilla/5.0 (Linux; Android 10; K) ${CH} Chrome/142.0.0.0 Mobile Safari/537.36`, `Mozilla/5.0 (Linux; Android 15; SM-S938B) ${CH} SamsungBrowser/28.0 Chrome/130.0.0.0 Mobile Safari/537.36`,
    `Mozilla/5.0 (Windows NT 10.0; Win64; x64) ${CH} Chrome/141.0.0.0 Safari/537.36 OPR/125.0.0.0`, `Mozilla/5.0 (X11; Linux x86_64) ${CH} Chrome/140.0.0.0 Safari/537.36 Vivaldi/7.6.3797.52`, 'Mozilla/5.0 (Windows NT 10.0; WOW64; Trident/7.0; rv:11.0) like Gecko',
    `${IOS} Mobile/22F76 Instagram 385.0.0.37.75 (iPhone16,2; iOS 18_5; de_DE; de; scale=3.00; 1179x2556; 741064123)`, `${IOS} Mobile/22F76 [FBAN/FBIOS;FBAV/512.0.0.52.99;FBBV/732561234;FBDV/iPhone16,2;FBMD/iPhone;FBSN/iOS;FBSV/18.5;FBSS/3;FBCR/;FBID/phone;FBLC/de_DE;FBOP/80]`,
    `Mozilla/5.0 (Linux; Android 14; SM-A546B Build/UP1A.231005.007; wv) ${CH} Version/4.0 Chrome/138.0.7204.179 Mobile Safari/537.36 trill_400203 BytedanceWebview/d8a21c6 musical_ly_2024002030`, `${IOS} CriOS/142.0.7444.46 Mobile/15E148 Safari/604.1`,
    `${IOS} GSA/390.0.807071253 Mobile/15E148 Safari/604.1`, `Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) ${CH} Slack/4.46.101 Chrome/140.0.0.0 Electron/38.1.2 Safari/537.36`, `Mozilla/5.0 (Windows NT 10.0; Win64; x64) ${CH} Teams/25290.205.4069.4894 Chrome/140.0.0.0 Safari/537.36`,
    `Mozilla/5.0 (Linux; Android 14; Pixel 8 Build/AP2A.240805.005; wv) ${CH} Version/4.0 Chrome/139.0.0.0 Mobile Safari/537.36 LinkedInApp`,
    'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)', 'Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)', 'Mozilla/5.0 (compatible; YandexBot/3.0; +http://yandex.com/bots)', 'DuckDuckBot/1.1; (+http://duckduckgo.com/duckduckbot.html)',
    'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15 (Applebot/0.1; +http://www.apple.com/go/applebot)', 'Mozilla/5.0 (compatible; Baiduspider/2.0; +http://www.baidu.com/search/spider.html)',
    'facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)', 'WhatsApp/2.24.20.89 A', 'Slackbot-LinkExpanding 1.0 (+https://api.slack.com/robots)', 'Twitterbot/1.0', 'LinkedInBot/1.0 (compatible; Mozilla/5.0; Apache-HttpClient +http://www.linkedin.com)',
    'TelegramBot (like TwitterBot)', 'Mozilla/5.0 (compatible; Discordbot/2.0; +https://discordapp.com)', 'Mozilla/5.0 (Windows NT 6.1; WOW64) SkypeUriPreview Preview/0.5 skype-url-preview@microsoft.com', 'Mozilla/4.0 (compatible; ms-office; MSOffice rmj)',
    'GitHub-Hookshot/0bfac12', 'GitHub-Hookshot/bfac', 'GitHub-Hookshot/7b0fac1', 'GitLab/17.5.1-ee', 'Stripe/1.0 (+https://stripe.com/docs/webhooks)', 'PayPal IPN ( https://www.paypal.com/ipn )', 'Shopify-Captain-Hook', 'Bitbucket-Webhooks/2.0', 'TwilioProxy/1.1', 'Zapier', 'Svix-Webhooks/1.42.0 (sender-9YMgn; +https://www.svix.com/http-sender/)',
    'docker/28.3.3 go/go1.24.5 git-commit/41bfac5 kernel/6.8.0-71-generic os/linux arch/amd64 UpstreamClient(Docker-Client/28.3.3 \\(linux\\))', 'docker/27.5.1 go/go1.22.11 git-commit/4c9b3b0 kernel/6.11.2-amd64 os/linux arch/amd64', 'docker/20.10.25 go/go1.20 git-commit/5df983c kernel/6.3.0-kali1-amd64 os/linux arch/amd64',
    'containerd/v2.1.4', 'git/2.51.0', 'npm/10.9.2 node/v22.17.0 linux x64 workspaces/false', 'pip/25.1.1 {"ci":null,"cpu":"x86_64","implementation":{"name":"CPython"}}', 'Debian APT-HTTP/1.3 (2.9.8)', 'Composer/2.8.10 (Linux; 6.8.0-71-generic; PHP 8.3.6; cURL 8.5.0; Platform-PHP 8.1.0)',
    'curl/8.15.0', 'Wget/1.21.4', 'python-requests/2.32.4', 'Go-http-client/2.0', 'okhttp/4.12.0', 'axios/1.11.0', 'Dart/3.8 (dart:io)', 'Apache-HttpClient/5.4 (Java/21.0.8)', 'node', 'PostmanRuntime/7.45.0', 'insomnia/11.4.0', 'k6/1.2.0 (https://k6.io/)',
    'Uptime-Kuma/2.0.0', 'Mozilla/5.0+(compatible; UptimeRobot/2.0; http://www.uptimerobot.com/)', 'Pingdom.com_bot_version_1.4_(http://www.pingdom.com/)', 'Better Stack Better Uptime Bot Mozilla/5.0', 'Blackbox Exporter/0.27.0', 'Prometheus/3.5.0', 'Datadog/Synthetics', 'StatusCake', 'HetrixTools Uptime Monitoring Bot. https://hetrix.tools/uptime-monitoring-bot.html', 'Site24x7',
    'WiFiMap/7.21.0 (com.wifimap.mapwifi; build:3; iOS 18.5.0) Alamofire/5.9.1', 'OpenMapTiles/3.15', 'OpenMapTilesAndroid/11 (nMapView)', 'NMap/5.24 (Android 14; map)', 'Nextcloud-android/3.33.0', 'Mozilla/5.0 (Windows) mirall/3.16.6stable-Win64 (Nextcloud, windows-10.0.26100)', 'Home Assistant/2025.9.1-14555 (Android 15; Pixel 9)',
    'Expo/1017756 CFNetwork/3826.500.131 Darwin/24.5.0', 'Thunderbird/140.2.0', 'Feedly/1.0 (+http://www.feedly.com/fetcher.html; 12 subscribers)', 'AppleCoreMedia/1.0.0.22F76 (iPhone; U; CPU OS 18_5 like Mac OS X; de_de)', 'VLC/3.0.21 LibVLC/3.0.21',
    'com.example.app/0nikto1 build/deadbeefbfac', 'client/3.2 (build 9fimap3)', 'worker/1.4 rev:commixture', 'arachnid/2.0', 'Nucleic/1.4', 'Sentry/25.8 (rev 0bfac12de41bfac5)'];
  assert.ok(ORDINARY.length >= 60, String(ORDINARY.length));
  for (const ua of ORDINARY) assert.equal(attack(ua), '0', ua);
  for (const ua of ORDINARY) assert.equal(all(ua), '0', `whole list: ${ua}`);
  // services a site owner orders: in the group for services, never banned
  for (const ua of ['Mozilla/5.0 (compatible; Detectify) +https://detectify.com/bot/1', 'Mozilla/5.0 (compatible; Hexometer/1.0)', 'SiteLockSpider [en] (WinNT; I ;Nav)']) { assert.equal(attack(ua), '0', ua); assert.equal(all(ua), '4', ua); }
  // names with "Bot" behind them are entries of their own
  for (const ua of ['Mozilla/5.0 (compatible; SemrushBot/7~bl; +http://www.semrush.com/bot.html)', 'TurnitinBot/3.0', 'omgilibot/0.4', 'trendictionbot0.5.0']) assert.equal(all(ua), '4', ua);
});

test('fetchers: search engines, previews and mail programs, as words; the dashboard has the same list', () => {
  const res = wordPatterns(FETCHERS, { end: false }).map((p) => new RegExp(p, 'i'));
  const is = (ua) => res.some((r) => r.test(ua));
  for (const ua of ['Mozilla/5.0 (Linux; Android 6.0.1) (compatible; Googlebot/2.1; +http://www.google.com/bot.html)', 'AdsBot-Google-Mobile (+http://www.google.com/mobile/adsbot.html)', 'Mozilla/5.0 (Windows NT 5.1) Gecko/20100101 Firefox/11.0 (via ggpht.com GoogleImageProxy)',
    'Slackbot 1.0', 'WhatsApp/2', 'YahooMailProxy; https://help.yahoo.com/kb/yahoo-mail-proxy-SLN28749.html', 'Microsoft Office/16.0 (Windows NT 10.0; Microsoft Outlook 16.0.17928; Pro)', 'Mozilla/5.0 (compatible; bingbot/2.0)']) assert.ok(is(ua), ua);
  for (const ua of ['curl/8.15.0', 'python-requests/2.32.4', 'Mozilla/5.0 (X11; Linux x86_64) Chrome/142.0.0.0', 'xGooglebot/1', '']) assert.ok(!is(ua), ua);
  const m = /export const FETCHERS: readonly string\[\] = (\[[\s\S]*?\]);/.exec(read('monitor/app/lib/detect-limits.ts'))[1];
  assert.deepEqual([...m.matchAll(/'([^']+)'/g)].map((x) => x[1]), FETCHERS);
});

const site = (over = {}) => ({ id: 'my-app', enabled: true, domains: ['app.example.com'], upstream: 'app:3000', profile: 'generic', waf: 'on', maxBodyMB: 25,
  cert: 'shared', authPaths: ['/login'], hiddenPaths: [], special: [], ingest: null, wafSets: [], ...over });
const d = (over = {}) => siteDetect({ ...defaultDetect(), paths: { 'my-app': '/backup-7f3a91c2/' }, ...over }, 'my-app');
const off = d({ decoyPath: false, watch: false });
const appRobots = { headers: { frame: 'app', noindex: false, permissions: false } };

test('site: all switches off = the file without the setting; that one only adds the log of the attack list', () => {
  for (const s of [site(), site({ waf: 'off' }), site(appRobots)]) assert.equal(renderSite(s, { detect: off }), renderSite(s));
  const out = renderSite(site());
  assert.ok(!/12\d\d\d|decoy_path|decoyname|__robots|error-decoy/.test(out));
  assert.ok(out.includes('    3 3;\n    4 1;\n'));
  assert.ok(out.includes('    access_log /var/log/nginx/cordon.decoy.log cordon_decoy_my_app if=$cordon_decoy_my_app;'));
  // no line for an address the ban paths do not apply to; an attack tool counts also with a forged cross-site header
  assert.ok(out.includes('map "$cordon_xs_my_app:$cordon_trap_ok_my_app:$cordon_uar_my_app:0:0" $cordon_decoy_my_app {\n    default 0;\n    "~^.:1:3:" ua;'));
  assert.match(out, /xs=\$cordon_xs_my_app why=\$cordon_decoy_my_app br=\$cordon_browser_my_app';/);
});

test('site: decoy path – closed right after the ban paths, named in robots.txt of the edge or added to the application\'s', () => {
  const edge = renderSite(site(), { detect: d() });
  assert.ok(edge.includes('    if ($cordon_trap_my_app) { return 444; }\n    if ($cordon_decoy_hit_my_app = 1) { return 444; }\n    if ($cordon_decoy_hit_my_app ~ "[23]") { return 404; }\n'));
  // path : known fetcher : browser – 1 closed, 2 the 404 page and a line, 3 the 404 page only
  assert.ok(edge.includes('    "1:0:0" 1;\n    "1:0:1" 2;\n    "~^1:1:" 3;\n'));
  assert.ok(edge.includes('    "~^0:1:.:[12]:" path;'), 'never for a request sent for another site, never for a fetcher');
  assert.ok(edge.includes('"~*^1:/backup-7f3a91c2(?:[/;]|$)" 1;'));
  assert.ok(edge.includes('return 200 "User-agent: *\\nDisallow: /\\nDisallow: /backup-7f3a91c2/\\n";'));
  assert.ok(!edge.includes('__robots'));
  const app = renderSite(site(appRobots), { detect: d() });
  const loc = app.slice(app.indexOf('location = /robots.txt {'), app.indexOf('location = /__robots-add.txt {'));
  for (const l of ['proxy_set_header Accept-Encoding "";', 'add_after_body /__robots-add.txt;', 'error_page 404 =200 /__robots-only.txt;', 'error_page 502 503 504 =503 /__maintenance.html;', 'expires $cordon_robots_exp_my_app;'])
    assert.ok(loc.includes(l), l);
  assert.ok(app.includes('if ($cordon_robots_skip_my_app) { return 200 ""; }'), 'nothing is added to a compressed answer');
  assert.ok(app.includes('    "~*^(?:identity)?:text/plain" 0;'));
  // a page setting of the site still applies to the answer
  assert.ok(renderSite(site({ ...appRobots, htmlNoCache: true }), { detect: d() }).includes('default $cordon_html_exp_my_app;'));
  assert.throws(() => renderSite(site(), { detect: { ...off, path: '/x";}/' } }), (e) => e.status === 400);
});

test('site: decoy names – only on the sign-in paths, in every WAF mode, the 403 has a log line of its own', () => {
  const x = d({ decoyPath: false, watch: false, decoyNames: ['Admin'], tripwires: [{ name: 'svc-1' }] });
  for (const waf of ['on', 'detect', 'off']) {
    const out = renderSite(site({ waf }), { detect: x });
    const login = out.slice(out.indexOf('location ~* "^/(login)'), out.indexOf('    location / {'));
    assert.equal(out.split('id:12100').length, 2);
    assert.ok(login.includes('id:12100') && login.includes('id:12101'));
    assert.ok(login.indexOf('id:12101') < login.indexOf('id:12100'), 'a tripwire counts first');
    assert.equal(login.includes('        modsecurity on;'), waf === 'off');
    assert.equal(login.includes('id:12102'), waf === 'off', 'a site without WAF runs only these rules');
    assert.ok(out.includes('    error_page 460 =403 /__error-decoy.html;'));
    assert.ok(out.includes('up="decoy" login=0 uar='), 'neither one more WAF block nor a failed sign-in');
  }
  const none = renderSite(site({ authPaths: [] }), { detect: x });
  assert.ok(!none.includes('12100') && !none.includes('error-decoy'), 'no sign-in path, no rule');
});

test('decoy rules: names only as letters, digits and \\xHH, in lower case, long lists in several rules', () => {
  const R = decoyRules(['O\'Neil "x" $1', 'admin'], []);
  assert.ok(R[1].includes('@rx \\A(?:o\\x27neil\\x20\\x22x\\x22\\x20\\x241|admin)\\z'));
  assert.ok(R[1].startsWith('SecRule ARGS_POST|ARGS "') && R[1].includes('t:trim,t:lowercase') && !R[1].includes('ctl:'));
  assert.ok(R[2].startsWith('SecRule MATCHED_VARS_NAMES "') && R[2].includes('ctl:ruleEngine=On'));
  // the fields that count: named like a user name in their last part, never a password, never the query string
  const field = new RegExp(/"@rx \(\?i\)(\S+)" /.exec(R[2])[1], 'i');
  for (const n of ['ARGS_POST:username', 'ARGS_POST:1_email', 'ARGS_POST:data[user][email]', 'ARGS_POST:user[]', 'ARGS_POST:LoginID', 'ARGS_POST:log', 'ARGS_POST:Benutzerkennung', 'ARGS_POST:kontonummer', 'ARGS:json.user.name', 'ARGS:json.userId', 'ARGS:json.identifier'])
    assert.ok(field.test(n), n);
  for (const n of ['ARGS_POST:role', 'ARGS_POST:data[user][role]', 'ARGS_POST:password', 'ARGS_POST:user_password', 'ARGS_POST:userPwd', 'ARGS_POST:remember', 'ARGS_POST:blog', 'ARGS:json.role', 'ARGS:json.user.role', 'ARGS:json.user.pass', 'ARGS:user', 'ARGS:next', 'ARGS:username'])
    assert.ok(!field.test(n), n);
  assert.equal(R.length, 4, 'one chain that compares, one rule that refuses; none for an empty list');
  assert.ok(R[0].includes('REQUEST_METHOD "@rx ^(?:POST|PUT|PATCH)$"'));
  const many = decoyRules(Array.from({ length: 50 }, (_, i) => `${'.'.repeat(61)}${i}`), Array.from({ length: 20 }, (_, i) => `${'-'.repeat(61)}${i}`));
  const ids = many.filter((l) => /id:\d/.test(l)).map((l) => Number(/id:(\d+)/.exec(l)[1]));
  assert.equal(new Set(ids).size, ids.length);
  assert.ok(ids.every((i) => i === 12100 || i === 12101 || (i >= 12120 && i < 12160)));
  assert.equal(ruleGroups(many).length, ids.length);
  // … and the site with them renders (every directive below nginx's limit)
  renderSite(site(), { detect: { path: null, watch: false, names: Array.from({ length: 50 }, (_, i) => `${'.'.repeat(61)}${i}`), tripwires: [] } });
});

test('site: watch level – mark and log rule in the server block, not on the sign-in paths, not without WAF', () => {
  const x = d({ decoyPath: false });
  for (const waf of ['on', 'detect']) {
    const out = renderSite(site({ waf }), { detect: x });
    const login = out.indexOf('location ~* "^/(login)');
    assert.ok(out.indexOf('id:12109') < login && out.indexOf('id:12110') < login);
    assert.ok(out.indexOf('id:12108') > login && out.includes('setvar:tx.cordon_watch=0'));
  }
  assert.ok(!/1210[89]|12110/.test(renderSite(site({ waf: 'off' }), { detect: x })));
  const g = read('modsecurity/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf');
  assert.match(g, /SecRule TX:cordon_watch "@eq 1" \\\n\s+"id:10060,/);
  assert.match(g, /TX:detection_paranoia_level "@lt 4" "t:none,setvar:'tx\.detection_paranoia_level=\+1',setvar:'tx\.cordon_watch=2'"/);
  // what the added level matched is quoted in the audit log: it sees no cookies, no headers and no body
  for (const n of [2, 3, 4]) for (const v of ['REQUEST_COOKIES', 'REQUEST_COOKIES_NAMES', 'REQUEST_HEADERS', 'REQUEST_HEADERS_NAMES', 'REQUEST_BODY']) assert.match(g, new RegExp(`paranoia-level/${n};${v}[,"]`));
  // … and only GET and HEAD without a body, without a field that sounds like a secret
  const out = renderSite(site(), { detect: x });
  assert.ok(out.includes('SecRule TX:cordon_watch "@eq 2" "id:12110,'), 'only when the level was raised');
  for (const s of ['REQUEST_METHOD "!@rx ^(?:GET|HEAD)$" "id:12105', 'REQUEST_HEADERS:Content-Type|REQUEST_HEADERS:Content-Length|REQUEST_HEADERS:Transfer-Encoding "!@rx ^0?$" "id:12106']) assert.ok(out.includes(s), s);
  const re = new RegExp(/ARGS_GET_NAMES "@rx \(\?i\)(\S+)" "id:12107/.exec(out)[1], 'i');
  for (const n of ['password', 'userPwd', 'token', 'access_token', 'key', 'api_key', 'apiKey', 'code', 'resetCode', 'auth', 'x-auth', 'client_secret', 'sid', 'signature', 'authCode']) assert.ok(re.test(n), n);
  for (const n of ['q', 'keyword', 'postcode', 'author', 'design', 'page', 'sort', 'monkey', 'zipcode', 'filter', 'spinner']) assert.ok(!re.test(n), n);
});

test('Fail2Ban filters: attack tools and hits without browser headers in cordon-decoy, the others in cordon-decoy-br, nothing twice', () => {
  const rx = (f, key) => {
    const m = new RegExp(`^${key} = ((?:.+\\n)(?:[ \\t]+\\S.*\\n)*)`, 'm').exec(read(`fail2ban/filter.d/${f}.conf`).replace(/^#.*\n/gm, ''));
    return m ? m[1].trim().split('\n').map((l) => new RegExp(l.trim().replace('<HOST>', '\\S+'))) : [];
  };
  const line = (req, status, tail) => `203.0.113.9 - "${req} HTTP/2.0" ${status} 0 rt=0.000 geo=1 ban=0 mode=0 allow= host="app.example.com" ua="x\\x22 xs=0 why=ua br=0" ${tail}`;
  const hits = (f, l) => rx(f, 'failregex').some((r) => r.test(l)) && !rx(f, 'ignoreregex').some((r) => r.test(l));
  const D = (why, br) => line('GET /x', 444, `up="-" uar=3 bot=- xs=0 why=${why} br=${br}`);
  const jails = (l) => ['cordon-decoy', 'cordon-decoy-br'].filter((f) => hits(f, l));
  assert.deepEqual([jails(D('ua', 0)), jails(D('ua', 1)), jails(D('path', 0)), jails(D('name', 0))], Array(4).fill(['cordon-decoy']));
  assert.deepEqual([jails(D('path', 1)), jails(D('name', 1))], Array(2).fill(['cordon-decoy-br']));
  // a forged cross-site header keeps nobody out of the jail; a decoy hit that way is no line of nginx and counts nowhere
  assert.deepEqual(jails(line('GET /x', 444, 'up="-" uar=3 bot=- xs=1 why=ua br=1')), ['cordon-decoy']);
  assert.deepEqual(jails(line('GET /x', 444, 'up="-" uar=0 bot=- xs=1 why=path br=0')), []);
  assert.deepEqual(jails(line('GET /x', 444, 'up="-" uar=0 bot=- xs=0')), [], 'text a client sends counts nothing');
  // the same requests in the access log (cordon-probe and cordon-modsec read the line without xs=, see the .local files)
  assert.ok(hits('cordon-probe', line('GET /wp-login.php', 444, 'up="-" uar=0 bot=-')));
  for (const l of [line('GET /', 444, 'up="-" uar=3 bot=-'), line('GET /backup-7f3a91c2/', 444, 'up="-" uar=0 bot=-'), line('GET /old-7f3a91c2', 444, 'up="-" uar=0 bot=-'), line('GET /data-7f3a91c2/a?b', 444, 'up="-" uar=0 bot=-')])
    assert.ok(!hits('cordon-probe', l), l);
  assert.ok(hits('cordon-probe', line('GET /wp-login.php?/backup-7f3a91c2/', 444, 'up="-" uar=0 bot=-')));
  assert.ok(hits('cordon-modsec', line('GET /login', 403, 'up="-" login=0 uar=0 bot=-')));
  assert.ok(!hits('cordon-modsec', line('GET /login', 403, 'up="decoy" login=0 uar=0 bot=-')));
  assert.ok(!hits('cordon-auth', line('POST /login', 403, 'up="decoy" login=0 uar=0 bot=-')));
});

test('cordon.decoy.log exists before Fail2Ban starts: setup, migration and the nginx entrypoint create it', () => {
  for (const f of ['setup.sh', 'migrate.sh', 'nginx/entrypoint/90-cordon.sh']) assert.ok(read(f).includes('cordon.decoy.log'), f);
});

test('site: an attack tool of the list is nothing on a webhook path; own rules apply there as everywhere', () => {
  const hook = { path: '/api/hook/*', kind: 'webhook', maxBodyMB: 2, timeoutS: 60 };
  const out = renderSite(site({ special: [hook] }), { detect: d() });
  assert.ok(out.includes('map $uri $cordon_hook_my_app {\n    default 0;\n    "~^/api/hook/[^/]+$" 1;\n}'), out.slice(0, 1500));
  assert.ok(out.includes('map $cordon_ua_rule_my_app$cordon_hook_my_app $cordon_uar_my_app {\n    default 0;\n    10 1;\n    11 1;\n    30 3;\n    40 1;\n    41 1;\n}'));
  const bot = renderSite(site({ special: [hook], botCheck: { mode: 'all', ttlH: 24, skipPaths: [] } }), { detect: d() });
  assert.ok(bot.includes('    20 2;\n    21 2;\n'));
  assert.ok(!renderSite(site(), { detect: d() }).includes('cordon_hook'));
});
