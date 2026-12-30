// Agent side of the site rules: shared fixture cases (same file as monitor/app/test/sites.test.ts), renderer output,
// injection attempts. Run: node --test 'monitor/control/test/*.test.mjs' (Node 22 does not take a directory)
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import {
  checkSite, forbiddenTarget, checkSites, checkStack, checkStackValue, ingestSuffix, pathRegex, renderEnvAllow, renderIngest, renderSite, STACK_KEYS, CORDON_LOG_FORMAT, LEGACY_WAF, SITE_WAF_MARK, wafRules, BASE_HEADERS, MAX_WAF_EXCEPTIONS, WAF_EXCEPTION_ID, WAF_RULE_RE, EXTRA_METHODS, METHODS_ID,
  MODSEC_TOKEN_MAX, RAW_BODY_MORE_ID, MAX_WAF_ARGS, MAX_WAF_PATHS, MAX_PATH, MAX_BOT_SKIP, MAX_HIDDEN_PATHS, MAX_AUTH_PATHS, MAX_SPECIAL, MAX_INGEST_PATHS, modsecTokens, ruleGroups,
} from '../sites.mjs';

const F = JSON.parse(readFileSync(new URL('../../app/test/fixtures/site-cases.json', import.meta.url), 'utf8'));
const TEMPLATE = readFileSync(new URL('../../../nginx/templates/conf.d/default.conf.template', import.meta.url), 'utf8');
const LEGACY = readFileSync(new URL('./fixtures/legacy-app-server.conf', import.meta.url), 'utf8');

const clone = (v) => JSON.parse(JSON.stringify(v));
function build(patch = {}, unset = []) {
  const s = { ...clone(F.base), ...clone(patch) };
  for (const k of unset) delete s[k];
  return s;
}
function caseInput(c) {
  const others = checkSites((c.others ?? []).map((o) => build(o))).sites;
  return { site: c.whole !== undefined ? c.whole : build(c.patch, c.unset), others, ctx: c.ctx ?? {} };
}
const fieldOf = (fn) => { try { fn(); return null; } catch (e) { assert.equal(e.status, 400); return e.field; } };

test('fixture: every site case', () => {
  assert.ok(F.sites.length > 200);
  for (const c of F.sites) {
    const { site, others, ctx } = caseInput(c);
    if (c.ok) {
      const out = checkSite(site, others, ctx);
      for (const [k, v] of Object.entries(c.expect ?? {})) assert.deepEqual(out[k], v, `${c.name}: ${k}`);
      if (c.expectKeys) assert.deepEqual(Object.keys(out).sort(), c.expectKeys, c.name);
    } else {
      assert.equal(fieldOf(() => checkSite(site, others, ctx)), c.field, c.name);
    }
  }
});

test('fixture: site lists (uniqueness across sites, count, version)', () => {
  for (const c of F.lists) {
    const raw = c.raw ?? { version: 1, sites: c.sites.map((p) => build(p)) };
    if (c.ok) assert.equal(checkSites(raw).sites.length, c.sites.length, c.name);
    else assert.equal(fieldOf(() => checkSites(raw)), c.field, c.name);
  }
});

test('fixture: stack values and cross-field checks', () => {
  for (const c of F.stackValues) assert.equal(checkStackValue(c.key, c.value), c.ok, `${c.key}=${JSON.stringify(c.value)}`);
  for (const c of F.stack) {
    const values = c.raw ? JSON.parse(c.raw) : c.values;
    const ctx = c.sites ? { sites: checkSites(c.sites.map((p) => build(p))).sites } : {};
    if (c.ok) assert.deepEqual(checkStack(values, c.current ?? {}, ctx), values, c.name);
    else assert.equal(fieldOf(() => checkStack(values, c.current ?? {}, ctx)), c.field, c.name);
  }
});

test('STACK_KEYS: files and secret flag', () => {
  assert.equal(Object.keys(STACK_KEYS).length, 24);
  // only these may be empty (no dashboard host name, no extra local networks, no optional service)
  assert.deepEqual(Object.entries(STACK_KEYS).filter(([, v]) => v.empty).map(([k]) => k), ['LOCAL_NETS', 'COMPOSE_PROFILES', 'MONITOR_HOSTNAME']);
  assert.deepEqual(Object.entries(STACK_KEYS).filter(([, v]) => v.secret).map(([k]) => k), ['DESEC_TOKEN']);
  assert.deepEqual(Object.entries(STACK_KEYS).filter(([, v]) => v.file === 'monitor').map(([k]) => k),
    ['MONITOR_IP', 'MONITOR_PARENT', 'MONITOR_SUBNET', 'MONITOR_GATEWAY', 'MONITOR_HOSTNAME', 'MONITOR_BIND', 'MONITOR_PORT', 'MONITOR_HTTPS_PORT']);
  for (const v of Object.values(STACK_KEYS)) assert.ok(v.file === 'edge' || v.file === 'monitor');
});

// characters that would break out of an nginx value, a quoted string or a regex – inserted into every free-text field
const NASTY = ['\n', '\r', '\t', ' ', ';', '{', '}', '"', "'", '$', '\\', '#', '(', ')', '|', '^', '?', '%', '&', '=', ',', '\0',
  ' ', ' ', '​', '‮', '／', 'а', 'K', '..', '//'];
function mutants() {
  const out = [];
  for (const ch of NASTY) {
    out.push(['domains', { domains: [`ap${ch}p.example.com`] }]);
    out.push(['upstream', { upstream: `ap${ch}p:3000` }]);
    out.push(['upstream', { upstream: `app:30${ch}00` }]);
    // ".." inside a segment ("/log..in") is a harmless file-like name – dot segments are covered by the fixture cases
    const seg = ch === '..' ? '/../' : ch;
    out.push(['authPaths', { authPaths: [`/log${seg}in`] }]);
    out.push(['hiddenPaths', { hiddenPaths: [`/api/hea${seg}lth`] }]);
    out.push(['special', { special: [{ path: `/up${seg}load`, kind: 'upload', maxBodyMB: 10, timeoutS: 60 }] }]);
    out.push(['ingest.hostname', { ingest: { ...clone(F.baseIngest), hostname: `in${ch}gest.example.com` } }]);
    out.push(['ingest.paths', { ingest: { ...clone(F.baseIngest), paths: [`/api/in${seg}gest`] } }]);
    out.push(['ingest.allow', { ingest: { ...clone(F.baseIngest), allow: [`203.0.113.1${ch}`] } }]);
    out.push(['id', { id: `ma${ch}in` }]);
  }
  return out;
}

test('injection: every dangerous character in every field is rejected before rendering', () => {
  for (const [field, patch] of mutants()) {
    const s = build(patch);
    assert.equal(fieldOf(() => checkSite(s)), field, JSON.stringify(patch));
    assert.throws(() => renderSite(s), JSON.stringify(patch));
    if (s.ingest) assert.throws(() => renderIngest(s, { token: 'a'.repeat(40) }), JSON.stringify(patch));
  }
  // and every invalid fixture case that does not depend on other sites or the dashboard host
  for (const c of F.sites.filter((x) => !x.ok && !x.others && !x.ctx)) assert.throws(() => renderSite(caseInput(c).site), c.name);
});

// --- renderer ---

const MAIN = () => build({ ingest: null });
/** a site without WAF exceptions of its own (a site lacking the three fields keeps what was global before v0.11.0) */
const NO_WAF_X = { wafSets: [], wafTextArgs: [], wafRawBodyPaths: [] };
const lines = (txt) => txt.split('\n').map((l) => l.trim()).filter((l) => l && !l.startsWith('#'));
const has = (txt, line) => lines(txt).includes(line);

test('pathRegex: exact and prefix, "*" is one segment, dots escaped', () => {
  assert.equal(pathRegex('/api/c/*/imports', true), '^/api/c/[^/]+/imports$');
  assert.equal(pathRegex('/login', false), '^/login(/|;|$)');
  assert.equal(pathRegex('/api/c/*/x', false), '^/api(;[^/]*)?/c(;[^/]*)?/[^/]+(;[^/]*)?/x(/|;|$)');
  // prefix: the ";" path-parameter forms servlet-style upstreams map to the same resource
  const preI = new RegExp(pathRegex('/api/health', false), 'i');
  for (const p of ['/api/health', '/api/health/', '/API/Health', '/api/health;x', '/api/health;jsessionid=1/sub', '/api;x/health']) assert.ok(preI.test(p), p);
  for (const p of ['/api/healthz', '/api/health.json', '/api/x/health']) assert.ok(!preI.test(p), p);
  assert.equal(pathRegex('/a.b/c', true), '^/a\\.b/c$');
  const re = new RegExp(pathRegex('/api/c/*/imports', true));
  assert.ok(re.test('/api/c/acme/imports'));
  for (const no of ['/api/c/a/b/imports', '/api/c//imports', '/api/c/acme/imports/x', '/x/api/c/a/imports']) assert.ok(!re.test(no), no);
  const pre = new RegExp(pathRegex('/api/health', false));
  assert.ok(pre.test('/api/health') && pre.test('/api/health/x'));
  assert.ok(!pre.test('/api/healthz'));
  assert.ok(!new RegExp(pathRegex('/a.b', true)).test('/axb'));
  assert.throws(() => pathRegex('/a;b', true));
  assert.throws(() => pathRegex('/../x', false));
});

test('renderSite: server name, upstream, body size, WAF modes', () => {
  const s = build({ domains: ['App.example.com', 'www.example.com'], upstream: 'app:3000', maxBodyMB: 40 });
  const out = renderSite(s);
  assert.ok(has(out, 'server_name app.example.com www.example.com;'));
  assert.ok(has(out, 'set $app_up http://app:3000;'));
  assert.ok(has(out, 'client_max_body_size 40m;'));
  assert.ok(has(out, 'listen 443 ssl;'));
  assert.ok(!out.includes('default_server'));
  // every site with the WAF on carries the mark (rule 11000) – also one without exceptions of its own
  const on = lines(renderSite(build({ waf: 'on', ...NO_WAF_X })));
  assert.ok(on.includes('modsecurity on;') && on.includes(`modsecurity_rules '${SITE_WAF_MARK}';`));
  const det = renderSite(build({ waf: 'detect', ...NO_WAF_X }));
  assert.ok(has(det, 'modsecurity on;'));
  assert.ok(det.includes(`    modsecurity_rules 'SecRuleEngine DetectionOnly\n${SITE_WAF_MARK}';`));
  const off = lines(renderSite(build({ waf: 'off' })));
  assert.ok(off.includes('modsecurity off;') && !off.includes('modsecurity on;'));
});

test('renderSite: shared vs own certificate', () => {
  const shared = renderSite(build({ cert: 'shared' }), { ownCert: true });
  assert.ok(has(shared, 'ssl_certificate     /etc/nginx/certs/fullchain.pem;'));
  assert.ok(has(shared, 'ssl_certificate_key /etc/nginx/certs/privkey.pem;'));
  const own = renderSite(build({ id: 'shop', cert: 'own' }), { ownCert: true });
  assert.ok(has(own, 'ssl_certificate     /etc/nginx/sitecerts/shop/fullchain.pem;'));
  assert.ok(has(own, 'ssl_certificate_key /etc/nginx/sitecerts/shop/privkey.pem;'));
  assert.ok(!own.includes('/etc/nginx/certs/'));
  // own certificate not issued yet → main certificate
  const pending = renderSite(build({ id: 'shop', cert: 'own' }), { ownCert: false });
  assert.ok(has(pending, 'ssl_certificate     /etc/nginx/certs/fullchain.pem;'));
});

test('renderSite: webhook path – POST only, own rate zone, no WAF, 503 instead of 429, no bot check', () => {
  const hook = { path: '/api/hooks/*', kind: 'webhook', maxBodyMB: 1, timeoutS: 30 };
  const L = lines(renderSite(build({ id: 'my-app', botCheck: { mode: 'all', ttlH: 24, skipPaths: ['/api/public'] }, special: [hook] })));
  // own zone per site: lives in the rendered file, so the global template (and a rolled-back nginx) need not know it
  assert.ok(L.includes('limit_req_zone $cordon_limit_key zone=cordon_hook_my_app:1m rate=50r/s;'));
  const at = L.indexOf('location ~ ^/api/hooks/[^/]+$ {');
  assert.ok(at > 0);
  const b = L.slice(at, L.indexOf('}', at + 2) + 1);
  for (const l of ['modsecurity off;', 'if ($request_method = HEAD) { return 200; }', 'limit_except POST HEAD { deny all; }', 'client_max_body_size 1m;', 'client_body_timeout 30s;',
    'proxy_read_timeout 30s;', 'proxy_send_timeout 30s;', 'limit_req zone=cordon_hook_my_app burst=500 nodelay;',
    // senders retry on 5xx and time-outs, a 4xx can end the delivery – the edge's limits answer 503
    'limit_req_status 503;', 'limit_conn_status 503;', 'proxy_pass $app_up;', 'include /etc/nginx/cordon/proxy.conf;']) assert.ok(b.includes(l), l);
  assert.ok(!b.some((l) => l.includes('cordon_general') || l.includes('proxy_request_buffering')), 'no general limit, body buffered');
  // the bot check never challenges a webhook (exact path, path parameters allowed), the site's own skip paths stay
  assert.ok(L.includes('"~*^/(api(;[^/]*)?/public)(/|;|$)" 1;'));
  assert.ok(L.includes('"~*^/(api(;[^/]*)?/hooks(;[^/]*)?/[^/]+)(;[^/]*)?$" 1;'));
  assert.ok(L.includes('set $cordon_bot_skip $cordon_bot_skip_my_app;'));
  // bot check off → no map; no webhook → no zone
  const off = lines(renderSite(build({ id: 'my-app', special: [hook] })));
  assert.ok(!off.some((l) => l.startsWith('map $uri $cordon_bot_skip')));
  assert.ok(!lines(renderSite(build({ id: 'my-app' }))).some((l) => l.startsWith('limit_req_zone')));
  // only the webhook skips: the bot check map has no line without paths
  const onlyHook = lines(renderSite(build({ id: 'my-app', botCheck: { mode: 'all', ttlH: 24, skipPaths: [] }, special: [hook] })));
  assert.ok(onlyHook.includes('set $cordon_bot_skip $cordon_bot_skip_my_app;') && !onlyHook.some((l) => l.startsWith('"~*^/()')));
});

test('renderSite: open webhook path – only bans by hand, lockdown and local-only refuse a delivery there', () => {
  const hook = { path: '/api/hooks/*', kind: 'webhook', maxBodyMB: 1, timeoutS: 30 };
  const plain = renderSite(build({ id: 'my-app', special: [hook] }));
  assert.equal(renderSite(build({ id: 'my-app', special: [{ ...hook, open: false }] })), plain, 'off = the file as before');
  assert.ok(!/_open_|_manual_|cordon_conn 200/.test(plain));
  const L = lines(renderSite(build({ id: 'my-app', lanOnly: true, special: [{ ...hook, open: true }, { ...hook, path: '/other' }] })));
  assert.ok(L.includes('include /etc/nginx/blocklist/manual.conf;'));
  assert.ok(L.includes('"~^(?:POST|HEAD):/api/hooks/[^/]+$" 1;') && !L.some((l) => l.includes('HEAD):/other')), 'only the open path');
  assert.ok(L.some((l) => /^if \(\$cordon_block_my_app\)\s+\{ return 444; \}$/.test(l)) && L.includes('if ($cordon_geo_ok_my_app = 0) { return 444; }'));
  assert.ok(!L.some((l) => l.startsWith('if ($cordon_block)') || l.startsWith('if ($cordon_geo_ok ')));
  assert.ok(L.includes('map "$cordon_internal:$cordon_allow:$cordon_block_my_app:$cordon_geo_ok_my_app:$cordon_lock" $cordon_ua_ok_my_app {'), 'own user-agent rules still apply');
  for (const l of ['if ($cordon_internal = 0) { return 444; }', 'if ($cordon_lock = 444) { return 444; }', 'if ($cordon_uar_my_app = 1) { return 444; }']) assert.ok(L.includes(l), l);
  assert.equal(L.filter((l) => l === 'limit_conn cordon_conn 200;').length, 1);
});

test('renderSite: auth, hidden, special locations and profiles', () => {
  const s = build({
    authPaths: ['/login', '/api/auth', '/c/*/sign-in'], hiddenPaths: ['/api/health', '/status.txt'],
    special: [{ path: '/api/c/*/imports', kind: 'upload', maxBodyMB: 650, timeoutS: 900 }, { path: '/api/c/*/export', kind: 'download', timeoutS: 3600 }],
  });
  const out = renderSite(s);
  const L = lines(out);
  const AUTH = 'location ~* "^/(login|api(;[^/]*)?/auth|c(;[^/]*)?/[^/]+(;[^/]*)?/sign-in)(/|;|$)" {';
  assert.ok(L.includes(AUTH));
  const auth = L.indexOf(AUTH);
  const authRe = /^\/(login|api(;[^/]*)?\/auth|c(;[^/]*)?\/[^/]+(;[^/]*)?\/sign-in)(\/|;|$)/i;
  for (const p of ['/login', '/LOGIN', '/login;x', '/api;a/auth/session', '/c/acme;x/sign-in']) assert.ok(authRe.test(p), p);
  assert.ok(!authRe.test('/loginx'));
  assert.equal(L[auth + 1], 'limit_req zone=cordon_auth burst=10 nodelay;');
  assert.ok(L.includes('location ~* "^/api(;[^/]*)?/health(/|;|$)" { return 404; }'));
  assert.ok(L.includes('location ~* "^/status\\.txt(/|;|$)" { return 404; }'));
  const up = L.indexOf('location ~ ^/api/c/[^/]+/imports$ {');
  assert.ok(up > auth, 'specials after auth paths');
  const upBlock = L.slice(up, L.indexOf('}', up) + 1);
  for (const l of ['modsecurity off;', 'client_max_body_size 650m;', 'proxy_request_buffering off;', 'proxy_read_timeout 900s;', 'proxy_send_timeout 900s;',
    'client_body_timeout 900s;', 'proxy_pass $app_up;', 'include /etc/nginx/cordon/proxy.conf;']) assert.ok(upBlock.includes(l), l);
  const dl = L.indexOf('location ~ ^/api/c/[^/]+/export$ {');
  const dlBlock = L.slice(dl, L.indexOf('}', dl) + 1);
  for (const l of ['proxy_buffering off;', 'proxy_read_timeout 3600s;']) assert.ok(dlBlock.includes(l), l);
  assert.ok(!dlBlock.includes('modsecurity off;') && !dlBlock.some((l) => l.startsWith('client_max_body_size')));
  // hidden paths before the regex locations that would otherwise match first
  assert.ok(L.indexOf('location ~* "^/api(;[^/]*)?/health(/|;|$)" { return 404; }') < auth);
  assert.ok(L.includes('location ^~ /_next/static/ {'));
  assert.ok(!lines(renderSite(build({ profile: 'generic' }))).includes('location ^~ /_next/static/ {'));
  // no auth paths → no auth location at all
  assert.ok(!renderSite(build({ authPaths: [] })).includes('cordon_auth'));
  assert.equal(L[L.length - 1], '}');
  assert.equal(out.split('{').length, out.split('}').length, 'balanced braces');
});

test('renderSite: ingest paths answer 404 on the public host only when the site has ingest', () => {
  assert.ok(!renderSite(MAIN()).includes('ingest'));
  const out = renderSite(build({ ingest: clone(F.baseIngest) }));
  const P = '(;[^/]*)?/+';
  const line = `if ($uri ~* "^/+(api${P}ingest${P}v1${P}batches|api${P}ingest${P}v1${P}heartbeat)(/|;|$)") { return 404; }`;
  assert.ok(has(out, line));
  const re = /^\/+(api(;[^/]*)?\/+ingest(;[^/]*)?\/+v1(;[^/]*)?\/+batches|api(;[^/]*)?\/+ingest(;[^/]*)?\/+v1(;[^/]*)?\/+heartbeat)(\/|;|$)/i;
  for (const p of ['/api/ingest/v1/batches', '//API//ingest/v1/heartbeat', '/api/ingest/v1/batches/x', '/api/ingest/v1/batches;x', '/api;x/ingest/v1/heartbeat']) assert.ok(re.test(p), p);
  assert.ok(!re.test('/api/ingest/v1/other'));
});

// --- equivalence with today's application server block ---

/** tiny nginx config parser: [{ d: 'directive args', b?: [children] }], comments dropped, quotes kept */
function parse(src) {
  let i = 0;
  const tokens = [];
  while (i < src.length) {
    const c = src[i];
    if (/\s/.test(c)) { i++; continue; }
    if (c === '#') { while (i < src.length && src[i] !== '\n') i++; continue; }
    if (c === '{' || c === '}' || c === ';') { tokens.push(c); i++; continue; }
    let t = '';
    while (i < src.length && !/[\s;{}]/.test(src[i])) {
      if (src[i] === '"' || src[i] === "'") {
        const q = src[i]; t += src[i++];
        while (i < src.length && src[i] !== q) { if (src[i] === '\\') t += src[i++]; t += src[i++]; }
        t += src[i++];
      } else t += src[i++];
    }
    tokens.push(t);
  }
  let p = 0;
  function block() {
    const out = [];
    let words = [];
    while (p < tokens.length) {
      const t = tokens[p++];
      if (t === ';') { out.push({ d: words.join(' ') }); words = []; }
      else if (t === '{') { out.push({ d: words.join(' '), b: block() }); words = []; }
      else if (t === '}') return out;
      else words.push(t);
    }
    return out;
  }
  return block();
}

const sub = (t) => t.replaceAll('${DOMAIN}', 'app.example.com').replaceAll('${UPSTREAM}', 'app:3000');

test('legacy fixture matches the template application server while the template still has it', (t) => {
  const servers = parse(sub(TEMPLATE)).filter((x) => x.d === 'server');
  if (servers.length < 3) { t.skip('application server already moved out of the template'); return; }
  // the template's application-specific upload/download locations are left out of the fixture (they become site data)
  const specials = (x) => x.d.startsWith('location') && /(imports|company-import|settings-export)/.test(x.d);
  assert.equal(servers[2].b.filter(specials).length, 3);
  assert.deepEqual(servers[2].b.filter((x) => !specials(x)), parse(sub(LEGACY))[0].b);
});

test('migrated main site renders the same directives as the v0.7.1 application server (minus special locations)', () => {
  const legacy = parse(sub(LEGACY));
  assert.equal(legacy.length, 1);
  const expected = legacy[0].b
    // the ingest 404 is rendered only for a site with its own ingest config (none in this example)
    .filter((x) => x.d !== 'if ($uri ~* "^/+api/+ingest(/|$)")')
    // deliberate changes: hidden paths are case-insensitive prefixes (subpaths and other case are hidden too); hidden
    // and auth paths also match ";…" path parameters, auth paths in any case
    .map((x) => (x.d === 'location = /api/health' ? { ...x, d: 'location ~* "^/api(;[^/]*)?/health(/|;|$)"' }
      : x.d === 'location ~ ^/(login|api/auth)(/|$)' ? { ...x, d: 'location ~* "^/(login|api(;[^/]*)?/auth)(/|;|$)"' } : x))
    // since v0.12.0 the edge's own pages (errors, maintenance) are never shown in a frame
    .map((x) => (/^location (~ \^\/__error-|= \/__maintenance)/.test(x.d) ? { ...x, b: x.b.flatMap((y) => (y.d === 'include /etc/nginx/cordon/headers.conf'
      ? [y, { d: 'add_header X-Frame-Options "DENY" always' }, { d: 'add_header Content-Security-Policy "frame-ancestors \'none\'" always' }] : [y])) } : x))
    // the static location (WAF off) only takes a raw path that starts with its prefix, GET/HEAD and a plain query string
    .map((x) => (x.d === 'location ^~ /_next/static/' ? { ...x, b: [{ d: 'if ($request_uri !~ "^/_next/static/[^?]*(\\?[\\w.=&-]*)?$")', b: [{ d: 'return 400' }] },
      { d: 'limit_except GET', b: [{ d: 'deny all' }] }, ...x.b] } : x));
  assert.equal(expected.length, legacy[0].b.length - 1);
  const site = { id: 'main', enabled: true, domains: ['app.example.com'], upstream: 'app:3000', profile: 'nextjs', waf: 'on', maxBodyMB: 25,
    cert: 'shared', authPaths: ['/login', '/api/auth'], hiddenPaths: ['/api/health'], special: [], ingest: null };
  // since the login mark: map + log_format stand before the server block, and the login location logs with that format
  const all = parse(renderSite(site)).filter((x) => !x.d.startsWith('map $http_sec_fetch_site ')); // cross-site mark: own test below
  assert.deepEqual(all.map((x) => x.d.split(' ')[0]), ['map', 'map', 'map', 'map', 'map', 'map', 'map', 'log_format', 'log_format', 'map', 'log_format', 'server']);
  const mark = { d: 'access_log /var/log/nginx/cordon.access.log cordon_login_main' };
  // since v0.22.0 ban paths: a hit is closed and logged to cordon.trap.log as well
  // since v1.2.0 attack tools of the shipped list: closed and logged to cordon.decoy.log as well
  // since the segment guard: a path segment that starts with ";" is refused (segment-guard.test.mjs)
  const TRAP = ['if ($cordon_trap_main)', 'access_log /var/log/nginx/cordon.trap.log cordon_site_main if=$cordon_trap_main',
    'if ($cordon_uar_main = 3)', 'access_log /var/log/nginx/cordon.decoy.log cordon_decoy_main if=$cordon_decoy_main', 'if ($uri ~ "/;")'];
  // since v0.11.0 the exclusions that were global stand in the server block (modsecurity_rules) – checked in their own tests
  // since v0.14.0 the site logs with its own format (user-agent rule and bot check mark at the line end) and closes
  // requests a user-agent rule blocks
  const srvAll = all.find((x) => x.d === 'server');
  assert.equal(srvAll.b.filter((x) => x.d === 'access_log /var/log/nginx/cordon.access.log cordon_site_main').length, 1);
  assert.equal(srvAll.b.filter((x) => x.d === 'if ($cordon_uar_main = 1)').length, 1);
  for (const d of TRAP) assert.equal(srvAll.b.filter((x) => x.d === d).length, 1, d);
  const rendered = all.filter((x) => x.d === 'server').map((srv) => ({ ...srv, b: srv.b.filter((x) => !x.d.startsWith('modsecurity_rules ') && x.d !== 'if ($cordon_uar_main = 1)' && !TRAP.includes(x.d) && !x.d.includes('_next/data'))
    .map((x) => (x.d === 'access_log /var/log/nginx/cordon.access.log cordon_site_main' ? { d: 'access_log /var/log/nginx/cordon.access.log cordon' } : x))
    .map((x) => (x.d.startsWith('location ~* "^/(login|') ? { ...x, b: x.b.filter((y) => y.d !== mark.d) } : x)) }));
  // the site's rules may stand in several directives (nginx reads a parameter into 4096 bytes) – see the split tests
  assert.ok(srvAll.b.filter((x) => x.d.startsWith('modsecurity_rules ')).length >= 1);
  assert.equal(srvAll.b.filter((x) => x.d.includes('_next/data')).length, 1); // hidden paths as data files, see their own test
  assert.ok(srvAll.b.find((x) => x.d.startsWith('location ~* "^/(login|')).b.some((y) => y.d === mark.d));
  assert.equal(rendered.length, 1);
  assert.equal(rendered[0].d, 'server');
  // location lists first (clearer failure message), then every directive in order
  const locs = (list) => list.filter((x) => x.d.startsWith('location')).map((x) => x.d);
  assert.deepEqual(locs(rendered[0].b), locs(expected));
  assert.deepEqual(rendered[0].b, expected);
});

// --- ingest ---

test('renderIngest: per-site names and files, paths, limits, token', () => {
  const s = build({ id: 'pos-shop', ingest: { ...clone(F.baseIngest), bodyMB: 8, rate: 12 } });
  const out = renderIngest(s, { token: 'T'.repeat(48) });
  const L = lines(out);
  assert.equal(ingestSuffix('pos-shop'), 'pos_shop');
  for (const l of [
    'geo $ingest_ip_ok_pos_shop {', 'include /etc/nginx/ingest/pos-shop/allow.conf;',
    'limit_req_zone $binary_remote_addr zone=ingest_req_pos_shop:1m rate=12r/s;', 'limit_conn_zone $binary_remote_addr zone=ingest_conn_pos_shop:1m;',
    'server_name ingest.example.com;', 'ssl_certificate     /etc/nginx/ingest/pos-shop/server.crt;', 'ssl_certificate_key /etc/nginx/ingest/pos-shop/server.key;',
    'ssl_client_certificate /etc/nginx/ingest/pos-shop/agent-ca.crt;', 'ssl_crl                /etc/nginx/ingest/pos-shop/agent-ca.crl;', 'ssl_verify_client      on;',
    'if ($cordon_banned)       { return 444; }', 'if ($ingest_ip_ok_pos_shop = 0)  { return 444; }', 'if ($request_method != POST) { return 444; }',
    'if ($request_uri !~ "^/(api/ingest/v1/batches|api/ingest/v1/heartbeat)(\\?|$)") { return 444; }',
    'client_max_body_size 8m;', 'client_body_buffer_size 8m;', 'limit_conn ingest_conn_pos_shop 16;', 'limit_req zone=ingest_req_pos_shop burst=100 nodelay;',
    'set $app_up http://app:3000;', 'location ~ ^/(api/ingest/v1/batches|api/ingest/v1/heartbeat)$ {',
    `proxy_set_header X-Ingest-Proxy-Token   "${'T'.repeat(48)}";`, 'modsecurity off;', 'location / { return 444; }',
  ]) assert.ok(L.includes(l), l);
  assert.ok(!out.includes('$cordon_block'));
  assert.ok(!out.includes('zone=ingest:') && !out.includes('$ingest_ip_ok '), 'no legacy names');
  assert.equal(out.split('{').length, out.split('}').length, 'balanced braces');
  for (const bad of ['', 'short', 'a'.repeat(31), 'a'.repeat(129), `${'a'.repeat(40)}"`, `${'a'.repeat(40)}\n`, `${'a'.repeat(40)};`, `${'a'.repeat(40)}$x`, 5, undefined])
    assert.throws(() => renderIngest(s, { token: bad }), /Token/, JSON.stringify(bad));
  assert.throws(() => renderIngest(MAIN(), { token: 'a'.repeat(40) }), /no ingest/);
});

test('render: disabled sites and disabled ingest hosts are never rendered', () => {
  assert.throws(() => renderSite(build({ enabled: false })), /Disabled/);
  const tok = { token: 'a'.repeat(40) };
  assert.throws(() => renderIngest(build({ ingest: { ...clone(F.baseIngest), enabled: false } }), tok), /Disabled/);
  assert.throws(() => renderIngest(build({ enabled: false, ingest: clone(F.baseIngest) }), tok), /Disabled/);
  assert.ok(renderIngest(build({ ingest: clone(F.baseIngest) }), tok).includes('server {'));
});

/** ids that would collide with a naive "ingest_<id>" / "ingest_conn_<id>" scheme or with the legacy names */
const ZONE_IDS = ['a', 'conn-a', 'conn', 'req', 'req-conn', 'conn-req', 'ip-ok'];
function multiIngest() {
  return ZONE_IDS.map((id, i) => {
    const s = build({ id, domains: [`s${i}.example.com`], ingest: { ...clone(F.baseIngest), hostname: `in${i}.example.com` } });
    return { s, conf: renderIngest(s, { token: `${'t'.repeat(40)}${i}` }) };
  });
}

test('renderIngest: zone and variable names unique across sites and never the legacy names', () => {
  const all = multiIngest().map((x) => x.conf).join('\n');
  const zones = [...all.matchAll(/limit_(?:req|conn)_zone \S+ zone=([A-Za-z0-9_]+):/g)].map((m) => m[1]);
  const geos = [...all.matchAll(/^geo (\$[A-Za-z0-9_]+) \{/gm)].map((m) => m[1]);
  assert.equal(zones.length, ZONE_IDS.length * 2);
  assert.equal(geos.length, ZONE_IDS.length);
  assert.equal(new Set(zones).size, zones.length, `duplicate zone: ${zones}`);
  assert.equal(new Set(geos).size, geos.length);
  for (const legacy of ['ingest', 'ingest_conn']) assert.ok(!zones.includes(legacy), legacy);
  assert.ok(!geos.includes('$ingest_ip_ok'));
  // every zone used is declared in the same file
  for (const { conf } of multiIngest()) {
    for (const m of conf.matchAll(/limit_req zone=(\S+) /g)) assert.ok(conf.includes(`limit_req_zone $binary_remote_addr zone=${m[1]}:`), m[1]);
    for (const m of conf.matchAll(/limit_conn (ingest\S+) /g)) assert.ok(conf.includes(`limit_conn_zone $binary_remote_addr zone=${m[1]}:`), m[1]);
  }
});

test('dot-segment guard: encoded slash before the dots is caught, normal paths are not', () => {
  const src = renderSite(MAIN());
  const m = /if \(\$request_uri ~\* "(.+)"\) \{ return 400; \}/.exec(src);
  assert.ok(m, 'guard present');
  assert.equal(m[1], parse(sub(LEGACY))[0].b.find((x) => x.d.includes('return 400') || x.d.startsWith('if ($request_uri'))?.d.match(/"(.+)"/)[1], 'same guard as the template');
  const re = new RegExp(m[1].replace(/\\x5c/g, '\\\\'), 'i');
  for (const bad of ['/x%2F..%2Fc', '/x%2f%2e%2e/c', '/x/../c', '/x/%2e%2e/c', '/x%2F%2E%2E%2Fc', '/x/..', '/x/..?a=1', '/x\\y', '/x%5cy', '/x/.%2e/y', '/skip/..;/admin', '/skip/..%3B/admin', '/x/%2e%2e;a=1/y'])
    assert.ok(re.test(bad), bad);
  for (const ok of ['/', '/x/c', '/a.b/c..d', '/x?q=/../y', '/x%2Fc', '/_next/static/a..b.js', '/x/..y', '/x;a=1/y', '/a..;b'])
    assert.ok(!re.test(ok), ok);
});

test('static location (WAF off): only a raw path with the prefix itself, GET/HEAD and a plain query string', () => {
  const L = renderSite(build({ profile: 'nextjs' })).split('\n');
  const at = L.indexOf('    location ^~ /_next/static/ {');
  assert.ok(at > 0);
  const m = /^ {8}if \(\$request_uri !~ "(.+)"\) \{ return 400; \}$/.exec(L[at + 1]);
  assert.ok(m, L[at + 1]);
  assert.equal(L[at + 2], '        limit_except GET { deny all; }');
  assert.equal(L[at + 3], '        modsecurity off;');
  const guard = new RegExp(m[1]);
  /** roughly what nginx picks the location by: the path part, decoded, slashes merged */
  const decoded = (raw) => decodeURIComponent(raw.split('?')[0]).replace(/\/{2,}/g, '/');
  // all of these land in the location (decoded path under /_next/static/) – the raw form must not pass
  for (const raw of ['/_next%2Fstatic%2Fx/account', '/_next%2fstatic/x/account', '/_next/static%2Fx/account', '/_next/stati%63/x/account', '/%5Fnext/static/x',
    '//_next/static/x', '/_next//static/x', '/_next/static/x/orders?sort=1%27%20OR%201=1', '/_next/static/x?q=<script>', '/_next/static/x?a=b;c']) {
    assert.ok(decoded(raw).startsWith('/_next/static/'), `${raw} lands in the location`);
    assert.ok(!guard.test(raw), `${raw} refused`);
  }
  // chunk names as Next.js writes them (encodeURIPath: "[locale]" → "%5Blocale%5D", route groups, "@slot"), deployment ids
  for (const raw of ['/_next/static/chunks/app/%5Blocale%5D/page-0a1b2c.js', '/_next/static/chunks/app/(shop)/%40modal/page-1.js', '/_next/static/media/font.p.woff2',
    '/_next/static/chunks/main.js?dpl=dpl_abc-123', '/_next/static/css/app.css?v=1.2&x=y', '/_next/static/x.js?'])
    assert.ok(guard.test(raw), `${raw} passes`);
});

test('renderEnvAllow: one "<cidr> 1;" line per entry, normalised, invalid rejected', () => {
  assert.equal(renderEnvAllow(['203.0.113.10', '198.51.100.7/24', '2001:DB8::/48']).split('\n').filter((l) => l && !l.startsWith('#')).join('|'),
    '203.0.113.10 1;|198.51.100.0/24 1;|2001:db8::/48 1;');
  for (const bad of [[], ['x'], ['203.0.113.10;'], ['203.0.113.10\n0.0.0.0/0'], ['0.0.0.0/0'], 'x', Array(101).fill('203.0.113.1')])
    assert.throws(() => renderEnvAllow(bad), JSON.stringify(bad).slice(0, 60));
});

// ── failed sign-ins per site (login mark in the access log → Fail2Ban jail "cordon-auth") ──
test('CORDON_LOG_FORMAT equals the log format "cordon" of the nginx template', () => {
  const tpl = readFileSync(new URL('../../../nginx/templates/conf.d/default.conf.template', import.meta.url), 'utf8');
  const m = /^log_format cordon ((?:'[^']*'\s*)+);/m.exec(tpl);
  assert.ok(m, 'log_format cordon not found');
  assert.deepEqual([...m[1].matchAll(/'([^']*)'/g)].map((x) => x[1]), CORDON_LOG_FORMAT);
});

test('renderSite: login paths log with the login mark, built from the site\'s status codes', () => {
  const out = renderSite(build({ id: 'my-app', authPaths: ['/signin', '/api/c/*/token'], authFail: [422, 401] }));
  const l = lines(out);
  // the third part of the key is the bot check's mark: a POST the edge refused itself is not a failed sign-in
  const i = l.indexOf('map "$request_method:$status:$sent_http_x_cordon_check" $cordon_login_fail_my_app {');
  assert.ok(i >= 0 && i < l.indexOf('server {'), 'map stands before the server block (http context)');
  assert.deepEqual(l.slice(i + 1, i + 4), ['default 0;', '"~^(?:POST|PUT|PATCH|DELETE):(401|422):$" 1;', '}']);
  const fmt = out.slice(out.indexOf('log_format cordon_login_my_app '), out.indexOf('server {'));
  assert.deepEqual([...fmt.matchAll(/'([^']*)'/g)].map((x) => x[1]).join(''), `${CORDON_LOG_FORMAT.join('')} login=$cordon_login_fail_my_app uar=$cordon_uar_my_app bot=$sent_http_x_cordon_check xs=$cordon_xs_my_app`);
  // only the login location logs with it – everything else keeps the server's access_log
  assert.equal(l.filter((x) => x === 'access_log /var/log/nginx/cordon.access.log cordon_login_my_app;').length, 1);
  const loc = out.slice(out.indexOf('location ~* "^/(signin'));
  assert.ok(loc.slice(0, loc.indexOf('}')).includes('access_log /var/log/nginx/cordon.access.log cordon_login_my_app;'));
  assert.equal(l.filter((x) => x === 'access_log /var/log/nginx/cordon.access.log cordon_site_my_app;').length, 1);
});

test('renderSite: sites saved before the setting get the default (401, 403)', () => {
  const s = build({});
  delete s.authFail;
  assert.ok(has(renderSite(s), '"~^(?:POST|PUT|PATCH|DELETE):(401|403):$" 1;'));
});

test('renderSite: no login mark without login paths or without status codes', () => {
  for (const patch of [{ authPaths: [] }, { authFail: [] }]) {
    const out = renderSite(build(patch));
    assert.ok(!out.includes('cordon_login'), JSON.stringify(patch));
    assert.equal(out.split('log_format ').length - 1, 2, JSON.stringify(patch)); // the site's own format and its copy for the decoy log only
  }
  // the rate limit of the login paths stays when only the status codes are empty
  assert.ok(has(renderSite(build({ authFail: [] })), 'limit_req zone=cordon_auth burst=10 nodelay;'));
});

test('renderSite: status codes outside the fixed set never reach the file', () => {
  for (const bad of [[200], ['401|.*'], [401, '403;}'], '401', [401.5]]) assert.throws(() => renderSite(build({ authFail: bad })), JSON.stringify(bad));
});

// ── headers a client must not be able to pass to the application (nginx/includes/proxy.conf) ──
test('proxy.conf: the edge sets the client address itself and clears every other way to name it or to override path/method', () => {
  const conf = readFileSync(new URL('../../../nginx/includes/proxy.conf', import.meta.url), 'utf8');
  const set = new Map([...conf.matchAll(/^proxy_set_header\s+(\S+)\s+(.+);$/gm)].map((m) => [m[1].toLowerCase(), m[2].trim()]));
  assert.equal(set.get('x-real-ip'), '$remote_addr');
  assert.equal(set.get('x-forwarded-for'), '$remote_addr');
  assert.equal(set.get('x-forwarded-proto'), 'https');
  assert.equal(set.get('x-forwarded-host'), '$host');
  for (const h of ['forwarded', 'x-forwarded-server', 'x-forwarded-prefix', 'x-client-ip', 'true-client-ip', 'cf-connecting-ip', 'x-cluster-client-ip',
    'x-originating-ip', 'x-remote-ip', 'x-remote-addr', 'fastly-client-ip', 'x-original-host', 'x-host', 'x-cordon-client-ip', 'x-original-url', 'x-rewrite-url',
    'x-http-method-override', 'x-http-method', 'x-method-override', 'x-middleware-subrequest', 'x-ingest-proxy-token', 'x-ingest-client-verify', 'x-ingest-client-cert'])
    assert.equal(set.get(h), '""', h);
});

// ── WAF exceptions per site (rendered into the site's server block) ──
/** what nginx makes of a single-quoted string: the backslash before a quote or a backslash is dropped */
const nginxUnquote = (q) => q.slice(1, -1).replace(/\\(["'\\])/g, '$1');
/** the site's rules as nginx reads them: every modsecurity_rules directive, in order, one rule per line */
const ownRules = (out) => {
  const all = [...out.matchAll(/^    modsecurity_rules ('(?:[^'\\]|\\[\s\S])*');$/gm)].map((m) => nginxUnquote(m[1]));
  return all.length ? all.join('\n') : null;
};
const ids = (rules) => rules.flatMap((r) => [...r.matchAll(/\bid:(\d+)/g)].map((m) => Number(m[1])));

test('wafRules: nothing for a site without exceptions; every setting adds only its own rules', () => {
  assert.deepEqual(wafRules(checkSite(build(NO_WAF_X))), []);
  assert.deepEqual(ids(wafRules(checkSite(build({ ...NO_WAF_X, wafRawBodyPaths: ['/upload/*/raw'] })))), [11001]);
  assert.deepEqual(ids(wafRules(checkSite(build({ ...NO_WAF_X, wafSets: ['better-auth'] })))), [11002, 11003]);
  assert.deepEqual(ids(wafRules(checkSite(build({ ...NO_WAF_X, wafSets: ['nextjs'] })))), [11004, 11005, 11012, 11013, 11008, 11009, 11010]);
  assert.deepEqual(ids(wafRules(checkSite(build({ ...NO_WAF_X, wafTextArgs: ['term'] })))), [11011]);
  const all = wafRules(checkSite(build({ wafSets: ['nextjs', 'better-auth'], wafTextArgs: ['q'], wafRawBodyPaths: ['/a'] })));
  assert.equal(new Set(ids(all)).size, ids(all).length, 'ids unique within one site');
  for (const r of all) assert.ok(!/[\r\n]/.test(r), 'one rule per line');
});

test('wafRules: text parameters skip only the command-injection lists; raw-body paths match the path exactly', () => {
  const [args] = wafRules(checkSite(build({ ...NO_WAF_X, wafTextArgs: ['term', 'user.name'] })));
  assert.equal(args, 'SecAction "id:11011,phase:1,pass,nolog,ctl:ruleRemoveTargetByTag=attack-rce;ARGS:term,ctl:ruleRemoveTargetByTag=attack-rce;ARGS:user.name"');
  const [body] = wafRules(checkSite(build({ ...NO_WAF_X, wafRawBodyPaths: ['/upload/*/raw', '/a.b'] })));
  assert.equal(body, 'SecRule REQUEST_FILENAME "@rx (?:\\A/upload/[^/]+/raw\\z|\\A/a\\.b\\z)" "id:11001,phase:1,pass,nolog,ctl:requestBodyAccess=Off"');
  const re = /^\/upload\/[^/]+\/raw$|^\/a\.b$/;
  for (const yes of ['/upload/7/raw', '/a.b']) assert.ok(re.test(yes), yes);
  for (const no of ['/upload/7/raw/x', '/upload//raw', '/x/upload/7/raw', '/axb']) assert.ok(!re.test(no), no);
});

test('wafRules: better-auth frees "token" on the two sign-in paths only – path exactly, never by prefix, query string or line break', () => {
  const rule = wafRules(checkSite(build({ ...NO_WAF_X, wafSets: ['better-auth'] }))).find((r) => r.includes('id:11003,'));
  const m = /^SecRule REQUEST_FILENAME "@rx (\\A.*\\z)" "id:11003,phase:1,pass,nolog,ctl:ruleRemoveTargetByTag=OWASP_CRS;ARGS:token"$/.exec(rule);
  assert.ok(m, rule);
  // PCRE \A and \z stay absolute anchors with multi-line matching (libmodsecurity) – the same in JavaScript
  const re = new RegExp(m[1].replace(/\\A/g, '(?<![\\s\\S])').replace(/\\z/g, '(?![\\s\\S])'), 'm');
  for (const yes of ['/login/verify', '/api/auth/magic-link/verify']) assert.ok(re.test(yes), yes);
  for (const no of ['/login/verify-x', '/login/verifyx', '/login/verify/', '/login/verify/x', '/login/verify;x', '/login/verify?x', '/login/verify\n',
    '/x/login/verify', '/x\n/login/verify', '/api/auth/magic-link/verify-x', '/api/auth/magic-link/verify/x', '/api/auth/magic-link'])
    assert.ok(!re.test(no), JSON.stringify(no));
  // even a whole URI with the old bypass never matches: anything after the path ends the match
  for (const no of ['/verify-email?token=1&z=\n/login/verify', '/verify-email?z=/login/verify', '/login/verify?token=1'])
    assert.ok(!re.test(no), JSON.stringify(no));
  // the transition block of the global file (site files rendered by older agents) matches the same way
  const g = readFileSync(new URL('../../../modsecurity/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf', import.meta.url), 'utf8');
  assert.ok(g.includes(`SecRule REQUEST_FILENAME "@rx ${m[1]}" \\\n    "id:10003,phase:1,pass,nolog,ctl:ruleRemoveTargetByTag=OWASP_CRS;ARGS:token"`));
  assert.ok(!/REQUEST_URI "@rx \^\/\(login\/verify/.test(g));
});

test('renderSite: the site\'s rules stand once in its server block, before the first check; nginx reads them back unchanged', () => {
  const s = checkSite(build({ wafSets: ['nextjs', 'better-auth'], wafTextArgs: ['q'], wafRawBodyPaths: ['/upload/*/raw'] }));
  const out = renderSite(s);
  // several directives, one after the other (nothing between them), all before the first check
  const L = out.split('\n');
  const at = L.flatMap((l, i) => (l.startsWith('    modsecurity_rules ') ? [i] : []));
  assert.ok(at.length > 1, 'this rule set is longer than one directive takes');
  const firstAt = L.findIndex((l) => l.startsWith('    modsecurity_rules ')), lastEnd = out.lastIndexOf('    modsecurity_rules ');
  assert.ok(out.indexOf('server {') < out.indexOf('modsecurity_rules ') && lastEnd < out.indexOf('if ($cordon_block)'));
  assert.ok(L[firstAt - 1] === '    modsecurity on;');
  assert.equal(ownRules(out), [SITE_WAF_MARK, ...wafRules(s)].join('\n'));
  // the three places where escaping matters: a regex with backslashes, quotes inside a rule, \" and \$ in a pattern
  const back = ownRules(out);
  assert.ok(back.includes('"@rx \\A(?:[\\w.,~+ /=&-]|(?<=\\d):(?=\\d))*\\z"'));
  assert.ok(back.includes("msg:'SQL injection in the query string of a server action'"));
  assert.ok(back.includes('"@rx name=\\"\\$ACTION_"'));
});

test('renderSite: WAF "detect" keeps the site\'s rules and switches the engine first; "off" renders none', () => {
  const det = ownRules(renderSite(build({ waf: 'detect', ...NO_WAF_X, wafTextArgs: ['q'] })));
  assert.deepEqual(det.split('\n'), ['SecRuleEngine DetectionOnly', SITE_WAF_MARK, 'SecAction "id:11011,phase:1,pass,nolog,ctl:ruleRemoveTargetByTag=attack-rce;ARGS:q"']);
  const off = renderSite(build({ waf: 'off', wafSets: ['nextjs'], wafTextArgs: ['q'], wafRawBodyPaths: ['/a'] }));
  assert.ok(!off.includes('modsecurity_rules') && has(off, 'modsecurity off;'));
});

test('sites saved before the settings existed: profile nextjs keeps what was global, generic gets nothing', () => {
  const old = build({ profile: 'nextjs' });
  for (const k of ['wafSets', 'wafTextArgs', 'wafRawBodyPaths']) delete old[k];
  assert.deepEqual(wafRules(checkSite(old)), wafRules(checkSite(build({ profile: 'nextjs', ...structuredClone(LEGACY_WAF.nextjs) }))));
  assert.deepEqual(ids(wafRules(checkSite(old))), [11001, 11002, 11003, 11004, 11005, 11012, 11013, 11008, 11009, 11010, 11011]);
  assert.deepEqual(wafRules(checkSite({ ...old, profile: 'generic' })), []);
});

test('global exclusion file: application rules only inside the transition block, which every new site file skips', () => {
  const g = readFileSync(new URL('../../../modsecurity/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf', import.meta.url), 'utf8');
  const idsOf = (txt) => [...txt.matchAll(/^[^#\n]*\bid:(\d+)/gm)].map((m) => Number(m[1])).sort((x, y) => x - y);
  const start = g.indexOf('SecRule TX:cordon_site_waf "@eq 1" "id:10020,phase:1,pass,nolog,skipAfter:END_CORDON_LEGACY_EXCLUSIONS"');
  const end = g.indexOf('SecMarker END_CORDON_LEGACY_EXCLUSIONS');
  assert.ok(start > 0 && end > start);
  // both phases are skipped (the block has phase 1 and phase 2 rules)
  assert.ok(g.includes('SecRule TX:cordon_site_waf "@eq 1" "id:10021,phase:2,pass,nolog,skipAfter:END_CORDON_LEGACY_EXCLUSIONS"'));
  assert.deepEqual(idsOf(g.slice(start, end)), [10001, 10002, 10003, 10004, 10005, 10008, 10009, 10010, 10011, 10012, 10013, 10020, 10021]);
  assert.deepEqual(idsOf(g.slice(0, start) + g.slice(end)), [10006, 10050, 10051, 10060, 10061, 10062, 10063, 10064, 10900, 10901, 10902]);
  // the rules of a site never reuse an id of the global file (both are loaded together)
  const site = ids([SITE_WAF_MARK, ...wafRules(checkSite(build({ wafSets: ['nextjs', 'better-auth'], wafTextArgs: ['q'], wafRawBodyPaths: ['/a'] })))]);
  assert.deepEqual(site.filter((x) => idsOf(g).includes(x)), []);
  assert.ok(site.includes(11000) && site.every((x) => x >= 11000 && x <= 11013));
});

test('global exclusion files: the Referer is never taken out of the whole Core Rule Set, only out of the rules that misread notice texts', () => {
  const before = readFileSync(new URL('../../../modsecurity/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf', import.meta.url), 'utf8');
  const after = readFileSync(new URL('../../../modsecurity/RESPONSE-999-EXCLUSION-RULES-AFTER-CRS.conf', import.meta.url), 'utf8');
  const rules = (txt) => txt.split('\n').filter((l) => l.trim() && !l.trim().startsWith('#'));
  for (const l of [...rules(before), ...rules(after)]) {
    // no exclusion of the Referer by tag (OWASP_CRS, attack-…) – that switches off whole attack classes for the header
    assert.ok(!/ruleRemoveTargetByTag=[^;,"]+;REQUEST_HEADERS:referer/i.test(l), l);
    assert.ok(!/SecRuleUpdateTargetByTag\b.*referer/i.test(l), l);
  }
  // by id: exactly the four rules, in both spellings of the header name (HTTP/2 sends it in lower case)
  const byId = rules(after).filter((l) => /referer/i.test(l)).map((l) => /^SecRuleUpdateTargetById (\d+) "!REQUEST_HEADERS:(Referer|referer)"$/.exec(l)?.slice(1).join(' '));
  assert.deepEqual(byId.sort(), ['921140 Referer', '921140 referer', '941100 Referer', '941100 referer', '941101 Referer', '941101 referer', '941110 Referer', '941110 referer']);
  assert.ok(!rules(before).some((l) => /referer/i.test(l)));
});

test('WAF exceptions: values that would change rule or nginx syntax never reach the file', () => {
  for (const patch of [{ wafTextArgs: ['q,ctl:ruleEngine=Off'] }, { wafTextArgs: ['q"'] }, { wafTextArgs: ["q'"] }, { wafTextArgs: ['q\nSecRuleEngine Off'] }, { wafTextArgs: ['q;'] },
    { wafRawBodyPaths: ['/a"b'] }, { wafRawBodyPaths: ["/a'b"] }, { wafRawBodyPaths: ['/a|.*'] }, { wafRawBodyPaths: ['/a\\b'] }, { wafSets: ['nextjs"'] }])
    assert.throws(() => renderSite(build({ ...NO_WAF_X, ...patch })), JSON.stringify(patch));
});

// --- additional request methods (v1.2.3) ---

test('login limit and login mark: POST, PUT, PATCH and DELETE, nothing else (template, rendered sites, env fallback)', () => {
  const key = /map "\$request_method:\$cordon_allow_rate" \$cordon_auth_key \{\s*"~([^"]+)" \$binary_remote_addr;\s*default\s+"";/.exec(TEMPLATE);
  assert.ok(key, 'cordon_auth_key not found');
  for (const m of ['POST', ...EXTRA_METHODS]) {
    assert.ok(new RegExp(key[1]).test(`${m}:0`), m);
    assert.ok(!new RegExp(key[1]).test(`${m}:1`), `${m}: exempt by the allowlist`);
  }
  for (const m of ['GET', 'HEAD', 'OPTIONS', 'XPOST', 'POSTS', 'PUTS']) assert.ok(!new RegExp(key[1]).test(`${m}:0`), m);
  const fallback = readFileSync(new URL('../../../nginx/templates-fallback/site-env.conf.template', import.meta.url), 'utf8');
  for (const conf of [renderSite(build()), fallback]) {
    const map = /map "\$request_method:\$status:\$sent_http_x_cordon_check" \$cordon_login_fail_\w+ \{([^}]*)\}/.exec(conf);
    assert.ok(map, 'map of the login mark');
    const res = [...map[1].matchAll(/"~(\S+)" 1;/g)].map((m) => new RegExp(m[1]));
    const fails = (s) => res.some((r) => r.test(s));
    for (const m of ['POST', ...EXTRA_METHODS]) {
      assert.ok(fails(`${m}:401:`) && fails(`${m}:403:`), m);
      assert.ok(!fails(`${m}:200:`) && !fails(`${m}:403:d`), m);
    }
    assert.ok(!fails('GET:401:') && !fails('XPOST:401:'));
  }
});

test('additional methods: one rule with exactly the chosen methods; none chosen, or WAF off, renders nothing new', () => {
  const rule = (m) => `SecRule REQUEST_METHOD "@rx ^(?:${m})$" "id:11014,phase:1,pass,nolog,t:none,ctl:ruleRemoveById=911100"`;
  assert.deepEqual(wafRules(checkSite(build({ ...NO_WAF_X, methods: ['DELETE', 'PUT'] }))), [rule('PUT|DELETE')]);
  assert.deepEqual(wafRules(checkSite(build({ ...NO_WAF_X, methods: ['PATCH'] }))), [rule('PATCH')]);
  assert.equal(renderSite(build({ methods: [] })), renderSite(build()));
  assert.ok(!renderSite(build()).includes('911100'));
  assert.equal(renderSite(build({ waf: 'off', methods: ['PUT'] })), renderSite(build({ waf: 'off' })));
  assert.ok(renderSite(build({ waf: 'detect', methods: ['PUT'] })).includes('ctl:ruleRemoveById=911100'));
  for (const bad of [['PUT|TRACE'], ['put'], ['PUT', 'PUT'], 'PUT', null, ['GET']]) assert.throws(() => renderSite(build({ methods: bad })), JSON.stringify(bad));
});

test('additional methods: download paths refuse them, webhook paths stay POST only; ids free and within their range', () => {
  const special = [{ path: '/files/*', kind: 'download', timeoutS: 60 }, { path: '/hook', kind: 'webhook', maxBodyMB: 1, timeoutS: 30 }, { path: '/up', kind: 'upload', maxBodyMB: 10, timeoutS: 60 }];
  const s = build({ ...NO_WAF_X, methods: ['PUT'], special });
  assert.deepEqual(ids(wafRules(checkSite(s))), [METHODS_ID]);
  // nginx refuses them in the download location, whatever the encoding of the path – and only there
  const loc = (cfg, head) => cfg.slice(cfg.indexOf(head)).split('\n    }')[0];
  const no = 'if ($request_method ~ "^(?:PUT)$") { return 403; }';
  assert.ok(loc(renderSite(s), 'location ~ ^/files/').includes(no));
  assert.equal(renderSite(s).split(no).length, 2);
  for (const x of [{ methods: [] }, { waf: 'off' }, { waf: 'detect' }]) assert.ok(!renderSite({ ...s, ...x }).includes('$request_method ~'), JSON.stringify(x));
  assert.ok(renderSite(s).includes('limit_except POST HEAD { deny all; }'));
  // the longest possible list: every rule still fits, no id is used twice or reaches the raw-body rules
  const seg = (i) => `/${'a'.repeat(190)}${i}`;
  const all = wafRules(checkSite(build({ ...NO_WAF_X, methods: [...EXTRA_METHODS], wafRawBodyPaths: Array.from({ length: MAX_WAF_PATHS }, (_, i) => `/r${i}${'b'.repeat(180)}`),
    special: Array.from({ length: MAX_SPECIAL }, (_, i) => ({ path: seg(i), kind: 'download', timeoutS: 60 })) })));
  const used = ids(all);
  assert.equal(new Set(used).size, used.length);
  assert.ok(used.filter((x) => x >= METHODS_ID && x < RAW_BODY_MORE_ID).every((x) => x <= METHODS_ID + MAX_SPECIAL));
  assert.ok(METHODS_ID + MAX_SPECIAL < RAW_BODY_MORE_ID);
  assert.doesNotThrow(() => modsecTokens(all));
});

// --- single exceptions for false positives (v0.12.0) ---

const EXC = (x = {}) => ({ rule: '942100', path: '/api/c/*/notes', target: 'ARGS:q', ...x });

test('wafRules: one rule per exception – by target where there is one, else the rule on that path; ids from 11100', () => {
  const s = checkSite(build({ ...NO_WAF_X, wafExceptions: [EXC(), EXC({ rule: '920420', path: '/', target: null }), EXC({ target: 'REQUEST_COOKIES:sid', path: '/a.b' })] }));
  assert.deepEqual(wafRules(s), [
    'SecRule REQUEST_FILENAME "@rx \\A/api/c/[^/]+/notes\\z" "id:11100,phase:1,pass,nolog,ctl:ruleRemoveTargetById=942100;ARGS:q"',
    'SecRule REQUEST_FILENAME "@rx \\A/\\z" "id:11101,phase:1,pass,nolog,ctl:ruleRemoveById=920420"',
    'SecRule REQUEST_FILENAME "@rx \\A/a\\.b\\z" "id:11102,phase:1,pass,nolog,ctl:ruleRemoveTargetById=942100;REQUEST_COOKIES:sid"',
  ]);
  // display fields never reach the file
  const withText = wafRules(checkSite(build({ ...NO_WAF_X, wafExceptions: [EXC({ msg: 'SQL Injection Attack', by: 'admin@example.com', at: '2026-11-11T09:00:00.000Z' })] })));
  assert.deepEqual(withText, [wafRules(s)[0]]);
});

test('wafRules: the maximum number of exceptions keeps ids unique and apart from every other rule', () => {
  const many = Array.from({ length: MAX_WAF_EXCEPTIONS }, (_, i) => EXC({ path: `/p${i}` }));
  const all = ids([SITE_WAF_MARK, ...wafRules(checkSite(build({ wafSets: ['nextjs', 'better-auth'], wafTextArgs: ['q'], wafRawBodyPaths: ['/a'], wafExceptions: many })))]);
  assert.equal(new Set(all).size, all.length);
  assert.deepEqual(all.filter((x) => x >= WAF_EXCEPTION_ID), many.map((_, i) => WAF_EXCEPTION_ID + i));
  const g = readFileSync(new URL('../../../modsecurity/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf', import.meta.url), 'utf8');
  const global = [...g.matchAll(/^[^#\n]*\bid:(\d+)/gm)].map((m) => Number(m[1]));
  assert.deepEqual(all.filter((x) => global.includes(x)), []);
});

test('renderSite: exceptions stand in the site\'s rules, nginx reads them back unchanged; WAF off renders none', () => {
  const s = checkSite(build({ ...NO_WAF_X, wafExceptions: [EXC(), EXC({ path: '/a.b', target: null })] }));
  assert.equal(ownRules(renderSite(s)), [SITE_WAF_MARK, ...wafRules(s)].join('\n'));
  assert.ok(!renderSite({ ...s, waf: 'off' }).includes('ruleRemove'));
});

test('exceptions: only detection rules of the Core Rule Set, never the blocking rules or the edge\'s own', () => {
  for (const ok of ['911100', '920420', '932100', '941100', '942100', '944130', '950130', '956100']) assert.ok(WAF_RULE_RE.test(ok), ok);
  for (const no of ['949110', '949111', '959100', '980130', '980170', '901100', '905110', '910100', '10001', '10900', '11000', '11100', '945100', '957100', '9421000', '94210', ' 942100', '942100 '])
    assert.ok(!WAF_RULE_RE.test(no), no);
});

test('exceptions: values that would change rule or nginx syntax never reach the file', () => {
  for (const ch of NASTY) {
    for (const x of [EXC({ rule: `9421${ch}00` }), EXC({ path: `/a${ch === '..' ? '/../' : ch}b` }), EXC({ target: `ARGS:q${ch}x` }), EXC({ target: `AR${ch}GS:q` })]) {
      // "." and "/" forms that are valid names or paths are not mutants here
      if (ch === '..' && x.target === 'ARGS:q..x') continue;
      assert.throws(() => renderSite(build({ ...NO_WAF_X, wafExceptions: [x] })), JSON.stringify(x));
    }
  }
});

// --- response headers of a site (v0.12.0) ---

const HEADERS_FILE = readFileSync(new URL('../../../nginx/includes/headers.conf', import.meta.url), 'utf8');
/** direct children of the server block, and the bodies of all locations that proxy to the application */
const serverLines = (out) => out.split('\n').filter((l) => /^ {4}\S/.test(l)).map((l) => l.trim());
const proxyBlocks = (out) => [...out.matchAll(/^ {4}location [^\n]*\{\n((?: {8}[^\n]*\n)*?) {4}\}/gm)].map((m) => m[1]).filter((b) => b.includes('proxy_pass $app_up;'));

test('BASE_HEADERS: the lines of headers.conf without X-Robots-Tag', () => {
  const file = HEADERS_FILE.split('\n').map((l) => l.trim()).filter((l) => l.startsWith('add_header'));
  assert.deepEqual(BASE_HEADERS, file.filter((l) => !l.includes('X-Robots-Tag')));
  assert.equal(file.length, BASE_HEADERS.length + 1);
});

test('renderSite: a site saved before the setting sends exactly what it sent until then', () => {
  const out = renderSite(build());
  assert.deepEqual(serverLines(out).filter((l) => /^(include \/etc\/nginx\/cordon\/headers|add_header)/.test(l)), ['include /etc/nginx/cordon/headers.conf;']);
  assert.ok(!out.includes('proxy_hide_header'));
  assert.ok(out.includes('return 200 "User-agent: *\\nDisallow: /\\n";'));
  assert.equal(out, renderSite(build({ headers: { frame: 'app', noindex: true, permissions: false } })));
});

test('renderSite: frame protection – both headers once, the application\'s copy hidden wherever the site proxies', () => {
  for (const [frame, xfo, csp] of [['deny', 'DENY', "'none'"], ['sameorigin', 'SAMEORIGIN', "'self'"]]) {
    const out = renderSite(build({ headers: { frame }, special: [{ path: '/up', kind: 'upload', maxBodyMB: 10, timeoutS: 60 }, { path: '/down', kind: 'download', timeoutS: 60 }] }));
    const top = serverLines(out);
    assert.equal(top.filter((l) => l === `add_header X-Frame-Options "${xfo}" always;`).length, 1, frame);
    assert.equal(top.filter((l) => l === `add_header Content-Security-Policy "frame-ancestors ${csp}" always;`).length, 1, frame);
    const blocks = proxyBlocks(out);
    assert.equal(blocks.length, 5); // /_next/static, login paths, upload, download, /
    for (const b of blocks) assert.ok(b.includes('        proxy_hide_header X-Frame-Options;\n'), b);
    assert.ok(!out.includes('Permissions-Policy'));
  }
});

test('renderSite: Permissions-Policy switches the listed browser features off and replaces the application\'s header', () => {
  const out = renderSite(build({ headers: { permissions: true } }));
  assert.ok(serverLines(out).includes('add_header Permissions-Policy "camera=(), microphone=(), geolocation=(), payment=(), usb=()" always;'));
  for (const b of proxyBlocks(out)) assert.ok(b.includes('proxy_hide_header Permissions-Policy;') && !b.includes('X-Frame-Options'), b);
});

test('renderSite: search engines allowed – no X-Robots-Tag, robots.txt comes from the application', () => {
  const out = renderSite(build({ headers: { noindex: false } }));
  const top = serverLines(out);
  assert.ok(!top.includes('include /etc/nginx/cordon/headers.conf;'));
  for (const l of BASE_HEADERS) assert.ok(top.includes(l), l);
  assert.ok(!top.some((l) => l.includes('X-Robots-Tag')));
  assert.ok(!out.includes('Disallow: /'));
  assert.match(out, / {4}location = \/robots\.txt \{\n {8}limit_req zone=cordon_general burst=20 nodelay;\n {8}proxy_pass \$app_up;\n {8}include \/etc\/nginx\/cordon\/proxy\.conf;\n {4}\}/);
});

test('renderSite: the edge\'s own pages are never shown in a frame, whatever the site says', () => {
  for (const headers of [undefined, { frame: 'app' }, { frame: 'sameorigin', noindex: false }]) {
    const out = renderSite(build(headers ? { headers } : {}));
    const own = [...out.matchAll(/^ {4}location (?:~ \^\/__error-|= \/__maintenance)[^\n]*\{\n((?: {8}[^\n]*\n)*?) {4}\}/gm)].map((m) => m[1]);
    assert.equal(own.length, 2);
    for (const b of own) {
      assert.ok(b.includes('include /etc/nginx/cordon/headers.conf;\n        add_header X-Frame-Options "DENY" always;\n        add_header Content-Security-Policy "frame-ancestors \'none\'" always;\n'), b);
    }
  }
});

test('headers: values outside the fixed choices never reach the file', () => {
  for (const headers of [{ frame: 'deny"; return 200' }, { frame: 'DENY' }, { frame: 'allow-from https://example.com' }, { noindex: 'false' }, { permissions: 'camera=*' }, 'deny', null])
    assert.throws(() => renderSite(build({ headers })), JSON.stringify(headers));
});

test('healthPath: only the probe uses it – the rendered configuration does not change', () => {
  const plain = renderSite(checkSite(build({}, ['healthPath'])));
  assert.equal(renderSite(checkSite(build({ healthPath: '/' }))), plain);
  assert.equal(renderSite(checkSite(build({ healthPath: '/api/status' }))), plain);
  assert.equal(checkSite(build({}, ['healthPath'])).healthPath, '/');
});

// ── user-agent rules and bot check (v0.14.0) ──
test('renderSite: every site logs with the format "cordon" plus the user-agent rule, the bot check mark and the cross-site mark at the line end', () => {
  const out = renderSite(build({ id: 'my-app' }));
  const fmt = out.slice(out.indexOf('log_format cordon_site_my_app '), out.indexOf('log_format cordon_decoy_my_app '));
  assert.equal([...fmt.matchAll(/'([^']*)'/g)].map((x) => x[1]).join(''), `${CORDON_LOG_FORMAT.join('')} uar=$cordon_uar_my_app bot=$sent_http_x_cordon_check xs=$cordon_xs_my_app`);
  // nothing but variables every nginx knows or this file defines: the file also loads in a stack one version older
  const vars = new Set([...out.matchAll(/\$(cordon_[a-z0-9_]+)/g)].map((m) => m[1]));
  const own = new Set([...out.matchAll(/^(?:map .* |\s*set )\$(cordon_[a-z0-9_]+)/gm)].map((m) => m[1]));
  const http = new Set(['cordon_block', 'cordon_geo_ok', 'cordon_lock', 'cordon_internal', 'cordon_allow', 'cordon_banned', 'cordon_upgrade', 'cordon_connection_upgrade']);
  for (const v of vars) assert.ok(own.has(v) || http.has(v), v);
  assert.ok(!/\bjs_/.test(out), 'no script directives in the site file');
});

test('renderSite: user-agent rules – rule file as a glob, applied only where nothing else refuses, switch per site', () => {
  const on = lines(renderSite(build({ id: 'a' })));
  // first: do the rules apply to this request at all – an external address, not allowlisted, not blocked, country
  // allowed, mode normal (an exact key, no expression)
  const g = on.indexOf('map "$cordon_internal:$cordon_allow:$cordon_block:$cordon_geo_ok:$cordon_lock" $cordon_ua_ok_a {');
  assert.deepEqual(on.slice(g + 1, g + 4), ['default 0;', '"0::0:1:0" 1;', '}']);
  // then the rule file, matched against "<ok>:<User-Agent>" – its entries are anchored at "1:"
  const i = on.indexOf('map "$cordon_ua_ok_a:$http_user_agent" $cordon_ua_rule_a {');
  assert.ok(i > g);
  assert.deepEqual(on.slice(i, i + 4), ['map "$cordon_ua_ok_a:$http_user_agent" $cordon_ua_rule_a {', 'default 0;', 'include /etc/nginx/control/ua-rules*.conf;', '}']);
  const j = on.indexOf('map $cordon_ua_rule_a $cordon_uar_a {');
  assert.deepEqual(on.slice(j + 1, j + 6), ['default 0;', '1 1;', '3 3;', '4 1;', '}']);
  // after block lists, country filter and mode – before anything is forwarded
  const k = on.indexOf('if ($cordon_uar_a = 1) { return 444; }');
  assert.ok(k > on.indexOf('if ($cordon_lock = 503) { return 503; }') && k < on.indexOf('limit_conn cordon_conn 60;'));
  const off = lines(renderSite(build({ id: 'a', uaRules: false })));
  assert.ok(!off.some((x) => x.includes('ua-rules')));
  assert.ok(off.includes('map "$cordon_ua_ok_a:$http_user_agent" $cordon_ua_rule_a {'), 'the variable still exists (constant 0)');
});

test('renderSite: local network only – every other address closed first, nothing else changes', () => {
  const off = lines(renderSite(build({ id: 'a' })));
  assert.ok(!off.some((x) => x.startsWith('if ($cordon_internal')), 'no trace without the setting');
  const on = lines(renderSite(build({ id: 'a', lanOnly: true })));
  const k = on.indexOf('if ($cordon_internal = 0) { return 444; }');
  // inside the server block, before block lists, mode, user agents and anything that is forwarded
  assert.ok(k > on.indexOf('server {') && k < on.indexOf('if ($cordon_block)      { return 444; }'));
  // (server-level rewrite: it runs before any location is chosen, the edge's own error pages above included)
  assert.ok(k < on.indexOf('limit_conn cordon_conn 60;') && k < on.indexOf('location = /nginx-health {'));
  assert.equal(on.filter((x) => x.startsWith('if ($cordon_internal')).length, 1);
  // the rest of the file is the same (certificate, WAF, locations)
  assert.deepEqual(on.filter((x) => x !== 'if ($cordon_internal = 0) { return 444; }'), off);
  // an ingest host of the site keeps its own access rules (client certificates, source allowlist)
  const ing = renderIngest(build({ id: 'a', lanOnly: true, ingest: { ...F.baseIngest, enabled: true } }), { token: 'x'.repeat(40) });
  assert.ok(!lines(ing).some((x) => x.startsWith('if ($cordon_internal')));
  for (const bad of ['yes', 1, null, {}]) assert.throws(() => renderSite(build({ lanOnly: bad })), JSON.stringify(bad));
});

test('renderSite: HTML not cached – a per-site map by content type and one server-level expires, nothing else changes', () => {
  const off = lines(renderSite(build({ id: 'a' })));
  assert.ok(!off.some((x) => x.includes('cordon_html_exp') || x.startsWith('expires $')), 'no trace without the setting');
  const on = lines(renderSite(build({ id: 'a', profile: 'nextjs', htmlNoCache: true })));
  const m = on.indexOf('map "$upstream_http_content_type:$status:$upstream_http_cache_control" $cordon_html_exp_a {');
  assert.ok(m >= 0 && m < on.indexOf('server {'), 'the map stands before the server block (http context)');
  assert.deepEqual(on.slice(m + 1, m + 6), ['default off;', '"~*:[0-9]*:.*no-store" off;', '"~*^text/html" epoch;', '"~^:304:$" epoch;', '}']);
  const e = on.indexOf('expires $cordon_html_exp_a;');
  assert.ok(e > on.indexOf('server {') && e < on.indexOf('location = /nginx-health {'), 'server level, inherited by every location');
  assert.equal(on.filter((x) => x.startsWith('expires $cordon_html_exp')).length, 1);
  // the hashed files of Next.js keep their own expires (a location's expires replaces the server's)
  const st = on.indexOf('location ^~ /_next/static/ {');
  assert.ok(st > e && on.slice(st, on.indexOf('}', st) + 1).includes('expires 365d;'));
  const offNext = lines(renderSite(build({ id: 'a', profile: 'nextjs' })));
  assert.deepEqual(on.filter((x, i) => !(i >= m && i <= m + 5) && x !== 'expires $cordon_html_exp_a;'), offNext);
  for (const bad of ['yes', 1, null, {}]) assert.throws(() => renderSite(build({ htmlNoCache: bad })), JSON.stringify(bad));
});

test('renderSite: bot check off – no trace of it; on – settings as variables and the include as a glob', () => {
  const off = renderSite(build({ id: 'a' }));
  assert.ok(!off.includes('cordon_bot'));
  assert.ok(!lines(off).includes('2 2;'), 'rules with the action "check" do nothing without the bot check');
  const out = renderSite(build({ id: 'my-app', botCheck: { mode: 'suspicious', ttlH: 12, skipPaths: ['/api/hook', '/feed/*/rss.xml'] } }));
  const l = lines(out);
  const u = l.indexOf('map $cordon_ua_rule_my_app $cordon_uar_my_app {');
  assert.deepEqual(l.slice(u + 1, u + 7), ['default 0;', '1 1;', '3 3;', '4 1;', '2 2;', '}']);
  const i = l.indexOf('map $uri $cordon_bot_skip_my_app {');
  assert.ok(i >= 0 && i < l.indexOf('server {'));
  assert.deepEqual(l.slice(i + 1, i + 4), ['default 0;', '"~*^/(api(;[^/]*)?/hook|feed(;[^/]*)?/[^/]+(;[^/]*)?/rss\\.xml)(/|;|$)" 1;', '}']);
  const k = l.indexOf('set $cordon_bot_site "my-app";');
  assert.deepEqual(l.slice(k, k + 6), ['set $cordon_bot_site "my-app";', 'set $cordon_bot_mode "suspicious";', 'set $cordon_bot_ttl 43200;',
    'set $cordon_bot_uar $cordon_uar_my_app;', 'set $cordon_bot_skip $cordon_bot_skip_my_app;', 'include /etc/nginx/conf.d/cordon-botcheck-server*.inc;']);
  // after the user-agent block, before anything is forwarded
  assert.ok(k > l.indexOf('if ($cordon_uar_my_app = 1) { return 444; }') && k < l.indexOf('limit_conn cordon_conn 60;'));
  const all = lines(renderSite(build({ id: 'a', botCheck: { mode: 'all', ttlH: 168, skipPaths: [] } })));
  assert.ok(all.includes('set $cordon_bot_mode "all";') && all.includes('set $cordon_bot_ttl 604800;') && all.includes('set $cordon_bot_skip 0;'));
  assert.ok(!all.some((x) => x.startsWith('map $uri $cordon_bot_skip')));
});

test('renderSite: bot check values outside the rules never reach the file', () => {
  for (const bad of [{ mode: 'on' }, { mode: 'all"; return 200' }, { mode: 'all', ttlH: 0 }, { mode: 'all', ttlH: 169 }, { mode: 'all', ttlH: 1.5 }, { mode: 'all', ttlH: '24' },
    { mode: 'all', skipPaths: ['/a b'] }, { mode: 'all', skipPaths: ['/a"; }'] }, { mode: 'all', skipPaths: ['/'] }, { mode: 'all', skipPaths: 'x' },
    { mode: 'all', skipPaths: Array.from({ length: 21 }, (_, i) => `/p${i}`) }, 'all', null, []])
    assert.throws(() => renderSite(build({ botCheck: bad })), JSON.stringify(bad));
  for (const bad of ['yes', 1, null]) assert.throws(() => renderSite(build({ uaRules: bad })), JSON.stringify(bad));
});

test('proxy.conf: the bot check mark of an application never gets out (the access log reads the header back)', () => {
  const conf = readFileSync(new URL('../../../nginx/includes/proxy.conf', import.meta.url), 'utf8');
  assert.match(conf, /^proxy_hide_header X-Cordon-Check;$/m);
  // and the application gets the one User-Agent the rules and the check looked at
  assert.match(conf, /^proxy_set_header User-Agent \$http_user_agent;$/m);
});

// HTTP/2 is on for every HTTPS server again (v0.17.1) – only behind an nginx with the fixes of 18 Nov 2026
// (CVE-2026-123007, CVE-2026-123633): nginx/Dockerfile stops the build on an older base image. HTTP/3 stays off.
test('HTTP/2: on in every rendered server and template, HTTP/3 off, image build checks the nginx version', () => {
  const rendered = [
    renderSite(build()),
    renderSite(build({ ingest: clone(F.baseIngest) })),
    renderIngest(build({ ingest: clone(F.baseIngest) }), { token: 'a'.repeat(40) }),
  ];
  const read = (f) => readFileSync(new URL(`../../../${f}`, import.meta.url), 'utf8');
  const files = ['nginx/templates/conf.d/default.conf.template', 'nginx/templates-fallback/site-env.conf.template', 'nginx/ingest/ingest.conf.template'].map(read);
  for (const text of [...rendered, ...files]) {
    assert.ok(!/^\s*http2\s+off\s*;/m.test(text), 'no "http2 off"');
    assert.ok(!/^\s*listen\b[^;#]*\bquic\b/m.test(text) && !/^\s*http3\s+on\s*;/m.test(text), 'no HTTP/3');
    const tls = text.match(/^\s*listen\s+443\s+ssl\b[^;]*;/gm) ?? [];
    const on = text.match(/^\s*http2\s+on\s*;/gm) ?? [];
    assert.ok(tls.length >= 1 && on.length === tls.length, 'one "http2 on" per HTTPS server');
  }
  assert.match(read('docker-compose.yml'), /^\s*HTTP2:\s*"on"\s*$/m);
  const docker = read('nginx/Dockerfile');
  const run = docker.slice(docker.indexOf('RUN v=$(nginx -v'));
  assert.ok(run.length > 0 && docker.indexOf('RUN v=$(nginx -v') < docker.indexOf('USER nginx'), 'version check runs in the build');
  const awk = run.match(/awk -F\. '([^']+)'/)?.[1];
  assert.ok(awk, 'awk program present');
  // same awk program, fed with versions: only fixed releases pass
  const ok = (v) => spawnSync('awk', ['-F.', awk], { input: `${v}\n` }).status === 0;
  for (const v of ['1.30.9', '1.30.12', '1.31.11', '1.31.12', '1.32.0', '1.40.1', '2.0.0']) assert.ok(ok(v), `${v} passes`);
  for (const v of ['1.30.8', '1.30.7', '1.30.0', '1.31.10', '1.31.9', '1.31.0', '1.29.9', '1.28.3', '0.9.9', '', 'x']) assert.ok(!ok(v), `${v} is refused`);
});

// ── cross-site mark (item 09) ──
test('renderSite: the cross-site mark is a map of the site file itself – xs=1 only for Sec-Fetch-Site cross-site or same-site', () => {
  const out = renderSite(build({ id: 'my-app' }));
  const l = lines(out);
  const i = l.indexOf('map $http_sec_fetch_site $cordon_xs_my_app {');
  assert.ok(i >= 0 && i < l.indexOf('server {'), 'map stands before the server block (http context)');
  assert.deepEqual(l.slice(i + 1, i + 5), ['default 0;', 'cross-site 1;', 'same-site 1;', '}']);
  // it decides nothing about the request: no if/return on it, only the log line carries it
  assert.deepEqual(l.filter((x) => x.includes('$cordon_xs_my_app')).filter((x) => !x.startsWith('map ') && !x.startsWith("'allow=")), []);
  assert.ok(out.includes(' xs=$cordon_xs_my_app\';'), 'last field of the log format');
});

// ── nginx reads every parameter of a directive into a buffer of 4096 bytes ──
/** the parameters of an nginx file as nginx reads them: quoted strings (with their quotes) and bare words */
function nginxTokens(text) {
  const out = [];
  let i = 0;
  while (i < text.length) {
    const c = text[i];
    if (/[\s;{}]/.test(c)) { i++; continue; }
    if (c === '#') { while (i < text.length && text[i] !== '\n') i++; continue; }
    const st = i;
    if (c === "'" || c === '"') { i++; while (i < text.length && text[i] !== c) { if (text[i] === '\\') i++; i++; } i++; }
    else while (i < text.length && !/[\s;{}]/.test(text[i])) { if (text[i] === '\\') i++; i++; }
    out.push(text.slice(st, i));
  }
  return out;
}
const longestToken = (text) => Math.max(...nginxTokens(text).map((t) => Buffer.byteLength(t)));
/** a site with every list at its maximum and the longest values the checks let through */
function biggestSite() {
  // "/r1/a.a.a…a" (every dot escaped) or "/w2/*/*/…/*" (every "*" becomes [^/]+), exactly MAX_PATH characters or one less
  const long = (head, unit) => { let p = head; while (p.length + unit.length + 1 <= MAX_PATH) p += unit; return unit === '/*' ? p : `${p}a`; };
  const rules = ['942100', '941100', '932100', '920100', '933100', '930100'];
  return build({
    domains: Array.from({ length: 10 }, (_, i) => `${'d'.repeat(60)}${i}.${'e'.repeat(60)}.example.com`),
    wafSets: ['nextjs', 'better-auth'],
    wafTextArgs: Array.from({ length: MAX_WAF_ARGS }, (_, i) => `${'a'.repeat(38)}${String(i).padStart(2, '0')}`),
    // dots are escaped and wildcards become [^/]+ – the regex is longer than the path
    wafRawBodyPaths: Array.from({ length: MAX_WAF_PATHS }, (_, i) => (i % 2 ? long(`/r${i}/a`, '.a') : long(`/w${i}`, '/*'))),
    wafExceptions: Array.from({ length: MAX_WAF_EXCEPTIONS }, (_, i) => ({
      rule: rules[i % rules.length], path: long(`/x${i}/b`, '.b'), target: `REQUEST_COOKIES:${'c'.repeat(78)}${String(i).padStart(2, '0')}`,
      msg: 'm'.repeat(200), by: 'b'.repeat(200), at: '2026-12-16T10:00:00.000Z',
    })),
    hiddenPaths: Array.from({ length: MAX_HIDDEN_PATHS }, (_, i) => long(`/h${i}/c`, '.c')),
    authPaths: Array.from({ length: MAX_AUTH_PATHS }, (_, i) => long(`/l${i}`, '/*')),
    special: Array.from({ length: MAX_SPECIAL }, (_, i) => ({ path: long(`/u${i}`, '/*'), kind: i % 2 ? 'upload' : 'webhook', maxBodyMB: 16, timeoutS: 60 })),
    ingest: { ...clone(F.baseIngest), paths: Array.from({ length: MAX_INGEST_PATHS }, (_, i) => long(`/i${i}/a`, '.a')) },
    botCheck: { mode: 'all', ttlH: 24, skipPaths: Array.from({ length: MAX_BOT_SKIP }, (_, i) => long(`/s${i}`, '/*')) },
  });
}

test('renderSite: no parameter longer than nginx reads (4096 bytes) – every fixture site and the biggest site the checks allow', () => {
  const sites = F.sites.filter((c) => c.ok && !c.others && !c.ctx).map((c) => caseInput(c).site).filter((x) => checkSite(x, [], {}).enabled);
  assert.ok(sites.length > 50);
  for (const site of [...sites, biggestSite(), { ...biggestSite(), waf: 'detect' }]) {
    const out = renderSite(site, { ownCert: true });
    assert.ok(longestToken(out) < 3600, `${site.id}: ${longestToken(out)} bytes`);
    for (const t of nginxTokens(out).filter((x) => x.startsWith("'SecRule") || x.startsWith("'SecAction") || x.startsWith("'SecRuleEngine")))
      assert.ok(Buffer.byteLength(t) <= MODSEC_TOKEN_MAX);
  }
  // the biggest site really needs several directives – and they hold exactly the rules, in order
  const big = checkSite(biggestSite(), [], {});
  const out = renderSite(big);
  assert.ok(out.split('modsecurity_rules ').length > 5);
  assert.equal(ownRules(out), [SITE_WAF_MARK, ...wafRules(big)].join('\n'));
  assert.ok(longestToken(renderIngest(big, { token: 'a'.repeat(40) })) < 3600);
  // a long login path list: several locations, each with the full content, together every path once and in order
  const logins = [...out.matchAll(/^    location ~\* "\^\/\((.*)\)\(\/\|;\|\$\)" \{\n((?:        .*\n)+?)    \}$/gm)];
  assert.ok(logins.length > 1);
  assert.equal(logins.map((m) => m[1]).join('|'), big.authPaths.map((p) => pathRegex(p, false).slice(2, -'(/|;|$)'.length)).join('|'));
  for (const m of logins) assert.equal(m[2], logins[0][2]);
  assert.ok(logins[0][2].includes('limit_req zone=cordon_auth burst=10 nodelay;') && logins[0][2].includes('cordon_login_main'));
});

test('modsecTokens: split only between rules, a chain stays in one directive, order and text unchanged', () => {
  const s = checkSite(build({ waf: 'detect', wafSets: ['nextjs', 'better-auth'], wafTextArgs: ['q'], wafRawBodyPaths: ['/upload/*/raw'],
    wafExceptions: [{ rule: '942100', path: '/a', target: null }] }));
  const lines = ['SecRuleEngine DetectionOnly', SITE_WAF_MARK, ...wafRules(s)];
  const tokens = modsecTokens(lines);
  assert.ok(tokens.length > 1);
  const back = tokens.map(nginxUnquote);
  assert.equal(back.join('\n'), lines.join('\n'));
  for (const t of tokens) assert.ok(Buffer.byteLength(t) <= MODSEC_TOKEN_MAX);
  // every directive starts a rule (never a chain link) and ends with a rule that does not continue
  for (const b of back) {
    const L = b.split('\n');
    assert.ok(/\bid:\d+/.test(L[0]) || L[0] === 'SecRuleEngine DetectionOnly', L[0]);
    assert.ok(!/[",]chain[",]/.test(L.at(-1)), L.at(-1));
  }
  // groups: a rule with its chain, the engine switch alone
  const g = ruleGroups(lines);
  assert.deepEqual(g[0], ['SecRuleEngine DetectionOnly']);
  assert.equal(g.find((x) => x[0].includes('id:11005,')).length, 6);
  assert.equal(g.find((x) => x[0].includes('id:11010,')).length, 3);
  assert.throws(() => ruleGroups(['SecRule A "b" "id:1,chain"']));
  // a set that fits stays one directive (sites with few rules render as before)
  assert.equal(modsecTokens([SITE_WAF_MARK]).length, 1);
});

test('wafRules: long raw-body path lists go on in rules 11040…, each path in exactly one rule', () => {
  const paths = biggestSite().wafRawBodyPaths;
  const rules = wafRules(checkSite(build({ ...NO_WAF_X, wafRawBodyPaths: paths })));
  assert.ok(rules.length > 1);
  assert.deepEqual(ids(rules), [11001, ...Array.from({ length: rules.length - 1 }, (_, i) => RAW_BODY_MORE_ID + i)]);
  const res = rules.map((r) => /"@rx \(\?:(.*)\)" "id:/.exec(r)[1]).join('|').split('|');
  assert.deepEqual(res, paths.map((p) => `\\A${pathRegex(p, true).slice(1, -1)}\\z`));
  for (const r of rules) assert.ok(r.endsWith(',phase:1,pass,nolog,ctl:requestBodyAccess=Off"'));
  // the most raw-body rules a site can have stay below the exception ids
  assert.ok(RAW_BODY_MORE_ID + MAX_WAF_PATHS - 2 < WAF_EXCEPTION_ID);
});

test('fallback template: the rules of a nextjs site saved before v0.11.0, split the same way, no parameter too long', () => {
  const fb = readFileSync(new URL('../../../nginx/templates-fallback/site-env.conf.template', import.meta.url), 'utf8');
  const legacy = checkSite(build({ profile: 'nextjs', ...clone(LEGACY_WAF.nextjs) }));
  const want = modsecTokens([SITE_WAF_MARK, ...wafRules(legacy)]);
  const got = [...fb.matchAll(/^    modsecurity_rules ('(?:[^'\\]|\\[\s\S])*');$/gm)].map((m) => m[1]);
  assert.deepEqual(got, want);
  assert.ok(longestToken(fb) <= MODSEC_TOKEN_MAX);
});

test('hidden paths of a Next.js site: the data files of the same pages are hidden too, those of other pages are not', () => {
  const conf = renderSite(checkSite(build({ profile: 'nextjs', hiddenPaths: ['/admin', '/app/internal/x', '/a/*/b'] })));
  const res = [...conf.matchAll(/location ~\* "([^"]*_next\/data[^"]*)" \{ return 404; \}/g)].map((m) => new RegExp(m[1], 'i'));
  const hit = (p) => res.some((r) => r.test(p));
  for (const p of ['/_next/data/B1/admin.json', '/_next/data/B1/de/admin.json', '/_next/data/B1/en-US/ADMIN/users.json', '/_next/data/B1/admin/x.json', '/app/_next/data/B1/internal/x.json',
    '/app/internal/_next/data/B1/x.json', '/_next/data/B1/app/internal/x.json', '/_next/data/B1/a/1/b.json']) assert.ok(hit(p), p);
  for (const p of ['/_next/data/B1/administration.json', '/_next/data/B1/shop/admin.json', '/_next/data/B1/internal/x.json', '/_next/data/B1/x.json', '/_next/data/B1/a/b.json', '/_next/static/admin.json']) assert.ok(!hit(p), p);
  assert.ok(!renderSite(checkSite(build({ profile: 'generic', hiddenPaths: ['/admin'] }))).includes('_next/data'));
});

test('forbiddenTarget: this host, link-local, multicast – also written as an IPv6 address', () => {
  for (const ip of ['127.0.0.1', '0.0.0.0', '169.254.169.254', '224.0.0.1', '255.255.255.255', '::1', '::', 'fe80::1', 'ff02::1', '::ffff:169.254.169.254', '::ffff:7f00:1', 'fd00:ec2::254']) assert.ok(forbiddenTarget(ip), ip);
  for (const ip of ['10.0.0.5', '172.18.0.3', '192.168.1.9', '198.51.100.4', '2001:db8::1', 'fd12::5']) assert.ok(!forbiddenTarget(ip), ip);
});
