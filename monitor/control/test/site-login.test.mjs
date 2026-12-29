// Sign-in in front of a site: the fields kind and login, and what is rendered from them. The map that decides whether a
// request needs the sign-in is read back from the rendered file and asked the way nginx does (first matching expression).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { checkSite, checkSites, renderSite, ruleGroups, storedSites } from '../sites.mjs';
import { coversOf, LOGIN_SOCKET, LOGIN_STORED_UPSTREAM, LOGIN_WAF_RULES, loginAddresses, loginFor, MAX_LOGIN_PATHS } from '../site-login.mjs';
import { probeArgs } from '../health.mjs';

const F = JSON.parse(readFileSync(new URL('../../app/test/fixtures/site-cases.json', import.meta.url), 'utf8'));
const app = (patch = {}) => ({ ...structuredClone(F.base), ingest: null, wafSets: [], ...patch });
const address = (patch = {}) => ({ kind: 'login', id: 'login', enabled: true, domains: ['login.example.com'], waf: 'on', cert: 'shared', ...patch });
const all = (free = []) => ({ mode: 'all', free });
const paths = (...p) => ({ mode: 'paths', paths: p });
const LOGINS = loginAddresses([checkSite(address())]);
const render = (patch, opt = {}) => renderSite(app(patch), { logins: LOGINS, ...opt });
const fieldOf = (fn) => { try { fn(); return null; } catch (e) { assert.equal(e.status, 400, e.stack); return e.field; } };

/** "(?-1)" (PCRE: the group before once more) written out: JavaScript has no such thing */
function plain(re) {
  for (let i; (i = re.indexOf('(?-1)')) >= 0;) {
    const start = re.lastIndexOf('((?:[A-Za-z0-9', i);
    re = `${re.slice(0, i)}(?:${re.slice(start + 1, re.indexOf(')+', re.indexOf('){3})', start)))})${re.slice(i + 5)}`;
  }
  return re;
}
/** a rendered map → function(value) as nginx answers it */
function mapOf(conf, name) {
  const body = conf.split(`${name} {\n`)[1].split('\n}')[0].split('\n').map((l) => l.trim());
  let def = '';
  const res = [];
  for (const l of body) {
    const m = /^(?:"((?:[^"\\]|\\.)*)"|(\S+)) (.*);$/.exec(l);
    const key = m[1] ?? m[2], val = m[3].replace(/^"(.*)"$/, '$1');
    if (key === 'default') def = val;
    else if (key[0] === '~') res.push([new RegExp(plain(key.replace(/^~\*?/, '')), key[1] === '*' ? 'i' : ''), val]);
    else res.push([{ exec: (v) => (v === key ? { groups: {} } : null) }, val]);
  }
  return (v) => {
    for (const [re, val] of res) { const m = re.exec(v); if (m) return val.replace(/\$(cordon_\w+)/g, (_, n) => m.groups?.[n] ?? ''); }
    return def.startsWith('$') ? v : def;
  };
}
const needOf = (conf) => {
  // the key as the file builds it: every variable in it is one the client may choose
  const [, key] = /map "([^"]*)" \$cordon_lg_need_main \{/.exec(conf);
  const f = mapOf(conf, '$cordon_lg_need_main'), form = mapOf(conf, '$cordon_lg_form_main'), act = mapOf(conf, '$cordon_lg_act_main');
  return (uri, action = '', type = '') => {
    const a = act(action);
    const v = { request_uri: uri, http_next_action: action, http_content_type: type, cordon_lg_act_main: a === '$cordon_lg_form_main' || a === '' ? form(type) : a };
    return f(key.replace(/\$([a-z_]+)/g, (_, n) => v[n])) !== '0';
  };
};
/** the lines of every location block: [head, lines] */
function locations(conf) {
  const out = [];
  let cur = null;
  for (const l of conf.split('\n')) {
    if (/^ {4}location /.test(l)) { cur = [l.trim(), []]; out.push(cur); } else if (l === '    }') cur = null; else cur?.[1].push(l.trim());
  }
  return out;
}

test('kind and login: a site without them stays as it was', () => {
  const s = checkSite(app());
  assert.equal(s.login, null);
  assert.ok(!('kind' in s));
  for (const kind of ['app', '', null, 1]) assert.equal(fieldOf(() => checkSite(app({ kind }))), 'kind');
});

test('login address: one host below the domain it covers, nothing that belongs to an application', () => {
  const s = checkSite(address());
  assert.equal(s.kind, 'login');
  assert.equal(s.upstream, '');
  assert.equal(s.profile, 'generic');
  assert.deepEqual(loginAddresses([s]), [{ site: 'login', host: 'login.example.com', covers: 'example.com', enabled: true }]);
  for (const [k, v] of Object.entries({ upstream: 'app:3000', methods: ['PUT'], hiddenPaths: ['/x'], special: [{ path: '/x', kind: 'webhook', maxBodyMB: 1, timeoutS: 5 }],
    ingest: structuredClone(F.baseIngest), login: all(), botCheck: { mode: 'all' } })) assert.equal(fieldOf(() => checkSite(address({ [k]: v }))), k, k);
  assert.equal(fieldOf(() => checkSite(address({ domains: ['login.example.com', 'sso.example.com'] }))), 'domains');
  for (const d of ['example.com', 'login', 'login.co.uk', 'login.com.au', 'login.duckdns.org', 'login.*.com']) assert.equal(fieldOf(() => checkSite(address({ domains: [d] }))), 'domains', d);
  assert.equal(coversOf('login.shop.example.co.uk'), 'shop.example.co.uk');
  assert.equal(coversOf('login.example.co.uk'), 'example.co.uk');
});

test('login address: at most five, and none below the domain of another', () => {
  const list = Array.from({ length: 5 }, (_, i) => address({ id: `l${i}`, domains: [`login.example${i}.com`] }));
  assert.equal(checkSites(list).sites.length, 5);
  assert.equal(fieldOf(() => checkSites([...list, address()])), 'kind');
  for (const d of ['sso.example.com', 'login.shop.example.com']) {
    assert.equal(fieldOf(() => checkSites([address(), address({ id: 'b', domains: [d] })])), 'domains');
    assert.equal(fieldOf(() => checkSites([address({ id: 'b', domains: [d] }), address()])), 'domains');
  }
  assert.equal(checkSites([address(), address({ id: 'b', domains: ['login.example.org'] })]).sites.length, 2);
});

test('login setting: modes, exact lists, no wildcards, no paths the edge answers itself', () => {
  assert.deepEqual(checkSite(app({ login: { mode: 'all' } })).login, all());
  assert.deepEqual(checkSite(app({ login: paths('/admin') })).login, paths('/admin'));
  const bad = [true, 'all', [], {}, { mode: 'off' }, { mode: 'paths' }, paths(), { mode: 'all', paths: ['/admin'] }, { mode: 'paths', paths: ['/admin'], free: ['/x'] },
    ...['/', '', 'x', '/a/*', '/*', '/a/', '//a', '/../a', '/a?b', '/a b', '/a;b', '/a"b', '/a|b', '/%61', '/__cordon-login', '/robots.txt', '/_next/static/x', 1, null].flatMap((p) => [all([p]), paths(p)]),
    all(['/a', '/a']), all(Array.from({ length: MAX_LOGIN_PATHS + 1 }, (_, i) => `/p${i}`)), paths(...Array.from({ length: MAX_LOGIN_PATHS + 1 }, (_, i) => `/p${i}`))];
  for (const login of bad) assert.equal(fieldOf(() => checkSite(app({ login }))), 'login', JSON.stringify(login));
});

test('sites.json: a login address carries a target for versions that do not know the kind, and reads back without', () => {
  const { sites } = checkSites([address(), app({ login: all(['/health2']) })]);
  const stored = storedSites(sites);
  assert.equal(stored[0].upstream, LOGIN_STORED_UPSTREAM);
  assert.equal(stored[1], sites[1]);
  assert.deepEqual(checkSites(JSON.parse(JSON.stringify(stored))).sites, sites);
  // such a version drops kind and login: what is left must be a valid site for it
  const { kind: _k, login: _l, ...old } = stored[0];
  assert.equal(checkSite(old).upstream, LOGIN_STORED_UPSTREAM);
});

test('a site that no login address covers renders byte for byte the same with login addresses present', () => {
  const other = loginAddresses([checkSite(address({ domains: ['login.example.org'] }))]);
  let n = 0;
  for (const c of F.sites.filter((x) => x.ok && x.whole === undefined)) {
    const s = { ...structuredClone(F.base), ...structuredClone(c.patch ?? {}), enabled: true, login: null };
    for (const k of c.unset ?? []) if (k !== 'enabled') delete s[k];
    const plain = renderSite(s);
    assert.equal(renderSite(s, { logins: other }), plain, c.name);
    assert.ok(!/auth_request|cordon_lg_|cordon_login\b|recursive_error_pages|Remote-User/.test(plain), c.name);
    n++;
  }
  assert.ok(n > 40, `${n} sites`);
  // a disabled login address covers nothing
  assert.equal(renderSite(app(), { logins: LOGINS.map((a) => ({ ...a, enabled: false })) }), renderSite(app()));
});

test('mode all: only the exact raw address of a free path, a webhook or the bot check needs no sign-in', () => {
  const need = needOf(render({ login: all(['/health2', '/a.b/c']), special: ['/hook/*/in', '/w/*/x/*'].map((path) => ({ path, kind: 'webhook', maxBodyMB: 1, timeoutS: 5 })), botCheck: { mode: 'all' } }));
  for (const u of ['/health2', '/health2?x=/../y', '/a.b/c', '/hook/t1/in', '/hook/K%C3%BChn/in?x', '/w/a/x/%C3%BCb', '/__cordon-check', '/__cordon-check?n=1']) assert.equal(need(u), false, u);
  for (const u of ['/', '', '?x', '/health', '/health2/', '/health2/x', '/HEALTH2', '/health2;x', '/health2%20', '/health2%3Fx', '/health2#/x', '/%68ealth2', '//health2', '/./health2', '/x/../health2',
    '/health2%2f..%2fx', '/aXb/c', '/hook/in', '/hook/a/b/in', '/hook/a%2Fb/in', '/hook/%2e%2e/in', '/hook/a;b/in', '/hook/a\\b/in', '/hook/t1/in/x', '/w/a/x/', '/w/a/x/b/c', '/w/a/x/%2e%2e', '/w/a/x/%2Fb', '/w/%61/x/b', '/__cordon-checkx', '/robots.txt', '/_next/static/x.js', '/x?/health2',
    'https://app.example.com/health2']) assert.equal(need(u), true, u);
  // a server action of Next.js runs whatever page it is sent to
  assert.equal(need('/health2', 'a'.repeat(40)), true);
  // … or, sent by a form without JavaScript, named in the body; a webhook may well be a form
  for (const t of ['multipart/form-data; boundary=x', 'Application/X-WWW-Form-Urlencoded']) { assert.equal(need('/health2', '', t), true, t); assert.equal(need('/hook/t1/in', '', t), false, t); }
  assert.equal(need('/health2', '', 'application/json'), false);
  // no header value may stand in for the address
  for (const v of [':/health2?', '/health2', ':/hook/x/in?', ':/__cordon-check?', '0:/health2?', '1:/hook/x/in?', '0', '0:', '\n0:/health2']) for (const u of ['/secret', '/', '/health2x']) {
    assert.equal(need(u, v), true, `${v} ${u}`); assert.equal(need(u, '', v), true, `type ${v} ${u}`);
  }
  // "*" is a name, not "."
  for (const u of ['/hook/./in', '/hook/../in', '/w/a/x/.', '/w/a/x/..', '/w/a/x/.?y', '/w/./x/b']) assert.equal(need(u), true, u);
  for (const u of ['/hook/.a/in', '/hook/a.b/in', '/w/a/x/...']) assert.equal(need(u), false, u);
  assert.equal(needOf(render({ login: all() }))('/__cordon-check'), true, 'no bot check, no exception');
});

test('mode paths: under a protected path in any spelling an application might take for it', () => {
  const need = needOf(render({ login: paths('/admin', '/api/v1.0/users') }));
  const open = ['/', '/x', '/x/', '/x?y=/admin', '/administrator', '/admin-help', '/admin_x', '/api/v1.0', '/api/v1x0/users', '/a%20b/c', '/%C3%BCber-uns', '/@me/a:b,c', '/v1.0/x', '/.well-known/x',
    '/_next/static/chunks/app/%5Bid%5D/(g)/%40x/page-1a.js', '/_next/data/b1/about.json', '/_next/image?url=%2F_next%2Fstatic%2Fmedia%2Fa.1b.png&w=64&q=75', '/_next/image?url=https%3A%2F%2Fcdn.example.org%2Fa.png&w=64&q=75'];
  for (const u of open) assert.equal(need(u), false, u);
  const closed = ['/admin', '/admin/', '/admin/x', '/admin?x', '/ADMIN', '/Admin/x', '/admin.json', '/admin.rsc', '/admin;x', '/admin%20', '/admin%2Fx', '/admin%00', '/admin,x', '/admin%C3%A4', '/api/v1.0/users/1',
    // other spellings
    '//admin', '/x//admin', '/./admin', '/x/../admin', '/x/..;/admin', '/x;/../admin', '/;/admin', '/%61dmin', '/adm%69n', '/x%2F..%2Fadmin', '/%2e/admin', '/.%2e/admin', '/%252e%252e/admin', '/x/%2e%2e%2fadmin',
    '\\admin', '/x\\..\\admin', '/%5Cadmin', '/x%5c..%5cadmin', '/#/../admin', '/x#/admin', '/%20admin', '/ /admin', '/x%20/admin', '/%09admin', '/%0Aadmin', '/api./v1.0/users', '/api/v1%2E0/users', '', '?x', '*',
    'https://app.example.com/admin',
    // bytes that are not UTF-8, overlong forms, characters that become ASCII letters or vanish
    '/%C1%A1dmin', '/%E0%81%A1dmin', '/%C0%AFadmin', '/%FC', '/%EF%BD%81dmin', '/adm%C4%B1n', '/admin%E2%80%8B', '/%C2%ADadmin', '/ad%E2%80%8Dmin', '/%F0%9D%90%9Admin',
    // Next.js: page data, image optimizer; front controllers
    '/_next/data/b1/admin.json', '/_next/data/b1/de/admin/x.json', '/base/_next/data/b1/admin.json', '/_next/data/b1/users.json', '/_next/image?url=%2Fadmin%2Fa.png&w=64&q=75', '/_next/image?w=64&url=/admin/a.png',
    '/_next/image?url=%2F%61dmin%2Fa.png', '/_next/image?url=%2Fx%2F..%2Fadmin', '/_next/image?url=%2Fx.png&url=%2Fadmin', '/_next/image?%75rl=%2Fadmin', '/index.php/admin', '/app.php/x'];
  for (const u of closed) assert.equal(need(u), true, u);
});

test('an expression that gives up counts as "sign-in needed": the default of the map is 1', () => {
  for (const login of [all(['/x']), paths('/admin')]) assert.match(render({ login }), /\$cordon_lg_need_main \{\n {4}default 1;/);
});

test('protected site: auth_request stands in the server block, only locations of the edge itself switch it off', () => {
  const special = [{ path: '/up', kind: 'upload', maxBodyMB: 9, timeoutS: 60 }, { path: '/dl', kind: 'download', timeoutS: 60 }, { path: '/hook', kind: 'webhook', maxBodyMB: 1, timeoutS: 5 }];
  const detect = { path: '/backup-0a1b2c3d/', names: ['root'], tripwires: [], watch: true };
  for (const patch of [{ login: all(['/x']) }, { login: paths('/admin') }]) for (const headers of [{ noindex: true }, { noindex: false }]) {
    const conf = render({ ...patch, special, headers, botCheck: { mode: 'all' } }, { detect });
    assert.equal(conf.match(/^ {4}auth_request \/__cordon-login;$/mg).length, 1);
    assert.ok(conf.indexOf('auth_request /__cordon-login;') > conf.indexOf('server {'));
    const locs = locations(conf);
    for (const [head, body] of locs) {
      const proxies = body.some((l) => l.startsWith('proxy_pass $app_up'));
      if (proxies) {
        assert.ok(!body.some((l) => l.startsWith('auth_request')), head);
        assert.ok(body.includes('proxy_set_header Cookie $cordon_lg_ck_main;'), head);
        for (const h of ['Remote-User', 'Remote-Groups', 'Remote-Name', 'Remote-Email', 'X-Forwarded-User']) assert.ok(body.includes(`proxy_set_header ${h} "";`), `${head} ${h}`);
        // error pages of its own: a refusal must lead to the same pages
        if (body.some((l) => l.startsWith('error_page'))) for (const e of ['error_page 401 = @cordon_login;', 'error_page 403 $cordon_lg_e403_main;', 'error_page 500 $cordon_lg_e500_main;']) assert.ok(body.includes(e), `${head} ${e}`);
      } else if (body.includes('internal;') || head === 'location @cordon_login {') assert.ok(body.includes('auth_request off;'), head);
    }
    assert.ok(locs.filter(([, b]) => b.some((l) => l.startsWith('proxy_pass $app_up'))).length >= 6);
    const off = locs.filter(([, b]) => b.includes('auth_request off;'));
    for (const [head, body] of off) assert.ok(!body.some((l) => l.startsWith('proxy_pass $app_up')), head);
  }
});

test('the question to the service: nothing of the request but one cookie, address and method', () => {
  const [, body] = locations(render({ login: all() })).find(([h]) => h === 'location = /__cordon-login {');
  for (const l of ['internal;', 'proxy_pass_request_headers off;', 'proxy_pass_request_body off;', 'client_max_body_size 0;', 'proxy_set_header Cookie $cordon_lg_own_main;', 'if ($cordon_lg_need_main = 0) { return 204; }']) assert.ok(body.includes(l), l);
  const conf = render({ login: all() });
  assert.ok(conf.includes(`set $cordon_login_up http://unix:${LOGIN_SOCKET}:/api/authz/auth-request;`));
  const uri = mapOf(conf, '$cordon_lg_uri_main');
  assert.equal(uri(`/${'a'.repeat(1600)}`), '/');
  assert.equal(uri('/x#y'), '/');
});

test('refusals: page views go to the login address of their own host only, other requests get 401, a silent service 503', () => {
  const logins = loginAddresses(checkSites([address(), address({ id: 'b', domains: ['login.example.org'] })]).sites);
  const conf = render({ login: all(), domains: ['app.example.com', 'app.example.org'] }, { logins });
  const go = mapOf(conf, '$cordon_lg_go_main');
  assert.equal(go('1:app.example.com:https://login.example.com/?rd=x'), 'go');
  assert.equal(go('1:app.example.org:https://login.example.org/?rd=x'), 'go');
  assert.equal(go('0:app.example.com:https://login.example.com/?rd=x'), '');
  for (const l of ['', 'https://login.example.org/', 'https://login.example.com.evil.example/', 'https://login.example.com@evil.example/', 'http://login.example.com/', '//login.example.com/', 'https://loginXexample.com/'])
    assert.equal(go(`1:app.example.com:${l}`), 'down', l);
  const nav = mapOf(conf, '$cordon_lg_nav_main');
  for (const [v, r] of [['GET:navigate:*/*', '1'], ['GET::text/html,*/*', '1'], ['GET:cors:text/html', '0'], ['POST:navigate:text/html', '0'], ['GET::*/*', '0'], ['HEAD::text/html', '0']]) assert.equal(nav(v), r, v);
  const e500 = mapOf(conf, '$cordon_lg_e500_main'), e403 = mapOf(conf, '$cordon_lg_e403_main');
  for (const c of ['502', '504', '400', '431', '500', '302', '502, 502']) assert.equal(e500(c), '/__cordon-login-down', c);
  assert.equal(e500('200'), '/__error-500.html');
  assert.equal(e403('403'), '/__error-permission.html');
  for (const c of ['', '200', '401']) assert.equal(e403(c), '/__error-403.html');
  // no login address responsible (should not happen): closed, nobody is sent anywhere
  const alone = render({ login: all() }, { logins: [] });
  assert.equal(mapOf(alone, '$cordon_lg_go_main')('1:app.example.com:https://login.example.com/'), 'down');
  assert.match(alone, /auth_request \/__cordon-login;/);
});

test('the sign-in cookie: no application gets it, the service gets nothing else', () => {
  const conf = render({});   // unprotected, but below the covered domain
  assert.ok(!conf.includes('auth_request'));
  const step = [1, 2, 3].map((i) => mapOf(conf, `$cordon_lg_c${i}_main`)), last = mapOf(conf, '$cordon_lg_ck_main');
  const strip = (v) => last(step.reduce((x, f) => f(x), v)).trim().replace(/\s+/g, ' ').replace(/;$/, '');
  for (const [v, r] of [['a=1; b=2', 'a=1; b=2'], ['cordon_login=S', ''], ['a=1; cordon_login=S', 'a=1'], ['cordon_login=S; b=2', 'b=2'], ['a=1; cordon_login=S; b=2', 'a=1; b=2'], ['a=1;cordon_login=S;b=2', 'a=1; b=2'],
    ['cordon_login=S; a=1; cordon_login="S"; b=2; cordon_login=S', 'a=1; b=2'], ['a=1 ;  cordon_login = S ;b=2', 'a=1 ; b=2'], ['CORDON_LOGIN=S; a=1', 'a=1'], ['cordon_login=; a=1', 'a=1'],
    [`${'cordon_login=S; '.repeat(5)}a=1`, ''], ['a=1, cordon_login=S', ''], ['', '']]) assert.equal(strip(v), r, v);
  const own = mapOf(render({ login: all() }), '$cordon_lg_own_main');
  assert.equal(own('a=1; cordon_login=S; b=2'), 'cordon_login=S');
  assert.equal(own('xcordon_login=S'), '');
});

test('login address: the service behind the usual checks, its endpoints for proxies closed, failed sign-ins marked', () => {
  const conf = renderSite(address(), { logins: LOGINS });
  assert.ok(conf.includes(`set $app_up http://unix:${LOGIN_SOCKET}:;`));
  assert.ok(!conf.includes('auth_request'));
  assert.match(conf, /location ~\* "\^\/api\/\(\?:authz\|verify\)\(\?:\[\/;\]\|\$\)" \{ return 404; \}/);
  assert.match(conf, /location ~\* "\^\/\(api\(;\[\^\/\]\*\)\?\/firstfactor\|/);
  assert.match(conf, /"~\^\(\?:POST\|PUT\|PATCH\|DELETE\):\(401\):\$" 1;/);
  for (const [head, body] of locations(conf)) if (body.some((l) => l.startsWith('proxy_pass $app_up'))) assert.ok(body.includes('proxy_set_header Cookie $cordon_lg_own_login;'), head);
  // the exceptions belong to this kind of site alone
  assert.ok(conf.includes('id:11062'));
  assert.ok(!render({ login: all() }).includes('id:1106'));
  assert.equal(ruleGroups(LOGIN_WAF_RULES).length, 4);
  assert.ok(probeArgs(checkSite(address())).includes(LOGIN_SOCKET));
});

test('refusals of the sign-in are logged as such and never as failed sign-in or WAF block', () => {
  const conf = render({ login: all() });
  assert.match(conf, /log_format cordon_gate_main [^;]*up="login" login=0 uar=\$cordon_uar_main bot=\$sent_http_x_cordon_check xs=\$cordon_xs_main';/);
  for (const h of ['location @cordon_login {', 'location = /__error-login.html {', 'location = /__error-permission.html {'])
    assert.ok(locations(conf).find(([x]) => x === h)[1].includes('access_log /var/log/nginx/cordon.access.log cordon_gate_main;'), h);
});

test('no parameter longer than nginx reads (4096 bytes), whatever the lists hold', () => {
  const long = (i) => `/${String(i).padStart(3, '0')}${'.a/b'.repeat(49)}`.slice(0, 200).replace(/[/.]$/, 'x');
  const list = Array.from({ length: MAX_LOGIN_PATHS }, (_, i) => long(i));
  for (const login of [all(list), paths(...list)]) {
    const conf = render({ login, special: Array.from({ length: 20 }, (_, i) => ({ path: `/h${i}${'/*'.repeat(95)}`, kind: 'webhook', maxBodyMB: 1, timeoutS: 5 })) });
    for (const m of conf.matchAll(/"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'/g)) assert.ok(Buffer.byteLength(m[0]) < 4000, `${m[0].length}: ${m[0].slice(0, 80)}`);
  }
});
