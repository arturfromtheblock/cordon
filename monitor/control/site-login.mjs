// Sign-in in front of a site: which address belongs to which login address, and the nginx lines of a protected site, of a
// site that only shares the cookie's domain, and of the login address itself. Pure (no I/O); the checks of the fields and
// the rendering are in sites.mjs, which calls this.
//
// Closed by default: `auth_request` stands in the server block, so every location that reaches the application asks. What
// needs no sign-in is decided in one place, a map over the RAW address line ($request_uri) – the same bytes the application
// gets – never over nginx' decoded path. The map's default is "sign-in needed"; an expression that fails counts as that too.
// Service stopped, socket missing, unexpected answer: an error page, never the application.
//
// Everything stands in the site file itself (no script module, no include that an older proxy stack would not have): such a
// file loads in every version, and where the sign-in service is missing the site stays closed.
import { altGroups, CORDON_LOG_FORMAT, siteLogTail } from './sites.mjs';

export const MAX_LOGIN_SITES = 5;
export const MAX_LOGIN_PATHS = 20;
export const LOGIN_COOKIE = 'cordon_login';
/** folder data/login/run of the host, mounted read-only into the nginx container */
export const LOGIN_SOCKET = '/run/cordon-login/authelia.sock';
const LOGIN_UP = `http://unix:${LOGIN_SOCKET}:`;
/** target of a login address in sites.json only: a version before v1.2.3 does not know the kind and would refuse a site
 *  without target – and with it the whole list. It forwards to a name that does not exist (maintenance page). */
export const LOGIN_STORED_UPSTREAM = 'cordon-login:9091';

// suffixes under which strangers register names: browsers accept no cookie for them (and the sign-in service refuses to
// start with one). Not the whole public suffix list, only the usual ones: "co.uk", "com.au" … and dynamic DNS names
const SHARED_2ND = new Set(['ac', 'co', 'com', 'edu', 'gob', 'gov', 'gv', 'mil', 'net', 'org']);
const SHARED = new Set(['dedyn.io', 'duckdns.org', 'dynv6.net', 'ddns.net', 'ddnss.de', 'dnshome.de', 'dyndns.org', 'freeddns.org', 'goip.de',
  'home-webserver.de', 'hopto.org', 'i234.me', 'mooo.com', 'myds.me', 'myfritz.net', 'myqnapcloud.com', 'no-ip.org', 'selfhost.eu', 'spdns.de', 'spdns.eu',
  'synology.me', 'zapto.org', 'github.io', 'pages.dev', 'workers.dev', 'or.at', 'or.jp', 'ne.jp', 'go.jp', 'or.kr']);

/** a login address covers its parent domain: login.example.com → example.com; null when that is no domain of one's own */
export function coversOf(host) {
  const parent = host.slice(host.indexOf('.') + 1);
  if (!host.includes('.') || !parent.includes('.') || SHARED.has(parent)) return null;
  const l = parent.split('.');
  return l.length === 2 && l[1].length === 2 && SHARED_2ND.has(l[0]) ? null : parent;
}
/** the domain itself or a name below it */
export const isUnder = (host, covers) => host === covers || host.endsWith(`.${covers}`);
/** login addresses of a list of checked sites */
export const loginAddresses = (sites) => sites.filter((s) => s.kind === 'login' && s.domains?.[0]).map((s) => ({ site: s.id, host: s.domains[0], covers: coversOf(s.domains[0]), enabled: s.enabled }));
/** the enabled login address responsible for a host, else null */
export const loginFor = (host, list) => list.find((a) => a.enabled && a.covers && isUnder(host, a.covers)) ?? null;

const esc = (s) => s.replace(/\./g, '\\.');

// --- which requests need the sign-in ---

// characters of an address that mean the same to nginx and to every application: letters, digits, the plain marks (also
// escaped: Next.js names files "%5Bid%5D"), a space, and well-formed UTF-8. Not in here: escaped letters, digits, ".", "-",
// "_", "~" ("%61dmin"), "%2F", "%25", "?", "#", control characters, ";" and "\" in any form.
const H = '[0-9A-Fa-f]', C = `%[89ABab]${H}`;
const CHAR = `(?:[A-Za-z0-9._~!$&'()*+,=:@\\[\\]-]|%2[01246-9A-Ca-c]|%3[AaC-Ec-e]|%40|%5[BDEbde]|%60|%7[B-Db-d]|%(?:[Cc][2-9A-Fa-f]|[Dd]${H})${C}|%[Ee]0%[AaBb]${H}${C}|%[Ee][1-9A-Fa-f](?:${C}){2}|%[Ff]0%[9ABab]${H}(?:${C}){2}|%[Ff][1-4](?:${C}){3})`;
/** segments nginx or an application may drop or shorten: empty ones, "." and "..", with a dot at the end or a space at
 *  either end */
const ODD_SEGMENT = '[^?]*/(?:(?:\\.|%20)*/|%20|[^/?]*(?:\\.|%20)(?:/|\\?|$))';
/** Unicode characters some applications turn into ASCII letters, dots or slashes (full-width letters, "ı", "ſ", the Kelvin
 *  sign …) or drop (zero width, soft hyphen) */
const LOOKALIKE = '[^?]*%(?:C2%A[0AD]|C2%BA|C4%B[01]|C5%BF|CA%B|CB%A|E1%B[4-6]|E2%80%[8A]|E2%81|E2%82%[89]|E2%8[45]|E2%9[23]|E3%80%80|EF%B[89B-D]|F0%9D)';
/** end of a protected prefix: anything but a character that makes it another word – "/admin/x", "/admin.json", "/admin;x",
 *  "/admin%20" are under "/admin", "/administrator" and "/admin-help" are not */
const END = '(?![A-Za-z0-9_~-])';

/** $cordon_lg_need_<sfx>: 1 = sign-in needed. `hooks`: patterns of the webhook paths, `bot`: the bot check is on. */
export function needMap(login, sfx, { hooks = [], bot = false, nextjs = true } = {}) {
  // open to every request, open unless the request may run a Next.js server action
  const open = [], free = login.mode === 'all' ? login.free.map(esc) : [];
  // the bot check's own address (nginx answers it itself)
  if (bot) open.push('/__cordon-check');
  // webhook paths: another service calls them, the application checks its key; "*" is one plain segment. The list of
  // characters stands once per path, "(?-1)" repeats it: nginx takes no parameter above 4096 bytes
  open.push(...hooks.map((p) => { let n = 0; return p.split('/').map((x) => (x !== '*' ? esc(x) : `(?!\\.{1,2}(?:/|\\?|$))${n++ ? '(?-1)+' : `(${CHAR})+`}`)).join('/'); }));
  // A Next.js server action runs on whatever page it is sent to, so a free path must not take one: it is named in a header, or
  // in the body of a form (2 = header, 1 = form, 0 = neither). The two maps are the only ones that look at what the client
  // sent; the key of the last one holds nothing of it in front of the address, or a header could stand in for the address.
  const L = [
    `map $http_content_type $cordon_lg_form_${sfx} {`,
    '    default 0;',
    ...(nextjs ? ['    "~*(?:multipart/form-data|x-www-form-urlencoded)" 1;'] : []),
    '}',
    `map $http_next_action $cordon_lg_act_${sfx} {`,
    '    default 2;',
    `    "" $cordon_lg_form_${sfx};`,
    '}',
    `map "${login.mode === 'all' ? `$cordon_lg_act_${sfx}` : ''}:$request_uri" $cordon_lg_need_${sfx} {`,
    '    default 1;',
    ...altGroups(open).map((g) => `    "~^[01]?:(?:${g.join('|')})(?:\\?|$)" 0;`),
    ...altGroups(free).map((g) => `    "~^0:(?:${g.join('|')})(?:\\?|$)" 0;`),
  ];
  if (login.mode === 'paths') {
    const segs = login.paths.map((p) => p.slice(1).split('/').map(esc));
    // data files of Next.js pages: /_next/data/<build>/[<language>/]<path>.json, also when the application has a base path
    // that is part of the protected path
    const data = [...new Set(segs.flatMap((s) => s.map((_, i) => s.slice(i).join('/'))))];
    const image = segs.map((s) => s.join('(?:%2F|/)'));
    L.push(
      `    "~^:${ODD_SEGMENT}" 1;`,
      `    "~*^:${LOOKALIKE}" 1;`,
      // front controllers take the rest of the path as the page: /index.php/admin
      '    "~*^:[^?]*(?:/index\\.[a-z0-9]+|\\.(?:php[0-9]?|phtml|f?cgi|pl|py|aspx?|jsp))/" 1;',
      ...altGroups(segs.map((s) => s.join('/'))).map((g) => `    "~*^:/(?:${g.join('|')})${END}" 1;`),
      ...altGroups(data).map((g) => `    "~*^:[^?]*/_next/data/[^/?]+(?:/[^/?]+)?/(?:${g.join('|')})${END}" 1;`),
      // the image optimizer of Next.js reads the file named in ?url= itself, past the proxy
      ...altGroups(image).map((g) => `    "~*^:[^?]*/_next/image/?\\?(?:.*&)?url=(?:%2F|/)(?:${g.join('|')})${END}" 1;`),
      '    "~*^:[^?]*/_next/image/?\\?url=(?:https(?::|%3A)(?:%2F|/))?(?:(?:%2F|/)(?!\\.{1,2}(?:%2F|/|&))[A-Za-z0-9._~@-]+)+(?:&(?:w|q|dpl)=[A-Za-z0-9_-]+)*$" 0;',
      '    "~*^:[^?]*/_next/image" 1;',
      `    "~^:(?:/${CHAR}*)+(?:\\?|$)" 0;`);
  }
  L.push('}');
  return L;
}

// --- cookies and headers ---

/** Headers with a user name that applications behind another sign-in proxy trust, and other names of the asked path: never
 *  from a client. Cleared behind the sign-in, on top of nginx/includes/proxy.conf. */
const REMOTE = ['Remote-User', 'Remote-Groups', 'Remote-Name', 'Remote-Email'];
const TRUSTED = ['X-Remote-User', 'X-Remote-Group', 'X-Remote-Groups', 'X-Remote-Name', 'X-Remote-Email', 'X-Forwarded-User', 'X-Forwarded-Groups',
  'X-Forwarded-Email', 'X-Forwarded-Preferred-Username', 'X-Auth-Request-User', 'X-Auth-Request-Email', 'X-Auth-Request-Groups', 'X-WebAuth-User',
  'X-Forwarded-Uri', 'X-Forwarded-Path', 'X-Forwarded-Method', 'X-Original-Uri', 'X-Original-Method', 'X-Matched-Path', 'X-Invoke-Path',
  'X-Middleware-Rewrite'];
const clear = (names) => names.map((h) => `proxy_set_header ${h} "";`);

/** $cordon_lg_ck_<sfx>: the Cookie header without the sign-in cookie. A browser sends at most two or three of that name
 *  (domains, paths); each step takes one out, and if the name is still there the whole header goes. */
function stripMaps(sfx) {
  const L = [];
  let from = '$http_cookie';
  for (let i = 1; i <= 3; i++) {
    const to = `$cordon_lg_c${i}_${sfx}`;
    L.push(
      `map ${from} ${to} {`,
      `    default ${from};`,
      `    "~*^(?:(?<cordon_ca>.*);)?\\s*${LOGIN_COOKIE}\\s*=[^;]*;?\\s*$" $cordon_ca;`,
      `    "~*^(?<cordon_cb>(?:.*;)?)\\s*${LOGIN_COOKIE}\\s*=[^;]*;\\s*(?<cordon_cc>.*)$" "$cordon_cb $cordon_cc";`,
      '}');
    from = to;
  }
  L.push(
    `map ${from} $cordon_lg_ck_${sfx} {`,
    `    default ${from};`,
    `    "~*${LOGIN_COOKIE}\\s*=" "";`,
    '}');
  return L;
}
/** $cordon_lg_own_<sfx>: only the sign-in cookie – the service gets no cookie of an application (and has no room for them) */
const ownCookie = (sfx) => [
  `map $http_cookie $cordon_lg_own_${sfx} {`,
  '    default "";',
  `    "~(?:^|;)\\s*(?<cordon_co>${LOGIN_COOKIE}=[^;]{1,512})" $cordon_co;`,
  '}',
];

// --- the nginx lines ---

const PAGE_HEADERS = ['include /etc/nginx/cordon/headers.conf;', 'add_header X-Frame-Options "DENY" always;',
  `add_header Content-Security-Policy "frame-ancestors 'none'" always;`, 'add_header Cache-Control "no-store" always;'];
const NOTHING = { http: [], server: [], proxy: [], off: [], error: [], locations: [] };

/** a site without sign-in below a covered domain: browsers send the cookie there too */
export function coveredParts(sfx) {
  return { ...NOTHING, http: stripMaps(sfx), proxy: [`proxy_set_header Cookie $cordon_lg_ck_${sfx};`, ...clear(REMOTE)] };
}

/** a protected site. `logins`: the login addresses of all sites; without a responsible one the site stays closed.
 *  http = in front of the server block, server = in it, off = for locations of the edge itself, error = the error_page lines
 *  for a refusal (again in a location with error pages of its own), proxy = in every location that proxies. */
export function protectedParts(s, sfx, { logins = [], hooks = [], bot = false } = {}) {
  const homes = s.domains.map((d) => [d, loginFor(d, logins)?.host]).filter(([, h]) => h);
  const log = `cordon_gate_${sfx}`;
  // up="login" and login=0: a refusal of the sign-in counts in no jail (neither as failed sign-in nor as WAF block)
  const gateLog = `access_log /var/log/nginx/cordon.access.log ${log};`;
  const page = (name, spare, code) => [
    `location = /${name} {`,
    '    internal;',
    '    auth_request off;',
    '    modsecurity off;',
    '    client_max_body_size 0;',
    '    root /etc/nginx/pages;',
    // own pages (PAGES_DIR) or an older stack may lack the new ones
    `    try_files /${name} /${spare} =${code};`,
    ...PAGE_HEADERS.map((l) => `    ${l}`),
    ...(code === 503 ? ['    add_header Retry-After 15 always;'] : []),
    `    ${gateLog}`,
    '}',
  ];
  return {
    http: [
      ...needMap(s.login, sfx, { hooks, bot, nextjs: s.profile === 'nextjs' }),
      ...stripMaps(sfx),
      ...ownCookie(sfx),
      // the address for the way back; a very long one does not fit into the request to the service, and one with "#" may
      // not be readable for it
      `map $request_uri $cordon_lg_uri_${sfx} {`,
      '    default /;',
      '    "~^/[^#]{0,1500}$" $request_uri;',
      '}',
      // a page view (only that is sent to the login address; everything else gets a 401)
      `map "$request_method:$http_sec_fetch_mode:$http_accept" $cordon_lg_nav_${sfx} {`,
      '    default 0;',
      '    "~^GET:navigate:" 1;',
      '    "~*^GET::.*text/html" 1;',
      '}',
      // where to: only the login address of this host, whatever the service answered
      `map "$cordon_lg_nav_${sfx}:$host:$cordon_lg_loc_${sfx}" $cordon_lg_go_${sfx} {`,
      '    default "";',
      ...homes.map(([d, h]) => `    "~^1:${esc(d)}:https://${esc(h)}/" go;`),
      '    "~^1:" down;',
      '}',
      `map $host $cordon_lg_home_${sfx} {`,
      '    default "";',
      ...homes.map(([d, h]) => `    ${d} https://${h}/;`),
      '}',
      // error pages: refused by the sign-in (signed in, but not allowed here), service without a usable answer
      `map $cordon_lg_code_${sfx} $cordon_lg_e403_${sfx} {`,
      '    default /__error-403.html;',
      '    403 /__error-permission.html;',
      '}',
      `map $cordon_lg_code_${sfx} $cordon_lg_e500_${sfx} {`,
      '    default /__cordon-login-down;',
      '    "" /__error-500.html;',
      '    200 /__error-500.html;',
      '}',
      `log_format ${log} '${CORDON_LOG_FORMAT[0]}'`,
      `                '${CORDON_LOG_FORMAT[1]}'`,
      `                '${CORDON_LOG_FORMAT[2].replace('$upstream_status', 'login')} login=0${siteLogTail(sfx)}';`,
    ],
    server: [
      `set $cordon_login_up ${LOGIN_UP}/api/authz/auth-request;`,
      'auth_request /__cordon-login;',
      `auth_request_set $cordon_lg_code_${sfx} $upstream_status;`,
      `auth_request_set $cordon_lg_loc_${sfx} $upstream_http_location;`,
      'recursive_error_pages on;',
    ],
    error: ['error_page 401 = @cordon_login;', `error_page 403 $cordon_lg_e403_${sfx};`, `error_page 500 $cordon_lg_e500_${sfx};`],
    off: ['auth_request off;'],
    proxy: [`proxy_set_header Cookie $cordon_lg_ck_${sfx};`, ...clear([...REMOTE, ...TRUSTED]), 'proxy_headers_hash_max_size 1024;'],
    locations: [
      'location = /__cordon-login {',
      '    internal;',
      '    auth_request off;',
      '    modsecurity off;',
      // nginx measures the visitor's body again here: without this every upload above the site's limit ends with 413
      '    client_max_body_size 0;',
      `    if ($cordon_lg_need_${sfx} = 0) { return 204; }`,
      '    proxy_pass $cordon_login_up;',
      '    proxy_http_version 1.1;',
      '    proxy_pass_request_headers off;',
      '    proxy_pass_request_body off;',
      '    proxy_set_header Host $host;',
      '    proxy_set_header Connection "";',
      '    proxy_set_header Content-Length "";',
      `    proxy_set_header Cookie $cordon_lg_own_${sfx};`,
      `    proxy_set_header X-Original-URL https://$host$cordon_lg_uri_${sfx};`,
      '    proxy_set_header X-Original-Method $request_method;',
      '    proxy_set_header X-Forwarded-For $remote_addr;',
      '    proxy_connect_timeout 3s;',
      '    proxy_send_timeout 5s;',
      '    proxy_read_timeout 5s;',
      '}',
      'location @cordon_login {',
      '    auth_request off;',
      '    modsecurity off;',
      '    default_type text/plain;',
      ...PAGE_HEADERS.map((l) => `    ${l}`),
      `    ${gateLog}`,
      '    error_page 503 /__error-login.html;',
      `    if ($cordon_lg_go_${sfx} = go) { return 302 $cordon_lg_loc_${sfx}; }`,
      `    if ($cordon_lg_go_${sfx} = down) { return 503; }`,
      '    return 401 "Sign-in required\\n";',
      '}',
      // from the page "no permission": sign out, then sign in as somebody else
      'location = /__cordon-signout {',
      '    auth_request off;',
      '    modsecurity off;',
      '    limit_req zone=cordon_general burst=20 nodelay;',
      `    if ($cordon_lg_home_${sfx} = "") { return 404; }`,
      `    return 302 "\${cordon_lg_home_${sfx}}logout?rd=https%3A%2F%2F$host%2F";`,
      '}',
      'location = /__cordon-login-down {',
      '    internal;',
      '    auth_request off;',
      '    modsecurity off;',
      '    client_max_body_size 0;',
      '    error_page 503 /__error-login.html;',
      '    return 503;',
      '}',
      ...page('__error-login.html', '__maintenance.html', 503),
      ...page('__error-permission.html', '__error-403.html', 403),
    ],
  };
}

/** addresses of the service that take a password or a code: request limit of the login paths, and 401 counts as a failed
 *  sign-in (Fail2Ban) */
export const LOGIN_AUTH_PATHS = ['/api/firstfactor', '/api/secondfactor/password', '/api/reset-password', '/api/change-password', '/api/user/session/elevation'];
/** a login address: the service itself behind the usual checks */
export function loginSiteParts(sfx) {
  return {
    ...NOTHING,
    http: ownCookie(sfx),
    proxy: [`proxy_set_header Cookie $cordon_lg_own_${sfx};`, ...clear(REMOTE), 'proxy_set_header X-Forwarded-URI $request_uri;', 'proxy_set_header X-Forwarded-Method "";'],
    // the answers for proxies are for this nginx alone
    locations: ['location ~* "^/api/(?:authz|verify)(?:[/;]|$)" { return 404; }'],
  };
}
export const LOGIN_APP_UP = LOGIN_UP;

/** WAF exceptions of a login address (ids 11060–11063): the methods of its API, the names of its script files, what a
 *  password holds – it is neither scored nor quoted in the log – and the address of the application a visitor came from
 *  (?rd= and Referer, sent on as targetURL or uri): that request passed the WAF of its own site, with the exceptions of that
 *  site, and the service only compares it with its domain. Everything else is checked as on any site. */
const noScore = (targets) => targets.map((t) => `ctl:ruleRemoveTargetByTag=OWASP_CRS;${t}`).join(',');
export const LOGIN_WAF_RULES = [
  'SecRule REQUEST_METHOD "@rx ^(?:PUT|DELETE)$" "id:11060,phase:1,pass,nolog,t:none,chain"',
  'SecRule REQUEST_FILENAME "@rx \\A/api/[A-Za-z0-9/_-]+\\z" "t:none,ctl:ruleRemoveById=911100"',
  'SecRule REQUEST_METHOD "@rx ^(?:GET|HEAD)$" "id:11061,phase:1,pass,nolog,t:none,chain"',
  'SecRule REQUEST_FILENAME "@rx \\A/static/[A-Za-z0-9/._-]+\\z" "t:none,ctl:ruleRemoveById=930130"',
  `SecRule REQUEST_FILENAME "@rx \\A/api/(?:firstfactor(?:/passkey)?|secondfactor/(?:password|webauthn)|reset-password|change-password|checks/safe-redirection)\\z" "id:11062,phase:1,pass,nolog,t:none,${
    noScore(['ARGS:json.password', 'ARGS:json.old_password', 'ARGS:json.new_password', 'ARGS:json.targetURL', 'ARGS:json.uri', 'REQUEST_BODY'])}"`,
  `SecAction "id:11063,phase:1,pass,nolog,t:none,${noScore(['ARGS:rd', 'REQUEST_HEADERS:Referer'])}"`,
];
