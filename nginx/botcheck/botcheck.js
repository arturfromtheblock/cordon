// Bot check of the edge (njs). A visitor who has to be checked gets a small page; its script solves a proof-of-work
// task, posts the solution to /__cordon-check and receives a signed cookie. Nothing leaves the edge and nothing is stored:
// task and cookie are message authentication codes over values the edge can recompute.
//
//   task    ts.sig          sig = HMAC(key, "ch" site ip ts)                valid CHALLENGE_S seconds
//   work    a number n      SHA-256("ts.sig.n") starts with BITS zero bits
//   cookie  exp.mac         mac = HMAC(key, "ok" site ip user-agent exp)    bound to address, browser and site
//
// The key is control/botcheck.key (64 hex characters, written by the control agent). Without a readable key the check
// is off: sites are served as before (see decide()).
//
// Settings come from the site's server block as nginx variables: $cordon_bot_site, $cordon_bot_mode (suspicious | all),
// $cordon_bot_ttl (seconds), $cordon_bot_uar (2 = a user-agent rule asks for the check), $cordon_bot_skip (1 = path without
// check). The pure helpers are also tested in Node (monitor/control/test/botcheck.test.mjs).
import fs from 'fs';
import cr from 'crypto';

const KEY_FILE = '/etc/nginx/control/botcheck.key';
const COOKIE = '__Host-cordon_ok';
const HEADER = 'X-Cordon-Check';
const BITS = 18;            // 2^18 hashes on average – about a second in a desktop browser, a few on a phone
const CHALLENGE_S = 120;
const TTL_MIN = 3600, TTL_MAX = 604800;

function readKey() {
    try {
        const k = fs.readFileSync(KEY_FILE, 'utf8').trim();
        return /^[0-9a-f]{64}$/.test(k) ? k : null;
    } catch (e) {
        // no key yet (first start) is the quiet case; anything else leaves sites unchecked and has to show in the log
        if (e && e.code !== 'ENOENT' && typeof ngx !== 'undefined') ngx.log(ngx.ERR, `edge bot check: key not readable (${e.code || e.message}) – requests are served without the check`);
        return null;
    }
}
const mac = (key, parts) => cr.createHmac('sha256', key).update(parts.join('\n')).digest('hex');
const now = () => Math.floor(Date.now() / 1000);

/** compares two strings without stopping at the first difference */
function same(a, b) {
    if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
    let d = 0;
    for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
    return d === 0;
}

/** number of zero bits a hex string starts with */
function zeroBits(hex) {
    let n = 0;
    for (let i = 0; i < hex.length; i++) {
        const v = parseInt(hex[i], 16);
        if (v === 0) { n += 4; continue; }
        return n + (v < 2 ? 3 : v < 4 ? 2 : v < 8 ? 1 : 0);
    }
    return n;
}
const workOk = (ts, sig, n) => zeroBits(cr.createHash('sha256').update(`${ts}.${sig}.${n}`).digest('hex')) >= BITS;

const BROWSER_RE = /^Mozilla\/5\.0 \(.*(?:AppleWebKit\/|Gecko\/)/;
const AUTOMATION_RE = /HeadlessChrome|PhantomJS|Selenium|WebDriver|Playwright|Puppeteer|Cypress|Electron|SlimerJS|HtmlUnit/i;
/** a request that does not look like a person's browser: a user-agent rule says so, the User-Agent is not a browser's
 *  or names an automation tool, or headers every browser sends are missing */
function suspicious(ua, acceptLanguage, acceptEncoding, uar) {
    if (uar === '2') return true;
    if (!ua || !BROWSER_RE.test(ua) || AUTOMATION_RE.test(ua)) return true;
    return !acceptLanguage || !acceptEncoding;
}

function cookieValue(header) {
    if (!header) return null;
    const m = /(?:^|;\s*)__Host-cordon_ok=(\d{10})\.([0-9a-f]{64})(?:;|$)/.exec(header);
    return m ? { exp: m[1], mac: m[2] } : null;
}
function cookieOk(key, site, ip, ua, header, t) {
    const c = cookieValue(header);
    if (!c || +c.exp <= t || +c.exp > t + TTL_MAX) return false;
    return same(c.mac, mac(key, ['ok', site, ip, ua, c.exp]));
}

// Attack and probe paths: every site answers them with 444 (includes/block-probes.conf) and Fail2Ban bans addresses that
// keep asking. They are not checked here, so a scanner without cookie still meets that answer instead of a 403 nobody
// counts. Keep in step with block-probes.conf (monitor/control/test/botcheck.test.mjs compares the two).
const PROBE_RES = [
    /\.(php[0-9]?|phtml|asp|aspx|jsp|cgi|pl|bak|old|orig|sql|tar|tgz|rar|7z|swp|ini|env)$/i,
    /\/(\.git|\.svn|\.hg|\.env|\.aws|\.ssh|\.docker|\.vscode|\.idea|\.DS_Store)/i,
    /^\/(wp-admin|wp-login|wp-content|wp-includes|xmlrpc|wordpress|phpmyadmin|pma|myadmin|adminer|cgi-bin|vendor\/|boaform|actuator|server-status|owa\/|ecp\/|autodiscover|hnap1|solr|manager\/html)/i,
];
const probe = (uri) => PROBE_RES.some((re) => re.test(uri));

// Site icons and web app manifests: browsers fetch them in a context of their own – Safari through
// com.apple.WebKit.Networking (macOS) or NetworkingExtension (iOS), without the site's cookies and with another
// User-Agent – so they could never pass the check. They are public by nature and never checked; only GET and HEAD, only
// these names at the root ($uri: decoded and normalised by nginx, without query string). Everything else of the edge
// (WAF, bans, country filter, limits, modes, LAN only) applies to them as to any request.
const ICON_RE = /^\/(?:favicon\.(?:ico|svg|png)|(?:apple-)?icon\d?\.(?:svg|png)|apple-touch-icon(?:-\d{2,3}x\d{2,3})?(?:-precomposed)?\.png|(?:manifest|site)\.webmanifest)$/;
const icon = (method, uri) => (method === 'GET' || method === 'HEAD') && ICON_RE.test(uri);

const SITE_RE = /^[a-z][a-z0-9-]{0,30}$/;
const ctx = (r) => ({ site: r.variables.cordon_bot_site || '', ip: r.remoteAddress, ua: r.headersIn['User-Agent'] || '' });

/** js_set $cordon_bot_act: "" = serve, c = check page, d = refuse without page */
function decide(r) {
    const v = r.variables;
    const mode = v.cordon_bot_mode;
    if (mode !== 'suspicious' && mode !== 'all') return '';
    if (r.internal) return '';
    // own networks and allowlisted addresses are never checked
    if (v.cordon_internal === '1' || v.cordon_allow) return '';
    if (v.cordon_bot_skip === '1' || r.uri === '/__cordon-check') return '';
    if (probe(r.uri)) return '';
    if (icon(r.method, r.uri)) return '';
    const c = ctx(r);
    if (!SITE_RE.test(c.site)) return '';
    const h = r.headersIn;
    if (mode === 'suspicious' && !suspicious(c.ua, h['Accept-Language'], h['Accept-Encoding'], v.cordon_bot_uar)) return '';
    const key = readKey();
    if (!key) return '';
    if (cookieOk(key, c.site, c.ip, c.ua, h.Cookie, now())) return '';
    // only a page view can show the check; scripts, images and API calls are refused until the page has passed it
    return r.method === 'GET' && /text\/html/i.test(h.Accept || '') ? 'c' : 'd';
}

function deny(r) {
    r.headersOut[HEADER] = 'd';
    r.headersOut['Content-Type'] = 'text/plain; charset=utf-8';
    r.return(403, 'Browser check required\n');
}

function page(r) {
    const key = readKey();
    const c = ctx(r);
    if (!key || !SITE_RE.test(c.site)) return deny(r);
    const ts = String(now());
    const sig = mac(key, ['ch', c.site, c.ip, ts]);
    r.headersOut[HEADER] = 'c';
    r.headersOut['Content-Type'] = 'text/html; charset=utf-8';
    r.return(403, PAGE.replace('__TS__', ts).replace('__SIG__', sig).replace('__BITS__', String(BITS)));
}

function verify(r) {
    r.headersOut['Content-Type'] = 'text/plain; charset=utf-8';
    if (r.method !== 'POST') { r.headersOut.Allow = 'POST'; return r.return(405, 'POST only\n'); }
    const key = readKey();
    const c = ctx(r);
    const a = r.args;
    const ts = a.ts, sig = a.sig, n = a.n;
    const fail = (mark, text) => { r.headersOut[HEADER] = mark; r.return(403, text); };
    if (!key || !SITE_RE.test(c.site)) return fail('d', 'Not available\n');
    if (typeof ts !== 'string' || typeof sig !== 'string' || typeof n !== 'string'
        || !/^\d{10}$/.test(ts) || !/^[0-9a-f]{64}$/.test(sig) || !/^\d{1,12}$/.test(n)) return fail('f', 'Invalid\n');
    if (!same(sig, mac(key, ['ch', c.site, c.ip, ts]))) return fail('f', 'Invalid\n');
    const t = now();
    // a task that ran out (tab left open) is not an attack: the page fetches a new one
    if (+ts > t + 5 || t - +ts > CHALLENGE_S) return fail('c', 'Expired\n');
    if (!workOk(ts, sig, n)) return fail('f', 'Invalid\n');
    let ttl = parseInt(r.variables.cordon_bot_ttl, 10);
    if (!(ttl >= TTL_MIN && ttl <= TTL_MAX)) ttl = 86400;
    const exp = String(t + ttl);
    r.headersOut['Set-Cookie'] = `${COOKIE}=${exp}.${mac(key, ['ok', c.site, c.ip, c.ua, exp])}; Path=/; Max-Age=${ttl}; Secure; HttpOnly; SameSite=Lax`;
    r.headersOut[HEADER] = 'p';
    r.return(204);
}

// The check page: same look as the edge's error pages (nginx/pages). The script is self-contained (its own SHA-256, so
// it does not depend on browser features) and works in slices to keep the page responsive.
const PAGE = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>Checking your browser</title>
<style>
  :root { color-scheme: light dark; }
  body { margin: 0; min-height: 100vh; display: grid; place-items: center; font: 15px/1.55 -apple-system, "IBM Plex Sans", system-ui, sans-serif; background: #f6f6f9; color: #17171c; }
  .card { box-sizing: border-box; width: calc(100% - 32px); max-width: 28rem; padding: 1.6rem; border-radius: 16px; background: #fff; border: 1px solid #e8e8ef; box-shadow: 0 1px 3px rgba(0,0,0,.06); }
  .head { display: flex; align-items: center; gap: 12px; }
  .head svg { width: 44px; height: 44px; flex-shrink: 0; }
  h1 { font-size: 18px; line-height: 1.25; margin: 0; }
  .sub { margin: 2px 0 0; font-size: 13px; color: #5c5c6b; }
  .msg { margin: 1rem 0 0; color: #3d3d4a; }
  .bar { margin-top: 1.2rem; height: 4px; border-radius: 2px; background: #e8e8ef; overflow: hidden; }
  .bar i { display: block; width: 40%; height: 100%; border-radius: 2px; background: #3F4A5A; animation: run 1.1s ease-in-out infinite alternate; }
  .done .bar { display: none; }
  @keyframes run { from { transform: translateX(-20%); } to { transform: translateX(170%); } }
  @media (prefers-reduced-motion: reduce) { .bar i { animation: none; width: 100%; } }
  @media (prefers-color-scheme: dark) {
    body { background: #111114; color: #ececf1; }
    .card { background: #1b1b20; border-color: #2a2a31; }
    .sub { color: #a8a8b6; } .msg { color: #c9c9d4; }
    .bar { background: #2a2a31; } .bar i { background: #a8b4c6; }
  }
</style>
</head>
<body>
  <main class="card" id="card">
    <div class="head">
      <svg viewBox="0 0 64 64" aria-hidden="true"><rect width="64" height="64" rx="16" fill="#3F4A5A"/><path d="M32 14l14 5v10c0 8-5.8 14.6-14 16-8.2-1.4-14-8-14-16V19z" fill="none" stroke="#fff" stroke-width="3.2" stroke-linejoin="round"/></svg>
      <div><h1>Checking your browser</h1><p class="sub">This takes a moment</p></div>
    </div>
    <p class="msg" id="msg" role="status">The page opens by itself once the check is done.</p>
    <noscript><p class="msg">This check needs JavaScript. Please switch it on and load the page again.</p></noscript>
    <div class="bar" aria-hidden="true"><i></i></div>
  </main>
<script>
(function () {
  var TS = '__TS__', SIG = '__SIG__', BITS = __BITS__;
  var K = [], H0 = [], i, c, p = 2, f;
  function frac(x) { return ((x - Math.floor(x)) * 4294967296) | 0; }
  while (K.length < 64) { f = true; for (i = 2; i * i <= p; i++) if (p % i === 0) { f = false; break; } if (f) { if (H0.length < 8) H0.push(frac(Math.pow(p, 1 / 2))); K.push(frac(Math.pow(p, 1 / 3))); } p++; }
  var W = new Int32Array(64);
  // SHA-256 of an ASCII string of at most 119 characters; returns the first 32 bits
  function head(s) {
    var len = s.length, blocks = len + 9 > 64 ? 2 : 1, m = new Uint8Array(blocks * 64), h = H0.slice(), b, t, a, e, T1, T2;
    for (t = 0; t < len; t++) m[t] = s.charCodeAt(t);
    m[len] = 128; m[blocks * 64 - 2] = (len * 8) >>> 8; m[blocks * 64 - 1] = (len * 8) & 255;
    for (b = 0; b < blocks; b++) {
      for (t = 0; t < 16; t++) W[t] = (m[b * 64 + t * 4] << 24) | (m[b * 64 + t * 4 + 1] << 16) | (m[b * 64 + t * 4 + 2] << 8) | m[b * 64 + t * 4 + 3];
      for (t = 16; t < 64; t++) { a = W[t - 15]; e = W[t - 2]; W[t] = (W[t - 16] + ((a >>> 7 | a << 25) ^ (a >>> 18 | a << 14) ^ (a >>> 3)) + W[t - 7] + ((e >>> 17 | e << 15) ^ (e >>> 19 | e << 13) ^ (e >>> 10))) | 0; }
      var s0 = h[0], s1 = h[1], s2 = h[2], s3 = h[3], s4 = h[4], s5 = h[5], s6 = h[6], s7 = h[7];
      for (t = 0; t < 64; t++) {
        T1 = (s7 + ((s4 >>> 6 | s4 << 26) ^ (s4 >>> 11 | s4 << 21) ^ (s4 >>> 25 | s4 << 7)) + ((s4 & s5) ^ (~s4 & s6)) + K[t] + W[t]) | 0;
        T2 = (((s0 >>> 2 | s0 << 30) ^ (s0 >>> 13 | s0 << 19) ^ (s0 >>> 22 | s0 << 10)) + ((s0 & s1) ^ (s0 & s2) ^ (s1 & s2))) | 0;
        s7 = s6; s6 = s5; s5 = s4; s4 = (s3 + T1) | 0; s3 = s2; s2 = s1; s1 = s0; s0 = (T1 + T2) | 0;
      }
      h[0] = (h[0] + s0) | 0; h[1] = (h[1] + s1) | 0; h[2] = (h[2] + s2) | 0; h[3] = (h[3] + s3) | 0;
      h[4] = (h[4] + s4) | 0; h[5] = (h[5] + s5) | 0; h[6] = (h[6] + s6) | 0; h[7] = (h[7] + s7) | 0;
    }
    return h[0] >>> 0;
  }
  var msg = document.getElementById('msg'), card = document.getElementById('card');
  function stop(text) { msg.textContent = text; card.className = 'card done'; }
  // a browser that does not keep the cookie would load this page for ever: give up after three rounds in a minute
  var tries = 0;
  try {
    var st = JSON.parse(sessionStorage.getItem('cordon-check') || '[]'), t0 = Date.now();
    st = st.filter(function (x) { return t0 - x < 60000; }); tries = st.length; st.push(t0);
    sessionStorage.setItem('cordon-check', JSON.stringify(st));
  } catch (e) { /* no storage: the check still works */ }
  if (tries >= 3) return stop('The check could not be completed. Cookies must be allowed for this site. Please load the page again.');
  var prefix = TS + '.' + SIG + '.', n = 0, limit = Math.pow(2, 32 - BITS);
  function send() {
    var x = new XMLHttpRequest();
    x.open('POST', '/__cordon-check?ts=' + TS + '&sig=' + SIG + '&n=' + n, true);
    x.onload = function () {
      if (x.status === 204 || x.responseText.indexOf('Expired') === 0) location.reload();
      else stop('The check failed. Please load the page again.');
    };
    x.onerror = function () { stop('The check could not be sent. Please load the page again.'); };
    x.send();
  }
  function work() {
    var end = Date.now() + 40;
    while (Date.now() < end) {
      for (var j = 0; j < 500; j++, n++) if (head(prefix + n) < limit) return send();
    }
    setTimeout(work, 0);
  }
  work();
})();
</script>
</body>
</html>
`;

export default { decide, page, verify, deny, probe, PROBE_RES, icon, suspicious, zeroBits, same, cookieValue, cookieOk, workOk, mac };
