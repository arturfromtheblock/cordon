// ─────────────────────────────────────────────────────────────
// Cordon – front door in front of the Next.js server.
//
//  • Next.js itself only listens on 127.0.0.1:3000 inside the container.
//  • HTTPS on 443 as soon as MONITOR_HOSTNAME is set and a matching certificate is readable
//    (default: /cordon/certs/monitor/fullchain.pem + privkey.pem, created by ../cert.sh --monitor).
//    Port 80 then only redirects to https://MONITOR_HOSTNAME (health checks from inside the container excepted).
//  • Without a certificate: plain HTTP on port 80, exactly as before.
//  • Passes the real client address to the app (x-cordon-client-ip); headers of that name from outside are dropped.
//  • Checks the certificate files every 10 minutes and loads a renewed certificate without a restart.
//  • On a rented server (NET_MODE=hosted) Docker publishes both ports under other numbers on 127.0.0.1 or an address in a VPN
//    (MONITOR_BIND, MONITOR_PORT, MONITOR_HTTPS_PORT); redirects name the published one.
//  • The dashboard's own domain (Settings › Access, off as installed): nginx reaches it through a unix socket in a folder only
//    nginx and this container have. No port and no network is shared. front-gate.mjs decides what gets through.
//  • Answers only to its own names (MONITOR_HOSTNAME, MONITOR_IP, MONITOR_BIND, localhost) – protects against DNS rebinding –
//    and refuses request bodies over 1 MB (the dashboard never sends more).
// ─────────────────────────────────────────────────────────────
import http from 'node:http';
import https from 'node:https';
import fs from 'node:fs';
import crypto from 'node:crypto';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { domainReader, frameworkHeader, OPEN_BODY, openPath, signedIn } from './front-gate.mjs';

const log = (...a) => console.log('[cordon-launch]', ...a);
const HOST = (process.env.MONITOR_HOSTNAME || '').trim().toLowerCase();
const CERT = process.env.MONITOR_TLS_CERT || '/cordon/certs/monitor/fullchain.pem';
const KEY = process.env.MONITOR_TLS_KEY || '/cordon/certs/monitor/privkey.pem';
const HTTP_PORT = Number(process.env.PUBLIC_HTTP_PORT || 80);
const HTTPS_PORT = Number(process.env.PUBLIC_HTTPS_PORT || 443);
const INTERNAL = Number(process.env.INTERNAL_PORT || 3000);
const MAX_BODY = 1024 * 1024;
const OWN_IP = (process.env.MONITOR_IP || '').trim().toLowerCase();
const HOSTED = process.env.NET_MODE === 'hosted';
const BIND = HOSTED ? (process.env.MONITOR_BIND || '').trim() : '';
// the HTTPS port as a browser sees it
const OUTER_PORT = HOSTED ? Number(process.env.MONITOR_HTTPS_PORT) || 8443 : HTTPS_PORT;
const OWN_URL = `https://${HOST}${OUTER_PORT === 443 ? '' : `:${OUTER_PORT}`}`;

function loadTls() {
  if (!HOST) return { tls: null, why: 'MONITOR_HOSTNAME not set – HTTP only' };
  if (!/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/.test(HOST)) return { tls: null, why: `MONITOR_HOSTNAME "${HOST}" is not a host name – HTTP only` };
  let cert, key;
  try { cert = fs.readFileSync(CERT); key = fs.readFileSync(KEY); } catch { return { tls: null, why: `no certificate at ${CERT} – HTTP only (create it with: sudo ./cert.sh --monitor)` }; }
  try {
    const x = new crypto.X509Certificate(cert);
    if (!x.checkHost(HOST)) return { tls: null, why: `certificate does not cover ${HOST} – HTTP only` };
    if (Date.parse(x.validTo) < Date.now()) return { tls: null, why: 'certificate expired – HTTP only' };
    if (!x.checkPrivateKey(crypto.createPrivateKey(key))) return { tls: null, why: 'certificate and key do not belong together – HTTP only' };
  } catch (e) { return { tls: null, why: `certificate unreadable (${e.message}) – HTTP only` }; }
  return { tls: { cert, key }, why: null };
}
const stamp = () => { try { const a = fs.statSync(CERT), b = fs.statSync(KEY); return `${a.mtimeMs}:${a.size}:${b.mtimeMs}:${b.size}`; } catch { return ''; } };

const { tls, why } = loadTls();
if (why) log(why);
process.env.CORDON_TLS = tls ? '1' : '0';
process.env.CORDON_ORIGIN = tls ? (HOSTED ? OWN_URL : `https://${HOST}`) : '';
if (tls) process.env.COOKIE_SECURE = '1';

// start Next.js on the internal port
process.env.PORT = String(INTERNAL);
process.env.HOSTNAME = '127.0.0.1';
await import('./server.js');

const isLocal = (a) => a === '127.0.0.1' || a === '::1' || a === '::ffff:127.0.0.1';
const clientIp = (req) => (req.socket.remoteAddress || '').replace(/^::ffff:/, '');
const HOP = new Set(['connection', 'keep-alive', 'proxy-connection', 'transfer-encoding', 'upgrade', 'te', 'trailer']);

// Host header without port; IPv6 literals in brackets
const hostOf = (h) => { const s = String(h || '').toLowerCase(); return s.startsWith('[') ? s.slice(0, s.indexOf(']') + 1) : s.replace(/:\d+$/, ''); };
function hostAllowed(req) {
  if (!OWN_IP && !HOST) return true; // not configured (development) – nothing to compare with
  const h = hostOf(req.headers.host);
  return h === '127.0.0.1' || h === 'localhost' || h === '[::1]' || (HOST && h === HOST) || (OWN_IP && h === OWN_IP) || (BIND && h === BIND);
}
function refuse(res, code, text) {
  res.writeHead(code, { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store', connection: 'close' });
  res.end(text);
}

/** via: the dashboard's own domain when the request came through nginx (then the caller has checked the host name), else null.
 *  open: no session yet */
function proxy(req, res, proto, via = null, open = false) {
  if (!via && !hostAllowed(req)) return refuse(res, 421, 'Unknown host name.');
  const maxBody = open ? OPEN_BODY : MAX_BODY;
  const declared = Number(req.headers['content-length'] || 0);
  if (declared > maxBody) { req.resume(); return refuse(res, 413, 'Request too large.'); }
  const headers = {};
  for (const [k, v] of Object.entries(req.headers)) {
    const key = k.toLowerCase();
    if (HOP.has(key) || key.startsWith('x-forwarded-') || key.startsWith('x-cordon-') || key === 'forwarded' || key === 'x-real-ip' || (open && frameworkHeader(key))) continue;
    headers[k] = v;
  }
  // nginx overwrites X-Real-IP with the address it sees
  headers['x-cordon-client-ip'] = via ? String(req.headers['x-real-ip'] ?? '') : clientIp(req);
  if (via) headers['x-cordon-via'] = via;
  headers['x-forwarded-proto'] = proto;
  // a body whose length was not declared stays a body: without the framing its bytes would follow as the next request
  if (req.headers['transfer-encoding'] !== undefined) { delete headers['content-length']; headers['transfer-encoding'] = 'chunked'; }
  const up = http.request({ host: '127.0.0.1', port: INTERNAL, method: req.method, path: req.url, headers }, (r) => {
    const out = { ...r.headers };
    for (const h of HOP) delete out[h];
    if (proto === 'https' && !via) out['strict-transport-security'] = 'max-age=31536000';
    res.writeHead(r.statusCode || 502, out);
    r.pipe(res);
  });
  up.on('error', () => { if (!res.headersSent) { res.writeHead(502, { 'content-type': 'text/plain' }); } res.end('Cordon is starting – please reload in a moment.'); });
  // count streamed (chunked) bodies as well
  let seen = 0;
  req.on('data', (c) => {
    seen += c.length;
    if (seen > maxBody) { up.destroy(); if (!res.headersSent) refuse(res, 413, 'Request too large.'); req.destroy(); }
  });
  req.pipe(up);
}

const plain = http.createServer((req, res) => {
  if (tls && !isLocal(req.socket.remoteAddress)) {
    // fixed target (never the Host header – no open redirect)
    const path = (req.url || '/').startsWith('/') ? req.url : '/';
    res.writeHead(301, { Location: `${OWN_URL}${path}`, 'Cache-Control': 'no-store' });
    return res.end();
  }
  proxy(req, res, 'http');
});
plain.headersTimeout = 20000; plain.requestTimeout = 120000;
plain.listen(HTTP_PORT, '0.0.0.0', () => log(`http on :${HTTP_PORT}${tls ? ` (redirects to ${OWN_URL})` : ''}`));

if (tls) {
  const secure = https.createServer({ ...tls, minVersion: 'TLSv1.2' }, (req, res) => proxy(req, res, 'https'));
  secure.headersTimeout = 20000; secure.requestTimeout = 120000;
  secure.listen(HTTPS_PORT, '0.0.0.0', () => log(`https on :${HTTPS_PORT} for ${HOST}`));
  let last = stamp();
  setInterval(() => {
    const now = stamp();
    if (now === last) return;
    last = now;
    const r = loadTls();
    if (r.tls) { secure.setSecureContext({ ...r.tls, minVersion: 'TLSv1.2' }); log('renewed certificate loaded'); }
    else log(`certificate changed but not usable (${r.why}) – keeping the previous one`);
  }, 600000).unref();
}

// ── The dashboard's own domain ──
const SOCKET = process.env.DASHBOARD_SOCKET || '/run/cordon-dashboard/dashboard.sock';
if (fs.existsSync(path.dirname(SOCKET))) {
  const domain = domainReader(path.join(process.env.CORDON_CONTROL || '/cordon/control', 'sites.json'));
  let db = null; // read only, opened with the first request that brings a session
  const session = (req, name) => {
    try { db ??= new DatabaseSync(path.join(process.env.DATA_DIR || '/data', 'monitor.db'), { readOnly: true }); } catch { return false; }
    return signedIn(db, req.headers.cookie, name);
  };
  const door = http.createServer((req, res) => {
    const name = domain();
    if (!name || hostOf(req.headers.host) !== name) return refuse(res, 421, 'Unknown host name.');
    if (session(req, name)) return proxy(req, res, 'https', name);
    const what = openPath(req.method, req.url);
    if (what === 'pass') return proxy(req, res, 'https', name, true);
    req.resume();
    if (what === 'login') { res.writeHead(302, { location: '/login', 'cache-control': 'no-store' }); return res.end(); }
    res.writeHead(401, { 'content-type': 'application/json', 'cache-control': 'no-store' });
    res.end('{"error":"Sign in first"}');
  });
  door.headersTimeout = 20000; door.requestTimeout = 120000;
  door.on('error', (e) => log(`socket for the dashboard's own domain not available (${e.code}) – every other way in works`));
  try { fs.rmSync(SOCKET, { force: true }); } catch { /* listen reports it */ }
  // the group (nginx) comes from the folder, set by setup.sh
  door.listen(SOCKET, () => { try { fs.chmodSync(SOCKET, 0o660); log('socket for nginx ready'); } catch (e) { log(`socket: mode not set (${e.code})`); } });
}
