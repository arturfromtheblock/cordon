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
//  • Answers only to its own names (MONITOR_HOSTNAME, MONITOR_IP, localhost) – protects against DNS rebinding –
//    and refuses request bodies over 1 MB (the dashboard never sends more).
// ─────────────────────────────────────────────────────────────
import http from 'node:http';
import https from 'node:https';
import fs from 'node:fs';
import crypto from 'node:crypto';

const log = (...a) => console.log('[cordon-launch]', ...a);
const HOST = (process.env.MONITOR_HOSTNAME || '').trim().toLowerCase();
const CERT = process.env.MONITOR_TLS_CERT || '/cordon/certs/monitor/fullchain.pem';
const KEY = process.env.MONITOR_TLS_KEY || '/cordon/certs/monitor/privkey.pem';
const HTTP_PORT = Number(process.env.PUBLIC_HTTP_PORT || 80);
const HTTPS_PORT = Number(process.env.PUBLIC_HTTPS_PORT || 443);
const INTERNAL = 3000;
const MAX_BODY = 1024 * 1024;
const OWN_IP = (process.env.MONITOR_IP || '').trim().toLowerCase();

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
process.env.CORDON_ORIGIN = tls ? `https://${HOST}` : '';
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
  return h === '127.0.0.1' || h === 'localhost' || h === '[::1]' || (HOST && h === HOST) || (OWN_IP && h === OWN_IP);
}
function refuse(res, code, text) {
  res.writeHead(code, { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store', connection: 'close' });
  res.end(text);
}

function proxy(req, res, proto) {
  if (!hostAllowed(req)) return refuse(res, 421, 'Unknown host name.');
  const declared = Number(req.headers['content-length'] || 0);
  if (declared > MAX_BODY) { req.resume(); return refuse(res, 413, 'Request too large.'); }
  const headers = {};
  for (const [k, v] of Object.entries(req.headers)) {
    const key = k.toLowerCase();
    if (HOP.has(key) || key.startsWith('x-forwarded-') || key.startsWith('x-cordon-') || key === 'forwarded' || key === 'x-real-ip') continue;
    headers[k] = v;
  }
  headers['x-cordon-client-ip'] = clientIp(req);
  headers['x-forwarded-proto'] = proto;
  const up = http.request({ host: '127.0.0.1', port: INTERNAL, method: req.method, path: req.url, headers }, (r) => {
    const out = { ...r.headers };
    for (const h of HOP) delete out[h];
    if (proto === 'https') out['strict-transport-security'] = 'max-age=31536000';
    res.writeHead(r.statusCode || 502, out);
    r.pipe(res);
  });
  up.on('error', () => { if (!res.headersSent) { res.writeHead(502, { 'content-type': 'text/plain' }); } res.end('Cordon is starting – please reload in a moment.'); });
  // count streamed (chunked) bodies as well
  let seen = 0;
  req.on('data', (c) => {
    seen += c.length;
    if (seen > MAX_BODY) { up.destroy(); if (!res.headersSent) refuse(res, 413, 'Request too large.'); req.destroy(); }
  });
  req.pipe(up);
}

const plain = http.createServer((req, res) => {
  if (tls && !isLocal(req.socket.remoteAddress)) {
    // fixed target (never the Host header – no open redirect)
    const path = (req.url || '/').startsWith('/') ? req.url : '/';
    res.writeHead(301, { Location: `https://${HOST}${HTTPS_PORT === 443 ? '' : `:${HTTPS_PORT}`}${path}`, 'Cache-Control': 'no-store' });
    return res.end();
  }
  proxy(req, res, 'http');
});
plain.headersTimeout = 20000; plain.requestTimeout = 120000;
plain.listen(HTTP_PORT, '0.0.0.0', () => log(`http on :${HTTP_PORT}${tls ? ` (redirects to https://${HOST})` : ''}`));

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
