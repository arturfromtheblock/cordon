// Download of one threat list (lib/threat.ts). Pure apart from the default DNS lookup, os.networkInterfaces() and the
// network; all three are injectable for tests.
//  - every hop: the host name is resolved once here, every answer must be public (RESERVED, plus the container's own
//    networks and addresses as for notifications), and the connection is pinned to that checked address (node:https
//    with a fixed `lookup`) while the URL keeps the host name for SNI, certificate check and Host header. A DNS rebind
//    between check and connect therefore cannot send the request into the own network.
//  - a connect error (refused, unreachable, timed out) moves on to the next checked address (at most 4); a TLS or
//    certificate error or any HTTP answer does not, and no address is ever used that was not checked;
//  - redirects are followed by hand (at most 5), each target goes through checkUrl and the same pinned connect;
//  - at most MAX_BYTES are read, the whole download ends after the caller's signal.
import https from 'node:https';
import net from 'node:net';
import type { IncomingMessage } from 'node:http';
import { parseNet, RESERVED, overlaps } from './cidr.ts';
import { KeyedError } from './messages.ts';
import { addressBlocked, blockedNetworks, dnsLookup, hostOf, type Lookup } from './notify/dest.ts';

export const MAX_BYTES = 25 * 1024 * 1024;   // per download
const MAX_HOPS = 5;
/** checked addresses tried per hop when connecting fails */
export const MAX_ADDRESSES = 4;
/** errors of the connect itself: the next checked address is tried. TLS/certificate errors and HTTP answers are not. */
const CONNECT_ERRORS = new Set(['ECONNREFUSED', 'EHOSTUNREACH', 'ENETUNREACH', 'ETIMEDOUT', 'EADDRNOTAVAIL']);

export function checkUrl(raw: string): URL {
  let u: URL;
  try { u = new URL(raw.trim()); } catch { throw new KeyedError('err.threat.url'); }
  if (u.protocol !== 'https:') throw new KeyedError('err.threat.https');
  if (u.username || u.password) throw new KeyedError('err.threat.credentials');
  const host = u.hostname.replace(/^\[|\]$/g, '').toLowerCase();
  if (host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.local') || host.endsWith('.internal') || !host.includes('.') && !net.isIP(host)) {
    throw new KeyedError('err.threat.internal');
  }
  if (net.isIP(host)) {
    const n = parseNet(host);
    if (!n || RESERVED.some((r) => overlaps(r, n))) throw new KeyedError('err.threat.private');
  }
  if (u.href.length > 500) throw new KeyedError('err.threat.urlLong');
  return u;
}

/** answer of one GET: status, the headers the updater needs, and the body (read on demand, capped) */
export interface ListResponse {
  status: number;
  header(name: string): string | null;
  /** the body as UTF-8, at most MAX_BYTES; throws when larger */
  text(): Promise<string>;
  /** drop the body without reading it */
  discard(): void;
}
export type GetRequest = (req: { url: URL; address: string; headers: Record<string, string>; signal: AbortSignal;
  /** sent as POST when set (lib/vulns-osv.ts) */
  body?: string; /** instead of MAX_BYTES */ maxBytes?: number }) => Promise<ListResponse>;

export interface DownloadDeps {
  lookup?: Lookup;
  internalCidrs?: string[];
  get?: GetRequest;
}

const tooLarge = (max: number) => new Error(`List larger than ${max / 1048576} MB`);

/** `lookup` option for https.request that only ever answers with the already checked address */
function pinned(address: string) {
  const family = net.isIPv6(address) ? 6 : 4;
  return (_host: string, options: unknown, cb: (...a: unknown[]) => void) => {
    if ((options as { all?: boolean } | null)?.all) cb(null, [{ address, family }]);
    else cb(null, address, family);
  };
}

function readCapped(res: IncomingMessage, signal: AbortSignal, max = MAX_BYTES): Promise<string> {
  return new Promise((resolve, reject) => {
    const len = Number(res.headers['content-length'] || 0);
    if (len > max) { res.destroy(); reject(tooLarge(max)); return; }
    const chunks: Buffer[] = [];
    let size = 0;
    res.on('data', (c: Buffer) => {
      size += c.length;
      if (size > max) { res.destroy(); reject(tooLarge(max)); return; }
      chunks.push(c);
    });
    res.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    res.on('error', (e) => reject(signal.aborted ? signal.reason : e));
    res.on('close', () => { if (!res.complete) reject(signal.aborted ? signal.reason : new Error('Connection closed during download')); });
  });
}

/** The real transport: HTTPS GET to `address` with the URL's own host name for SNI, certificate check and Host header. `ca` is for tests. */
export const pinnedGet: GetRequest & ((req: Parameters<GetRequest>[0], ca?: string | Buffer) => Promise<ListResponse>) = (req, ca?: string | Buffer) =>
  new Promise((resolve, reject) => {
    const { url, signal } = req;
    const r = https.request({
      hostname: hostOf(url), port: url.port || 443, path: url.pathname + url.search, method: req.body === undefined ? 'GET' : 'POST', agent: false,
      headers: req.body === undefined ? req.headers : { ...req.headers, 'Content-Length': String(Buffer.byteLength(req.body)) }, lookup: pinned(req.address) as never, signal, ...(ca ? { ca } : {}),
    }, (res) => {
      resolve({
        status: res.statusCode ?? 0,
        header: (name) => { const v = res.headers[name.toLowerCase()]; return v === undefined ? null : Array.isArray(v) ? v.join(', ') : v; },
        text: () => readCapped(res, signal, req.maxBytes),
        discard: () => { res.destroy(); },
      });
    });
    // never the raw error text: it may name the connected address
    r.on('error', (e: Error & { code?: string }) => {
      if (signal.aborted) { reject(signal.reason); return; }
      const code = typeof e.code === 'string' && /^[A-Z0-9_]{1,40}$/.test(e.code) ? e.code : '';
      reject(Object.assign(new Error(`Connection failed${code ? ` (${code})` : ''}`), { code }));
    });
    r.end(req.body);
  });

/** The addresses of the URL's host, every one checked; the ones to connect to, IPv4 first, at most MAX_ADDRESSES. */
export async function checkedAddresses(u: URL, lookup: Lookup, internal: string[]): Promise<string[]> {
  const host = hostOf(u);
  let addrs: string[];
  if (net.isIP(host)) addrs = [host];
  else {
    try { addrs = (await lookup(host)).map((a) => a.address); } catch { throw new Error(`Host ${host} not found`); }
  }
  if (!addrs.length) throw new Error(`Host ${host} not found`);
  for (const a of addrs) {
    const n = parseNet(a);
    if (!n || RESERVED.some((r) => overlaps(r, n)) || addressBlocked(a, internal)) throw new Error(`${host} points to a private address`);
  }
  return [...addrs.filter((a) => net.isIPv4(a)), ...addrs.filter((a) => !net.isIPv4(a))].slice(0, MAX_ADDRESSES);
}

/** GET pinned to the first checked address that accepts the connection; only connect errors move on to the next one */
export async function getFirstReachable(get: GetRequest, addresses: string[], req: Omit<Parameters<GetRequest>[0], 'address'>): Promise<ListResponse> {
  let last: unknown;
  for (const address of addresses) {
    if (req.signal.aborted) throw req.signal.reason;
    try {
      return await get({ ...req, address });
    } catch (e) {
      if (req.signal.aborted || !CONNECT_ERRORS.has(String((e as { code?: unknown }).code))) throw e;
      last = e;
    }
  }
  throw last;
}

export async function downloadList(l: { url: string; etag: string | null; last_modified: string | null }, signal: AbortSignal, deps: DownloadDeps = {}) {
  const lookup = deps.lookup ?? dnsLookup;
  const get = deps.get ?? pinnedGet;
  const internal = deps.internalCidrs ?? blockedNetworks();
  let url = checkUrl(l.url);
  for (let hop = 0; hop < MAX_HOPS; hop++) {
    const addresses = await checkedAddresses(url, lookup, internal);
    if (signal.aborted) throw signal.reason;
    const res = await getFirstReachable(get, addresses, {
      url, signal,
      headers: {
        'User-Agent': 'cordon-monitor (threat list updater)', Accept: 'text/plain, */*',
        ...(hop === 0 && l.etag ? { 'If-None-Match': l.etag } : {}),
        ...(hop === 0 && l.last_modified ? { 'If-Modified-Since': l.last_modified } : {}),
      },
    });
    if (res.status >= 300 && res.status < 400 && res.status !== 304) {
      res.discard();
      const loc = res.header('location');
      if (!loc) throw new Error(`Redirect without target (${res.status})`);
      url = checkUrl(new URL(loc, url).href); // every hop must be https and public as well
      continue;
    }
    if (res.status === 304) { res.discard(); return { notModified: true as const }; }
    if (res.status < 200 || res.status > 299) { res.discard(); throw new Error(`Server answered ${res.status}`); }
    const text = await res.text();
    if (/^\s*</.test(text)) throw new Error('The address returns a web page, not a list');
    return { notModified: false as const, text, etag: res.header('etag'), lastModified: res.header('last-modified') };
  }
  throw new Error('Too many redirects');
}
