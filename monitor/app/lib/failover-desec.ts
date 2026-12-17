// Network side of the DNS failover: the address services and the deSEC API. Only fixed https hosts (failover.ts
// IP_SOURCES, DESEC_API); zone and record name are checked labels and go into the path URL-encoded. Certificates are
// checked (Node's default), redirects are never followed, every call ends after 10 s and reads at most 64 KB.
// The token travels only in the Authorization header, never in a URL, a log line or an error text: results carry a
// category (failover.ts FailoverError), not the remote answer. The transport is injectable for tests.
import https from 'node:https';
import net from 'node:net';
import { DESEC_API, IP_SOURCES, type FailoverError } from './failover.ts';

export const CALL_MS = 10_000;
export const MAX_BYTES = 64 * 1024;

export interface HttpAnswer { status: number; body: string; retryAfter: number | null }
export type Http = (req: { method: string; url: string; headers: Record<string, string>; body?: string }) => Promise<HttpAnswer>;

/** the real transport */
export const httpsCall: Http = (req) => new Promise((resolve, reject) => {
  const u = new URL(req.url);
  if (u.protocol !== 'https:') { reject(new Error('https only')); return; }
  const body = req.body ?? '';
  const r = https.request({
    hostname: u.hostname, port: 443, path: u.pathname + u.search, method: req.method, agent: false, timeout: CALL_MS,
    headers: { 'user-agent': 'cordon-failover', accept: 'application/json, text/plain', ...req.headers, ...(body ? { 'content-length': String(Buffer.byteLength(body)) } : {}) },
  }, (res) => {
    const chunks: Buffer[] = [];
    let size = 0;
    res.on('data', (c: Buffer) => {
      size += c.length;
      if (size > MAX_BYTES) { res.destroy(); return; }
      chunks.push(c);
    });
    res.on('error', reject);
    res.on('close', () => {
      const ra = Number(res.headers['retry-after']);
      resolve({ status: res.statusCode ?? 0, body: Buffer.concat(chunks).toString('utf8'), retryAfter: Number.isFinite(ra) ? ra : null });
    });
  });
  const stop = setTimeout(() => r.destroy(new Error('timeout')), CALL_MS);
  r.on('timeout', () => r.destroy(new Error('timeout')));
  r.on('error', (e) => { clearTimeout(stop); reject(e); });
  r.on('close', () => clearTimeout(stop));
  r.end(body);
});

/** one address service → its answer as a plain IPv4 address, or null (error, other status, anything else in the body) */
export async function askAddress(http: Http, url: string): Promise<string | null> {
  try {
    const a = await http({ method: 'GET', url, headers: {} });
    const s = a.body.trim();
    return a.status === 200 && s.length <= 15 && net.isIPv4(s) ? s : null;
  } catch { return null; }
}

/** every address service at the same time */
export function askAddresses(http: Http, sources: readonly string[] = IP_SOURCES): Promise<(string | null)[]> {
  return Promise.all(sources.map((u) => askAddress(http, u)));
}

/** a failed deSEC call: the category and, for 429, the seconds deSEC asked to wait */
export class DesecError extends Error {
  readonly category: FailoverError;
  readonly retryAfter: number | null;
  constructor(category: FailoverError, retryAfter: number | null = null) {
    super(`deSEC: ${category}`);
    this.category = category;
    this.retryAfter = retryAfter;
  }
}

const rrsetUrl = (domain: string, subname: string) => `${DESEC_API}/domains/${encodeURIComponent(domain)}/rrsets/${encodeURIComponent(subname)}/A/`;
const auth = (token: string) => ({ authorization: `Token ${token}` });

function failed(a: HttpAnswer): DesecError {
  if (a.status === 401 || a.status === 403) return new DesecError('dns_auth');
  if (a.status === 404) return new DesecError('dns_not_found');
  if (a.status === 429) return new DesecError('dns_rate', a.retryAfter);
  return new DesecError(a.status >= 500 || a.status === 0 ? 'dns_connection' : 'dns_rejected');
}

async function call(http: Http, req: Parameters<Http>[0]): Promise<HttpAnswer> {
  try { return await http(req); } catch { throw new DesecError('dns_connection'); }
}

/** the record's addresses; null = there is no such record yet */
export async function readRecord(http: Http, token: string, domain: string, subname: string): Promise<string[] | null> {
  const a = await call(http, { method: 'GET', url: rrsetUrl(domain, subname), headers: auth(token) });
  if (a.status === 404) {
    // 404 also when the zone does not exist: ask for the zone, so a wrong zone name is reported as such
    const z = await call(http, { method: 'GET', url: `${DESEC_API}/domains/${encodeURIComponent(domain)}/`, headers: auth(token) });
    if (z.status === 200) return null;
    throw failed(z);
  }
  if (a.status !== 200) throw failed(a);
  try {
    const r = JSON.parse(a.body) as { records?: unknown };
    return Array.isArray(r.records) ? r.records.filter((x): x is string => typeof x === 'string') : [];
  } catch { throw new DesecError('dns_rejected'); }
}

/** the zone's smallest allowed TTL (deSEC sets it per zone; 3600 when the answer has none) */
export async function minimumTtl(http: Http, token: string, domain: string): Promise<number> {
  const a = await call(http, { method: 'GET', url: `${DESEC_API}/domains/${encodeURIComponent(domain)}/`, headers: auth(token) });
  if (a.status !== 200) throw failed(a);
  try {
    const t = (JSON.parse(a.body) as { minimum_ttl?: unknown }).minimum_ttl;
    return typeof t === 'number' && Number.isInteger(t) && t >= 1 && t <= 86400 ? t : 3600;
  } catch { return 3600; }
}

/** points the record at `ip`: changes the existing record (its TTL stays) or creates it with the zone's smallest TTL */
export async function writeRecord(http: Http, token: string, domain: string, subname: string, ip: string, exists: boolean): Promise<void> {
  const headers = { ...auth(token), 'content-type': 'application/json' };
  if (exists) {
    const a = await call(http, { method: 'PATCH', url: rrsetUrl(domain, subname), headers, body: JSON.stringify({ records: [ip] }) });
    if (a.status === 200) return;
    if (a.status !== 404) throw failed(a);
  }
  const ttl = await minimumTtl(http, token, domain);
  const a = await call(http, { method: 'POST', url: `${DESEC_API}/domains/${encodeURIComponent(domain)}/rrsets/`, headers,
    body: JSON.stringify({ subname, type: 'A', ttl, records: [ip] }) });
  if (a.status !== 201) throw failed(a);
}
