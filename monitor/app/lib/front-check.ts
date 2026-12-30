// "Check" of the protection service in front: where do the domains lead, seen from the internet? Asked over HTTPS at a public
// name server, because the own one may answer with local addresses – only when somebody presses the button. And: do requests
// arrive under the service's own addresses (then the visitor's address is not read)? Tested in test/front.test.ts.
import type { DatabaseSync } from 'node:sqlite';
import { domainState, type DomainState } from './front.ts';
import { insideNet, toNet } from './local-nets.ts';

export const RESOLVER = 'https://dns.google/resolve';
export const CHECK_WINDOW_MS = 3600000;
const PARALLEL = 6, TIMEOUT_MS = 8000;
export type Fetch = (url: string, signal: AbortSignal) => Promise<string>;
export const fetchText: Fetch = async (url, signal) => {
  const { downloadList } = await import('./threat-download.ts');
  const r = await downloadList({ url, etag: null, last_modified: null }, signal);
  if (r.notModified) throw new Error('no answer');
  return r.text;
};

/** addresses in an answer of the name server; null = no usable answer (NXDOMAIN counts as "none") */
export function answers(text: string, type: 1 | 28): string[] | null {
  try {
    const r = JSON.parse(text) as { Status?: unknown; Answer?: unknown };
    if (r.Status === 3) return [];
    if (r.Status !== 0) return null;
    const list = Array.isArray(r.Answer) ? r.Answer as { type?: unknown; data?: unknown }[] : [];
    return list.filter((a) => a?.type === type && typeof a.data === 'string' && toNet(a.data)).map((a) => a.data as string);
  } catch { return null; }
}
async function lookup(domain: string, get: Fetch): Promise<string[] | null> {
  const ask = async (type: 1 | 28) => {
    try { return answers(await get(`${RESOLVER}?name=${encodeURIComponent(domain)}&type=${type === 1 ? 'A' : 'AAAA'}`, AbortSignal.timeout(TIMEOUT_MS)), type); } catch { return null; }
  };
  const [a, b] = await Promise.all([ask(1), ask(28)]);
  return a && b ? [...a, ...b] : null;
}
export async function checkDomains(domains: readonly string[], nets: readonly string[], get: Fetch = fetchText): Promise<Record<string, DomainState>> {
  const out: Record<string, DomainState> = {}, todo = [...new Set(domains)];
  await Promise.all(Array.from({ length: PARALLEL }, async () => {
    for (let d = todo.shift(); d; d = todo.shift()) out[d] = domainState(await lookup(d, get), nets);
  }));
  return out;
}

/** requests of the last hour that carry an address of the service itself */
export function requestsOfService(d: DatabaseSync, nets: readonly string[], now: number): number {
  const list = nets.map((n) => toNet(n)).filter((n) => n !== null);
  const rows = d.prepare('SELECT ip, COUNT(*) AS n FROM requests WHERE ts > ? GROUP BY ip').all(now - CHECK_WINDOW_MS) as { ip: string; n: number }[];
  return rows.reduce((sum, r) => { const a = toNet(r.ip); return a && list.some((x) => insideNet(a, x)) ? sum + r.n : sum; }, 0);
}
