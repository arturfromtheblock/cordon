// What the Host of a logged request is (v1.1.0): the request log shows nginx $host, i.e. whatever name the client sent.
// Scanners that knock on an address of this proxy put that address there, so the column alone can look like a site of
// its own. hostKind tells the cases apart:
//  - site:    one of the host names the enabled sites answer to (lib/site-stats knownHosts)
//  - own:     one of the own public addresses (Settings › System › Monitor, e.g. main and failover line)
//  - foreign: any other name or address the client sent (turned away by the default server)
//  - none:    no name at all ("-" in the log, or "_" for TLS without SNI and requests without a Host header)
// Pure – tested in test/host-kind.test.ts.
import { parseOwnAddresses } from './monitor-settings.ts';

export type HostKind = 'site' | 'own' | 'foreign' | 'none';

/** a host value as stored → comparable form: lower case, IPv6 without brackets and compressed; "" for no name */
export function normHost(host: string | null | undefined): string {
  const s = (host ?? '').trim().toLowerCase();
  if (!s || s === '-' || s === '_') return '';
  const v6 = s.startsWith('[') && s.endsWith(']') ? parseOwnAddresses(s) : null;
  return v6?.length === 1 ? v6[0] : s;
}

/** sorts one logged host; `known` = the sites' host names, `own` = the own public addresses (parseOwnAddresses form) */
export function hostKind(host: string | null | undefined, known: ReadonlySet<string> | readonly string[], own: readonly string[]): HostKind {
  const h = normHost(host);
  if (!h) return 'none';
  const k = known instanceof Set ? known : new Set(known as readonly string[]);
  if (k.has(h)) return 'site';
  if (own.includes(h)) return 'own';
  return 'foreign';
}

/** the values nginx may log as $host for the own addresses: IPv4 as it is, IPv6 with and without brackets */
export function ownHostValues(own: readonly string[]): string[] {
  return own.flatMap((a) => (a.includes(':') ? [a, `[${a}]`] : [a]));
}
