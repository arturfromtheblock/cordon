// Where a notification may be sent: URL syntax (used on save) and the address check (used on save for literal
// addresses and again at every send, after name resolution). Pure apart from the default DNS lookup and
// os.networkInterfaces(); both are injectable. Blocked: loopback, link-local, unspecified, multicast/reserved, the
// networks of the container's other interfaces (the monitor-agent network) and every address of the monitor itself (a
// webhook must not call the dashboard). Other LAN addresses stay allowed.
import dns from 'node:dns';
import net from 'node:net';
import os from 'node:os';
import { parseNet, type Net } from '../cidr.ts';
import type { TKey } from '../i18n/en.ts';

export const URL_MAX = 500;

export type Lookup = (host: string) => Promise<{ address: string; family: number }[]>;
export const dnsLookup: Lookup = (host) => dns.promises.lookup(host, { all: true, verbatim: true });

/** why a destination was refused: `blocked` (an address is not allowed) or `unresolved` (no usable answer) */
export class DestError extends Error {
  readonly reason: 'blocked' | 'unresolved';
  constructor(reason: 'blocked' | 'unresolved') {
    super(reason === 'blocked' ? 'Destination address not allowed' : 'Destination could not be resolved');
    this.reason = reason;
  }
}

const V4_BLOCKED = ['0.0.0.0/8', '127.0.0.0/8', '169.254.0.0/16', '224.0.0.0/4', '240.0.0.0/4'].map((x) => parseNet(x)!);
const V6_BLOCKED = ['::/96', 'fe80::/10', 'ff00::/8'].map((x) => parseNet(x)!);
const inNet = (n: Net, v: bigint) => v >= n.start && v <= n.end;
const MASK32 = 0xffffffffn;


/** `[::1]` → `::1`, `fe80::1%eth0` → `fe80::1` */
function bare(host: string): string {
  let s = host;
  if (s.startsWith('[') && s.endsWith(']')) s = s.slice(1, -1);
  const zone = s.indexOf('%');
  return zone >= 0 ? s.slice(0, zone) : s;
}

/** the IPv4 address hidden inside an IPv6 one (IPv4-mapped, NAT64, 6to4), as a number; null when there is none */
function embeddedV4(v: bigint): bigint | null {
  if (v >> 32n === 0xffffn) return v & MASK32;                       // ::ffff:a.b.c.d
  if (v >> 32n === (0x64ff9bn << 64n)) return v & MASK32;   // 64:ff9b::/96
  if (v >> 48n === 0xffffn && ((v >> 32n) & 0xffffn) === 0n) return v & MASK32;   // ::ffff:0:a.b.c.d (IPv4-translated)
  if (v >> 112n === 0x2002n) return (v >> 80n) & MASK32;             // 2002::/16 (6to4)
  return null;
}

function blockedValue(kind: 4 | 6, v: bigint, internal: Net[]): boolean {
  if (kind === 4) return V4_BLOCKED.some((n) => inNet(n, v)) || internal.some((n) => n.v === 4 && inNet(n, v));
  if (V6_BLOCKED.some((n) => inNet(n, v)) || internal.some((n) => n.v === 6 && inNet(n, v))) return true;
  if (v >> 80n === 0x64ff9b0001n) return true;   // 64:ff9b:1::/48 local-use NAT64: the embedded IPv4 sits at a prefix-dependent offset, so the whole range is refused
  const e = embeddedV4(v);
  return e !== null && blockedValue(4, e, internal);
}

/**
 * true when `ip` must not be contacted. Anything that is not a plain IP address is blocked (fail closed). Handles
 * the other spellings of the same address: IPv4-mapped IPv6 (::ffff:127.0.0.1, ::ffff:7f00:1), NAT64, 6to4, zone
 * suffixes and upper case. `internalCidrs` are the container's own networks and addresses (see blockedNetworks); unreadable
 * entries are ignored.
 */
export function addressBlocked(ip: string, internalCidrs: string[]): boolean {
  const s = bare(ip);
  const kind = net.isIP(s);
  if (!kind) return true;
  const n = parseNet(s);
  if (!n) return true;
  const internal = internalCidrs.map((c) => parseNet(c)).filter((x): x is Net => x !== null);
  return blockedValue(kind as 4 | 6, n.start, internal);
}

const HOST_NAMES_BLOCKED = (h: string) => h === 'localhost' || h.endsWith('.localhost');

/**
 * Syntax check for a destination URL: https only, no user name or password, a real port, at most 500 characters.
 * Literal addresses (also as decimal, hex or octal numbers, which the URL parser turns into dotted form) that are
 * always blocked, and localhost, are refused here too; everything else is decided after name resolution at send time.
 */
export function urlProblem(raw: string): TKey | null {
  if (typeof raw !== 'string' || raw.length < 1 || raw.length > URL_MAX) return 'err.notify.url';
  let u: URL;
  try { u = new URL(raw); } catch { return 'err.notify.url'; }
  if (u.protocol !== 'https:' || u.username || u.password || !u.hostname) return 'err.notify.url';
  if (u.port === '0') return 'err.notify.urlPort';
  const host = bare(u.hostname).replace(/\.$/, '').toLowerCase();
  if (HOST_NAMES_BLOCKED(host) || (net.isIP(host) && addressBlocked(host, []))) return 'err.notify.urlAddress';
  return null;
}

/** the host of a URL without brackets, for lookup and certificate checks */
export const hostOf = (u: URL): string => bare(u.hostname);

/**
 * The addresses of `host` (IPv4 first), every one of them checked; one blocked address refuses the host, so a name
 * with a public and an internal answer cannot be used. A literal address is checked without a lookup.
 * Throws DestError (never the lookup's own error: its text may contain the host name).
 */
export async function resolveAllowed(host: string, lookup: Lookup, internalCidrs: string[]): Promise<string[]> {
  const h = bare(host);
  let addresses: string[];
  if (net.isIP(h)) addresses = [h];
  else {
    try { addresses = (await lookup(h)).map((r) => r.address); } catch { throw new DestError('unresolved'); }
  }
  if (addresses.length === 0) throw new DestError('unresolved');
  if (addresses.some((a) => addressBlocked(a, internalCidrs))) throw new DestError('blocked');
  return [...addresses.filter((a) => net.isIPv4(a)), ...addresses.filter((a) => !net.isIPv4(a))];
}

/**
 * The container's own networks that must not be reached: every interface network except the interface holding
 * MONITOR_IP (the LAN side). Without MONITOR_IP nothing is exempt, so a misconfigured container blocks too much,
 * not too little.
 */
export function internalNetworks(monitorIp: string | undefined = process.env.MONITOR_IP, ifaces: ReturnType<typeof os.networkInterfaces> = os.networkInterfaces()): string[] {
  const out = new Set<string>();
  for (const entries of Object.values(ifaces)) {
    if (!entries) continue;
    if (monitorIp && entries.some((e) => e.address === monitorIp)) continue;
    for (const e of entries) {
      const n = e.cidr ? parseNet(e.cidr) : null;
      if (n) out.add(n.text);
    }
  }
  return [...out];
}

/** every address of the container's own interfaces (also the one holding MONITOR_IP): the dashboard itself */
export function ownAddresses(ifaces: ReturnType<typeof os.networkInterfaces> = os.networkInterfaces()): string[] {
  const out = new Set<string>();
  for (const entries of Object.values(ifaces)) {
    for (const e of entries ?? []) {
      const n = parseNet(bare(e.address));
      if (n) out.add(n.text);
    }
  }
  return [...out];
}

/** what a destination may not resolve to besides the fixed ranges: the internal networks and the monitor's own addresses */
export function blockedNetworks(monitorIp: string | undefined = process.env.MONITOR_IP, ifaces: ReturnType<typeof os.networkInterfaces> = os.networkInterfaces()): string[] {
  return [...internalNetworks(monitorIp, ifaces), ...ownAddresses(ifaces)];
}
