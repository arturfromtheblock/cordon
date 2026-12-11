// IP networks for threat lists: parse, normalise (host bits cleared), compare ranges. No dependencies.
import net from 'node:net';

export interface Net { v: 4 | 6; start: bigint; end: bigint; prefix: number; text: string }

function v4ToBig(ip: string): bigint {
  return ip.split('.').reduce((a, o) => (a << 8n) | BigInt(Number(o)), 0n);
}
function v6ToBig(ip: string): bigint {
  // expand "::" and an embedded IPv4 tail
  let s = ip.toLowerCase();
  const v4 = s.match(/(\d+\.\d+\.\d+\.\d+)$/);
  if (v4) { const b = v4ToBig(v4[1]); s = s.slice(0, -v4[1].length) + `${(b >> 16n).toString(16)}:${(b & 0xffffn).toString(16)}`; }
  const [head, tail] = s.split('::');
  const h = head ? head.split(':') : [];
  const t = tail !== undefined ? (tail ? tail.split(':') : []) : [];
  const parts = tail !== undefined ? [...h, ...Array(8 - h.length - t.length).fill('0'), ...t] : h;
  return parts.reduce((a, p) => (a << 16n) | BigInt(parseInt(p || '0', 16)), 0n);
}
function bigToV4(b: bigint): string {
  return [24n, 16n, 8n, 0n].map((s) => String((b >> s) & 255n)).join('.');
}
function bigToV6(b: bigint): string {
  const parts = Array.from({ length: 8 }, (_, i) => ((b >> BigInt((7 - i) * 16)) & 0xffffn).toString(16));
  // compress the longest run of zeros
  let best = -1, len = 0;
  for (let i = 0; i < 8;) {
    if (parts[i] !== '0') { i++; continue; }
    let j = i; while (j < 8 && parts[j] === '0') j++;
    if (j - i > len && j - i > 1) { best = i; len = j - i; }
    i = j;
  }
  if (best < 0) return parts.join(':');
  return `${parts.slice(0, best).join(':')}::${parts.slice(best + len).join(':')}`;
}

/** "1.2.3.4", "1.2.3.0/24", "2001:db8::/32" → normalised network, or null when invalid */
export function parseNet(raw: string): Net | null {
  const s = raw.trim();
  if (!s || s.length > 50) return null;
  const [addr, pfx, extra] = s.split('/');
  if (extra !== undefined) return null;
  const kind = net.isIP(addr);
  if (!kind) return null;
  const bits = kind === 4 ? 32 : 128;
  if (pfx !== undefined && !/^\d{1,3}$/.test(pfx)) return null;
  const prefix = pfx === undefined ? bits : Number(pfx);
  if (prefix > bits) return null;
  const val = kind === 4 ? v4ToBig(addr) : v6ToBig(addr);
  const hostBits = BigInt(bits - prefix);
  const mask = ((1n << BigInt(bits)) - 1n) ^ ((1n << hostBits) - 1n);
  const start = val & mask;
  const end = start | ((1n << hostBits) - 1n);
  const base = kind === 4 ? bigToV4(start) : bigToV6(start);
  return { v: kind as 4 | 6, start, end, prefix, text: prefix === bits ? base : `${base}/${prefix}` };
}

export const overlaps = (a: Net, b: Net) => a.v === b.v && a.start <= b.end && b.start <= a.end;

/** Never blocked: private, loopback, link-local, CGNAT, multicast, documentation-free reserved ranges */
export const RESERVED: Net[] = [
  '0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16', '172.16.0.0/12', '192.0.0.0/24',
  '192.168.0.0/16', '198.18.0.0/15', '224.0.0.0/3',
  '::/8', '64:ff9b::/96', 'fc00::/7', 'fe80::/10', 'ff00::/8',
].map((x) => parseNet(x)!);

/** Smallest prefix accepted from a list (anything broader is skipped as too risky) */
export const MIN_PREFIX = { 4: 8, 6: 19 } as const;

/** Upper bound of the address space all threat lists together may block: 4 × /8 for IPv4 (≈1.6 % of all addresses),
 *  one /24 for IPv6. Real lists (FireHOL level 1, Spamhaus DROP) cover about one /8 each. Anything beyond that would
 *  effectively lock out the internet – that needs the password-protected lockdown, not a list. */
export const MAX_COVERAGE = { 4: 4n * 2n ** 24n, 6: 2n ** 104n } as const;
export function coverage(nets: Net[]): { 4: bigint; 6: bigint } {
  // overlapping entries (a network inside another, or the same range in two lists) are counted once
  const c = { 4: 0n, 6: 0n };
  for (const v of [4, 6] as const) {
    const sorted = nets.filter((n) => n.v === v).sort((a, b) => (a.start < b.start ? -1 : a.start > b.start ? 1 : 0));
    let s = -1n, e = -2n;
    for (const n of sorted) {
      if (n.start > e + 1n) { if (e >= s) c[v] += e - s + 1n; s = n.start; e = n.end; }
      else if (n.end > e) e = n.end;
    }
    if (e >= s) c[v] += e - s + 1n;
  }
  return c;
}
export function coverageProblem(nets: Net[]): string | null {
  const c = coverage(nets);
  if (c[4] > MAX_COVERAGE[4]) return `covers ${(Number(c[4]) / 2 ** 24).toFixed(1)} × /8 of IPv4 – at most 4 × /8 is allowed`;
  if (c[6] > MAX_COVERAGE[6]) return 'covers more than a /24 of IPv6 – too broad';
  return null;
}

export interface ParseResult { nets: Net[]; invalid: number; reserved: number; tooBroad: number; excepted: number }

/**
 * Reads a plain-text list: one address or network per line; comments after # or ; are ignored, as is anything
 * after the first space, tab or comma (covers FireHOL, Spamhaus DROP, IPsum, blocklist.de and similar).
 */
export function parseList(text: string, exceptions: Net[] = [], maxNets = Infinity): ParseResult {
  const out = new Map<string, Net>();
  let invalid = 0, reserved = 0, tooBroad = 0, excepted = 0;
  for (const line of text.split(/\r?\n/)) {
    const t = line.replace(/[#;].*$/, '').trim().split(/[\s,]+/)[0];
    if (!t) continue;
    const n = parseNet(t);
    if (!n) { invalid++; continue; }
    if (n.prefix < MIN_PREFIX[n.v]) { tooBroad++; continue; }
    if (RESERVED.some((r) => overlaps(r, n))) { reserved++; continue; }
    if (exceptions.some((x) => overlaps(x, n))) { excepted++; continue; }
    out.set(n.text, n);
    if (out.size > maxNets) break; // the caller rejects the list; no need to hold more in memory
  }
  return { nets: [...out.values()], invalid, reserved, tooBroad, excepted };
}
