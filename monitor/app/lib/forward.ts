// Log forwarding (Settings › System): settings and message format. Pure. Bans, firewall hits, sign-ins and the action log go
// to another device as syslog RFC 5424 – over TCP with octet counting (RFC 6587), TLS (RFC 5425) or UDP (RFC 5426).
// Log fields hold text chosen by attackers. A line therefore carries no control character, line break or invisible format
// character, every value is quoted (RFC 5424 PARAM-VALUE) and cut, so no content can end a message or start a second one.
// Never forwarded: request contents, what a rule matched, cookies, passwords, query strings, long random path
// segments (tokens in links), names of tripwires and decoy names. IP addresses are.
// Tested in test/forward.test.ts.
import crypto from 'node:crypto';
import net from 'node:net';
import { addressBlocked } from './notify/dest.ts';

export type Transport = 'tls' | 'tcp' | 'udp';
export const TRANSPORTS: readonly Transport[] = ['tls', 'tcp', 'udp'];
export const DEFAULT_PORT: Record<Transport, number> = { tls: 6514, tcp: 514, udp: 514 };
export const FORWARD_KINDS = ['bans', 'waf', 'signins', 'actions'] as const;
export type ForwardKind = (typeof FORWARD_KINDS)[number];
export interface ForwardConfig {
  enabled: boolean; host: string; port: number; transport: Transport; kinds: Record<ForwardKind, boolean>;
  /** own certificate authority (PEM); when set, only it is trusted */
  ca: string | null;
}
export const DEFAULT_FORWARD: ForwardConfig = { enabled: false, host: '', port: 6514, transport: 'tls', kinds: { bans: true, waf: true, signins: true, actions: true }, ca: null };

/** what is read, each with its own position; `audit` holds the action log and the dashboard's own sign-ins */
export type ForwardSource = 'bans' | 'waf' | 'signins' | 'audit';
export const sourcesOf = (c: Pick<ForwardConfig, 'kinds'>): ForwardSource[] => [
  ...(c.kinds.bans ? ['bans' as const] : []), ...(c.kinds.waf ? ['waf' as const] : []), ...(c.kinds.signins ? ['signins' as const] : []),
  ...(c.kinds.actions || c.kinds.signins ? ['audit' as const] : [])];

export type ForwardError = 'blocked' | 'unresolved' | 'connection' | 'certificate' | 'tls' | 'timeout' | 'unconfirmed';
export type ForwardProblem = 'invalid' | 'host' | 'port' | 'transport' | 'kinds' | 'ca';

const CA_MAX = 64 * 1024;
const LABEL = /^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$/;

/** an IPv4 address or a host name that is not the dashboard itself; the addresses behind a name are checked at send time */
function hostOf(v: unknown): string | null {
  if (typeof v !== 'string') return null;
  const h = v.trim().toLowerCase().replace(/\.$/, '');
  if (net.isIPv4(h)) return addressBlocked(h, []) ? null : h;
  const labels = h.split('.');
  if (h.length > 253 || !labels.every((l) => LABEL.test(l))) return null;
  // the resolver reads a name that ends in a number ("2130706433", "0x7f.1") as an address
  if (/^(\d+|0x[0-9a-f]*)$/.test(labels[labels.length - 1]) || labels[labels.length - 1] === 'localhost') return null;
  return h;
}

/** the certificates of a PEM text, null when there is none or one is unreadable; anything around them is dropped */
function caOf(v: string): string | null {
  if (v.length > CA_MAX || /PRIVATE KEY/.test(v)) return null;
  const list = v.match(/-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\s]+-----END CERTIFICATE-----/g);
  if (!list) return null;
  try { return list.map((c) => new crypto.X509Certificate(c).toString()).join(''); } catch { return null; }
}

const isObj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v);

export function checkForward(input: unknown): { config: ForwardConfig } | { problem: ForwardProblem } {
  if (!isObj(input) || typeof input.enabled !== 'boolean' || !isObj(input.kinds)) return { problem: 'invalid' };
  const k = input.kinds;
  if (FORWARD_KINDS.some((x) => typeof k[x] !== 'boolean')) return { problem: 'invalid' };
  const kinds = Object.fromEntries(FORWARD_KINDS.map((x) => [x, k[x]])) as Record<ForwardKind, boolean>;
  if (!TRANSPORTS.includes(input.transport as Transport)) return { problem: 'transport' };
  const empty = !input.enabled && (typeof input.host !== 'string' || input.host.trim() === '');
  const host = empty ? '' : hostOf(input.host);
  if (host === null) return { problem: 'host' };
  if (typeof input.port !== 'number' || !Number.isInteger(input.port) || input.port < 1 || input.port > 65535) return { problem: 'port' };
  if (input.enabled && !FORWARD_KINDS.some((x) => kinds[x])) return { problem: 'kinds' };
  let ca: string | null = null;
  if (typeof input.ca === 'string' && input.ca.trim() !== '') { ca = caOf(input.ca); if (ca === null) return { problem: 'ca' }; }
  return { config: { enabled: input.enabled, host, port: input.port, transport: input.transport as Transport, kinds, ca } };
}

// ── the message ──

/** one line of text of at most `max` bytes: control, format and line characters become spaces, a character is never cut in half */
export function clean(v: unknown, max: number): string {
  if (v === null || v === undefined) return '';
  const s = String(v).slice(0, max * 2).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Cs}]/gu, ' ').replace(/\s+/g, ' ').trim();
  if (Buffer.byteLength(s) <= max) return s;
  let out = '', n = 0;
  for (const ch of s) { n += Buffer.byteLength(ch); if (n > max) break; out += ch; }
  return out;
}

/** a path segment that looks like a token (JWT, reset link, id: 20 or more characters with a digit) becomes "…"; names made of
 *  plain words and short numbers ("how-to-configure-2024-router") and text with other characters stay readable */
export function maskSegment(seg: string): string {
  const s = seg.replace(/%(2b|2d|2e|3d|5f|7e)/gi, (x) => decodeURIComponent(x));
  if (s.length < 20 || !/\d/.test(s) || !/^[\w.~=+:-]+$/.test(s)) return seg;
  return s.split(/[^A-Za-z0-9]+/).every((w) => /^(?:[A-Za-z]*|\d{1,8})$/.test(w)) ? seg : '…';
}

/** the path of a logged address: no query string, fragment, path parameters (";jsessionid=…"), user name or host, no tokens */
export function pathOnly(uri: unknown): string {
  const s = String(uri ?? '').replace(/^[a-z][a-z0-9+.-]*:\/\/[^/?#]*/i, '');
  return s.split(/[?#]|%3f|%23/i, 1)[0].replace(/(?:;|%3b)[^/]*/gi, '').split('/').map(maskSegment).join('/');
}

/** severity as in RFC 5424: 4 warning, 5 notice, 6 informational */
export interface Entry { ts: number; sev: 4 | 5 | 6; msgid: 'BAN' | 'UNBAN' | 'WAF' | 'SIGNIN' | 'ACTION' | 'TEST'; p: Record<string, string | null | undefined>; msg: string }

/** facility local0, the usual one for appliances */
const FACILITY = 16;
/** 32473 is the enterprise number reserved for documentation (RFC 5612); Cordon has none of its own */
export const SD_ID = 'cordon@32473';
const VALUE_MAX = 500, MSG_MAX = 1000;
const quote = (s: string) => s.replace(/["\\\]]/g, '\\$&');

export function syslogLine(e: Entry, host: string): string {
  const time = Number.isFinite(e.ts) && Math.abs(e.ts) < 253402300800000 ? new Date(e.ts).toISOString() : '-';
  const name = host.replace(/[^!-~]/g, '').slice(0, 255) || '-';
  const sd = Object.entries(e.p).flatMap(([k, v]) => { const c = clean(v, VALUE_MAX); return c ? [` ${k}="${quote(c)}"`] : []; }).join('');
  const msg = clean(e.msg, MSG_MAX);
  return `<${FACILITY * 8 + e.sev}>1 ${time} ${name} cordon - ${e.msgid} [${SD_ID}${sd}]${msg ? ` ${msg}` : ''}`;
}

/** octet counting (RFC 6587, RFC 5425): the length in bytes stands in front, so no content can end a message */
export function frame(line: string): Buffer {
  const b = Buffer.from(line, 'utf8');
  return Buffer.concat([Buffer.from(`${b.length} `), b]);
}
