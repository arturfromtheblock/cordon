// Local networks (Settings › System › Local networks): one table of networks with a name and a kind (LAN or VPN). Until it
// is saved the private IPv4 networks, LOCAL_NETS and the VPN prefixes count as before; the table then starts with them.
// The saved list lies in control/local-nets.txt, written by the control agent, which checks the same rules
// (monitor/control/local-nets.mjs; shared cases: test/fixtures/local-nets-cases.json). Pure and without imports, so the
// browser can use it too – reading the file is in lib/local-nets-file.ts. Tested in test/local-nets.test.ts.

export type NetKind = 'lan' | 'vpn';
export interface LocalNet { net: string; name: string; kind: NetKind }
export const MAX_LOCAL_NETS = 50;
export const NET_NAME_MAX = 40;
export const LOCAL_NETS_HEAD = '# cordon local networks 1';
const NAME_BAD = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u;
const MIN_PREFIX = { 4: 8, 6: 16 } as const;

/** a network as numbers: first address, prefix, canonical text (a single address without prefix) */
export interface ANet { v: 4 | 6; start: bigint; prefix: number; text: string }

function v4num(s: string): bigint | null {
  const p = s.split('.');
  return p.length === 4 && p.every((x) => /^(?:0|[1-9]\d{0,2})$/.test(x) && +x <= 255) ? p.reduce((a, x) => (a << 8n) | BigInt(x), 0n) : null;
}
function v6num(s: string): bigint | null {
  if (!/^[0-9a-f:]{2,39}$/.test(s)) return null;
  const halves = s.split('::');
  if (halves.length > 2) return null;
  const [h, t] = halves.map((x) => (x ? x.split(':') : []));
  if (t ? h.length + t.length > 7 : h.length !== 8) return null;
  const all = t ? [...h, ...Array<string>(8 - h.length - t.length).fill('0'), ...t] : h;
  return all.every((x) => /^[0-9a-f]{1,4}$/.test(x)) ? all.reduce((a, x) => (a << 16n) | BigInt(parseInt(x, 16)), 0n) : null;
}
function v6text(b: bigint): string {
  const p = Array.from({ length: 8 }, (_, i) => ((b >> BigInt((7 - i) * 16)) & 0xffffn).toString(16));
  let best = -1, len = 0;
  for (let i = 0; i < 8;) {
    if (p[i] !== '0') { i++; continue; }
    let j = i; while (j < 8 && p[j] === '0') j++;
    if (j - i > len && j - i > 1) { best = i; len = j - i; }
    i = j;
  }
  return best < 0 ? p.join(':') : `${p.slice(0, best).join(':')}::${p.slice(best + len).join(':')}`;
}

/** "192.168.1.5/24" → 192.168.1.0/24 (host bits cleared); null when it is no address or network */
export function toNet(raw: string): ANet | null {
  const m = /^([0-9a-f:.]{2,39})(?:\/(0|[1-9]\d{0,2}))?$/.exec(raw.trim().toLowerCase());
  if (!m) return null;
  const v = m[1].includes(':') ? 6 : 4;
  const num = v === 4 ? v4num(m[1]) : v6num(m[1]);
  const bits = v === 4 ? 32 : 128;
  const prefix = m[2] === undefined ? bits : Number(m[2]);
  if (num === null || prefix > bits) return null;
  const host = BigInt(bits - prefix);
  const start = (num >> host) << host;
  const base = v === 4 ? [24n, 16n, 8n, 0n].map((s) => (start >> s) & 255n).join('.') : v6text(start);
  return { v, start, prefix, text: prefix === bits ? base : `${base}/${prefix}` };
}
const cut = (n: ANet, p: number) => n.start >> BigInt((n.v === 4 ? 32 : 128) - p);
/** a lies completely inside b */
export const insideNet = (a: ANet, b: ANet) => a.v === b.v && a.prefix >= b.prefix && cut(a, b.prefix) === b.start >> BigInt((b.v === 4 ? 32 : 128) - b.prefix);
const nets = (...l: string[]) => l.map((x) => toNet(x)!);
/** never in the list: "this network", loopback (always local anyway), link-local, multicast and reserved */
const NEVER = nets('0.0.0.0/8', '127.0.0.0/8', '169.254.0.0/16', '224.0.0.0/3', '::/8', 'fe80::/10', 'ff00::/8');
const PRIVATE = nets('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10', 'fc00::/7');
/** contains addresses of the internet: allowed, but worth a warning */
export const isPublicNet = (n: ANet) => !PRIVATE.some((p) => insideNet(n, p));

export type NetProblem = 'invalid' | 'tooBroad' | 'reserved' | 'name' | 'count' | 'list';
export class LocalNetsError extends Error {
  problem: NetProblem;
  field: string;
  constructor(problem: NetProblem, field: string) { super(problem); this.problem = problem; this.field = field; }
}

/** what is wrong with one network as typed; null = fine */
export function netProblem(raw: string): NetProblem | null {
  const n = toNet(raw);
  if (!n) return 'invalid';
  if (n.prefix < MIN_PREFIX[n.v]) return 'tooBroad';
  return NEVER.some((x) => insideNet(x, n) || insideNet(n, x)) ? 'reserved' : null;
}
export const nameOk = (name: string) => [...name].length <= NET_NAME_MAX && !NAME_BAD.test(name);

/** the list → clean copy: host bits cleared, a network entered twice kept once (the later entry counts) */
export function checkLocalNets(raw: unknown): LocalNet[] {
  if (!Array.isArray(raw) || raw.length > 200) throw new LocalNetsError('list', 'nets');
  const out = new Map<string, LocalNet>();
  raw.forEach((e: unknown, i) => {
    const r = (e && typeof e === 'object' ? e : {}) as Record<string, unknown>;
    const field = `nets.${i}`;
    const p = typeof r.net === 'string' ? netProblem(r.net) : 'invalid';
    if (p) throw new LocalNetsError(p, field);
    const name = r.name ?? '';
    if (typeof name !== 'string' || !nameOk(name.trim())) throw new LocalNetsError('name', field);
    if (r.kind !== 'lan' && r.kind !== 'vpn') throw new LocalNetsError('list', field);
    const net = toNet(r.net as string)!.text;
    out.set(net, { net, name: name.trim(), kind: r.kind });
  });
  if (out.size > MAX_LOCAL_NETS) throw new LocalNetsError('count', 'nets');
  return [...out.values()];
}

/** control/local-nets.txt → the list; throws when it is not as the agent writes it */
export function parseLocalNets(text: string): LocalNet[] {
  const lines = text.split('\n');
  if (lines[0] !== LOCAL_NETS_HEAD || lines.at(-1) !== '' || lines.at(-2) !== 'end') throw new LocalNetsError('list', 'nets');
  const rows = lines.slice(1, -2).filter((l) => !l.startsWith('#')).map((l) => {
    const m = /^(lan|vpn) (\S+)(?: (.+))?$/.exec(l);
    if (!m) throw new LocalNetsError('list', 'nets');
    return { kind: m[1], net: m[2], name: m[3] ?? '' };
  });
  const out = checkLocalNets(rows);
  if (out.length !== rows.length || out.some((n, i) => n.net !== rows[i].net)) throw new LocalNetsError('list', 'nets');
  return out;
}

/** address → "LAN" or "VPN" of the narrowest network that holds it, null = not local. Loopback is always local. */
export function labeller(list: readonly LocalNet[]): (ip: string) => 'LAN' | 'VPN' | null {
  const rows = list.map((r) => ({ n: toNet(r.net)!, label: r.kind === 'vpn' ? 'VPN' as const : 'LAN' as const })).sort((a, b) => b.n.prefix - a.n.prefix);
  const loop = nets('127.0.0.0/8', '::1');
  return (ip) => {
    let a = toNet(ip.replace(/%.*$/, '').replace(/^::ffff:(?=\d+\.)/i, ''));
    // IPv4 in the hex spelling of IPv6 (::ffff:a00:1)
    if (a?.v === 6 && a.start >> 32n === 0xffffn) a = { v: 4, start: a.start & 0xffffffffn, prefix: 32, text: '' };
    if (!a) return null;
    const x = a;
    if (loop.some((l) => insideNet(x, l))) return 'LAN';
    return rows.find((r) => insideNet(x, r.n))?.label ?? null;
  };
}

/** the start of an address as the VPN prefixes have it → network, when it ends at a whole octet or group and holds private
 *  addresses only ("10.8.0." → 10.8.0.0/24, "fd00:8:" → fd00:8::/32, "fd00:8::" → fd00:8::/64); else null. A prefix has always been the label only. */
export function prefixNet(p: string): string | null {
  const s = p.trim().toLowerCase();
  let n: ANet | null = null;
  if (/^(?:\d{1,3}\.){1,3}$/.test(s)) { const o = s.split('.').slice(0, -1); n = toNet(`${[...o, '0', '0', '0'].slice(0, 4).join('.')}/${o.length * 8}`); }
  else if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(s)) n = toNet(s);
  else if (/^(?:[0-9a-f]{1,4}:){1,8}:?$/.test(s)) {
    // one colon: any address with these groups; "::": zeros follow, so the first subnet of them
    const g = s.replace(/:+$/, '').split(':');
    if (g.length < 8) n = toNet(`${g.join(':')}::/${s.endsWith('::') ? Math.max(64, g.length * 16) : g.length * 16}`);
  }
  return n && !isPublicNet(n) && n.prefix >= MIN_PREFIX[n.v] && !netProblem(n.text) ? n.text : null;
}

export interface DefaultRow extends LocalNet {
  /** a VPN prefix outside what is local today: so far only the name in the dashboard; saved in the table it becomes local */
  labelOnly?: boolean;
}
/** what counts until the table is saved, as rows; `rest` = VPN prefixes no network stands for. On a rented server no private network
 *  counts by itself (nginx/scripts/local-nets.sh) */
export function defaultRows(localNets: string, vpnPrefixes: readonly string[], hosted = false): { rows: DefaultRow[]; rest: string[] } {
  const rows = new Map<string, DefaultRow>();
  for (const n of [...(hosted ? [] : ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16']), ...localNets.split(' ')]) {
    const net = toNet(n);
    if (net) rows.set(net.text, { net: net.text, name: '', kind: 'lan' });
  }
  const today = [...rows.values()].map((r) => toNet(r.net)!);
  const rest: string[] = [];
  for (const p of vpnPrefixes) {
    const net = prefixNet(p);
    if (!net) { rest.push(p); continue; }
    const a = toNet(net)!;
    rows.set(net, { net, name: '', kind: 'vpn', ...(today.some((x) => insideNet(a, x)) ? {} : { labelOnly: true }) });
  }
  return { rows: [...rows.values()], rest };
}

/** what a list would shut out: the address of the person who saves, the LAN of the proxy (nothing = no warning) */
export function missing(list: readonly LocalNet[], me: string | null, lan: string | null): { me: boolean; lan: boolean } {
  const rows = list.map((r) => toNet(r.net)).filter((x) => x !== null);
  const label = labeller(list.filter((r) => toNet(r.net)));
  const l = lan ? toNet(lan) : null;
  return { me: !!me && !!toNet(me.replace(/%.*$/, '').replace(/^::ffff:(?=\d+\.)/i, '')) && label(me) === null, lan: !!l && !rows.some((r) => insideNet(l, r)) };
}

const line = (n: LocalNet) => `${n.net} (${n.kind === 'vpn' ? 'VPN' : 'LAN'})`;
/** what a change did, for the action log: "+ added, − removed, ~ changed" */
export function netsDiff(before: readonly LocalNet[], after: readonly LocalNet[]): string {
  const was = new Map(before.map((n) => [n.net, n])), is = new Map(after.map((n) => [n.net, n]));
  const out = [
    ...after.filter((n) => !was.has(n.net)).map((n) => `+ ${line(n)}`),
    ...before.filter((n) => !is.has(n.net)).map((n) => `− ${line(n)}`),
    ...after.filter((n) => { const b = was.get(n.net); return b && (b.kind !== n.kind || b.name !== n.name); }).map((n) => `~ ${line(n)}`),
  ].join(', ');
  return out.length > 480 ? `${out.slice(0, 479)}…` : out;
}

/** the agent's answer to GET /local-nets */
export interface LocalNetsReport { saved: boolean; damaged: boolean; nets: LocalNet[]; leftOut: string[] }
export interface LocalNetsView {
  saved: boolean; damaged: boolean; rows: DefaultRow[];
  /** VPN prefixes that no network stands for: they count until the table is saved */
  rest: string[];
  /** networks of the list that are shared with applications (Docker) and therefore not local */
  leftOut: string[];
  /** address of the person who looks at the page, and LAN_SUBNET – for the warning before saving */
  me: string | null; lan: string | null;
  /** rented server without a LAN */
  hosted: boolean;
}
/** for the page: the saved list, or what counts without one. A damaged list shows the default as a start for a new one. */
export function localNetsView(r: LocalNetsReport, now: { localNets: string; vpnPrefixes: readonly string[]; me: string | null; lan: string | null; hosted?: boolean }): LocalNetsView {
  const hosted = !!now.hosted;
  // rented server: the proxy has no LAN
  const base = { saved: r.saved, damaged: r.damaged, leftOut: r.leftOut ?? [], me: now.me, lan: hosted ? null : now.lan, hosted };
  return r.saved && !r.damaged ? { ...base, rows: r.nets, rest: [] } : { ...base, ...defaultRows(now.localNets, now.vpnPrefixes, hosted) };
}
