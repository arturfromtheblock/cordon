// Local networks (Settings › System › Local networks): which addresses count as local – no rate limits, no bot check, let
// in by lockdown, maintenance and sites set to "local network only". Pure – server.mjs stores and applies the list,
// nginx/scripts/local-nets.sh checks it once more and turns it into nginx's files. The dashboard checks the same rules in
// monitor/app/lib/local-nets.ts; the shared cases are in monitor/app/test/fixtures/local-nets-cases.json.
import { normCidr, siteErr } from './sites.mjs';

export const MAX_LOCAL_NETS = 50;
export const NET_NAME_MAX = 40;
export const NET_KINDS = ['lan', 'vpn'];
/** first line of the file; a later format gets another number, which this version then refuses */
export const HEAD = '# cordon local networks 1';
const NAME_BAD = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u;
// never in the list: "this network", loopback (always local anyway), link-local, multicast and reserved
const NEVER = ['0.0.0.0/8', '127.0.0.0/8', '169.254.0.0/16', '224.0.0.0/3', '::/8', 'fe80::/10', 'ff00::/8'];

const isObj = (v) => !!v && typeof v === 'object' && !Array.isArray(v);
const split = (n) => { const [addr, p] = n.split('/'); return { addr, v: addr.includes(':') ? 6 : 4, p: p === undefined ? (addr.includes(':') ? 128 : 32) : Number(p) }; };
/** two networks (canonical text) share addresses: cut to the shorter prefix they are the same */
function meets(a, b) {
  const x = split(a), y = split(b), p = Math.min(x.p, y.p);
  return x.v === y.v && normCidr(`${x.addr}/${p}`) === normCidr(`${y.addr}/${p}`);
}

/** the list → clean copy: host bits cleared, a network entered twice kept once (the later entry counts); throws siteErr */
export function checkLocalNets(raw) {
  if (!Array.isArray(raw) || raw.length > 200) throw siteErr('nets', 'Networks are not a list');
  const out = new Map();
  raw.forEach((e, i) => {
    const f = `nets.${i}`;
    if (!isObj(e) || typeof e.net !== 'string') throw siteErr(f, 'Invalid address or network');
    const s = e.net.trim().toLowerCase();
    const net = normCidr(s, { 4: 8, 6: 16 });
    if (!net) throw siteErr(f, normCidr(s) ? 'Network too broad' : 'Invalid address or network');
    if (NEVER.some((x) => meets(x, net))) throw siteErr(f, 'Reserved network');
    const name = typeof (e.name ?? '') === 'string' ? (e.name ?? '').trim() : null;
    if (name === null || [...name].length > NET_NAME_MAX || NAME_BAD.test(name)) throw siteErr(f, `Name: at most ${NET_NAME_MAX} characters`);
    if (!NET_KINDS.includes(e.kind)) throw siteErr(f, 'Invalid setting');
    out.set(net, { net, name, kind: e.kind });
  });
  if (out.size > MAX_LOCAL_NETS) throw siteErr('nets', `At most ${MAX_LOCAL_NETS} networks`);
  return [...out.values()];
}

/** checked list → control/local-nets.txt ("end" shows that nothing is missing) */
export function renderLocalNets(nets) {
  return [HEAD, '# written by Cordon (Settings › System › Local networks) – changes here are overwritten',
    ...nets.map((n) => `${n.kind} ${n.net}${n.name ? ` ${n.name}` : ''}`), 'end', ''].join('\n');
}

/** control/local-nets.txt → the list; throws when anything in it is not as written by renderLocalNets */
export function parseLocalNets(text) {
  const lines = text.split('\n');
  if (lines[0] !== HEAD || lines.at(-1) !== '' || lines.at(-2) !== 'end') throw siteErr('nets', 'The saved list is damaged');
  const rows = lines.slice(1, -2).filter((l) => !l.startsWith('#')).map((l) => {
    const m = /^(lan|vpn) (\S+)(?: (.+))?$/.exec(l);
    if (!m) throw siteErr('nets', 'The saved list is damaged');
    return { kind: m[1], net: m[2], name: m[3] ?? '' };
  });
  const nets = checkLocalNets(rows);
  if (nets.length !== rows.length || nets.some((n, i) => n.net !== rows[i].net)) throw siteErr('nets', 'The saved list is damaged');
  return nets;
}

/** what nginx/scripts/local-nets.sh made of it (cordon-internal-nets.inc) → which list is in force and what was left out
 *  because it is shared with applications; null = no such file, nginx runs an older version */
export function appliedState(text) {
  const m = /^# (saved list: (\d+)|saved list damaged|default list)/m.exec(text ?? '');
  if (!m) return null;
  const skip = /^# left out, shared with applications: ([0-9a-f:./ ]+)$/m.exec(text);
  return { list: m[2] !== undefined ? 'saved' : m[1] === 'default list' ? 'default' : 'damaged', count: m[2] === undefined ? null : Number(m[2]), leftOut: skip ? skip[1].trim().split(/ +/) : [] };
}
