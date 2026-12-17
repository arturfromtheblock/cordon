// Rules of the live monitor settings (Settings › System › Monitor): VPN prefixes, retention days, the edge's location
// on the map (homeCountry, null = automatic, dashboard only) and the own public addresses (ownAddresses: the internet
// connections that lead to this proxy, e.g. main and failover line – a request whose Host is one of them is marked
// "own line" in the request log; dashboard only, Fail2Ban's exceptions stay a stack setting of their own). The environment (VPN_PREFIXES, KEEP_REQUESTS_DAYS,
// KEEP_EVENTS_DAYS) gives the defaults. Pure – lib/settings-store.ts stores them;
// tested in test/settings-store.test.ts.
import { ISO_COUNTRIES } from './iso-countries.ts';

export interface MonitorSettings { vpnPrefixes: string[]; keepRequestsDays: number; keepEventsDays: number; homeCountry: string | null; ownAddresses: string[] }
export type MonitorField = keyof MonitorSettings;
export const MONITOR_KEYS: Record<MonitorField, string> = {
  vpnPrefixes: 'monitor:vpnPrefixes',
  keepRequestsDays: 'monitor:keepRequestsDays',
  keepEventsDays: 'monitor:keepEventsDays',
  homeCountry: 'monitor:homeCountry',
  ownAddresses: 'monitor:ownAddresses',
};
export const MAX_VPN_PREFIXES = 20;
export const KEEP_DAYS = { min: 1, max: 3650 } as const;
export const MAX_OWN_ADDRESSES = 10;

/** one IPv4 address in dotted form without leading zeros → itself, else null */
function ipv4(s: string): string | null {
  const p = s.split('.');
  if (p.length !== 4 || !p.every((x) => /^(0|[1-9]\d{0,2})$/.test(x) && +x <= 255)) return null;
  return s;
}

/** one IPv6 address (no zone, no prefix) → canonical lower-case form as nginx logs it ($host keeps the brackets), else null */
function ipv6(s: string): string | null {
  if (!/^[0-9a-f:.]{2,45}$/i.test(s) || !s.includes(':')) return null;
  try {
    const h = new URL(`http://[${s}]/`).hostname; // WHATWG parser: validates and compresses (RFC 5952)
    return h.startsWith('[') && h.endsWith(']') ? h.slice(1, -1) : null;
  } catch { return null; }
}

/** "a, b" or ["a", "b"] → own public addresses (single IPv4/IPv6 addresses, no networks; "[v6]" accepted), or null
 *  when one is invalid or there are more than MAX_OWN_ADDRESSES. Duplicates collapse; order is kept. */
export function parseOwnAddresses(v: unknown): string[] | null {
  const parts = typeof v === 'string' ? v.split(/[,\s]+/) : Array.isArray(v) ? v : null;
  if (!parts) return null;
  const out: string[] = [];
  for (const p of parts) {
    if (typeof p !== 'string') return null;
    let s = p.trim().toLowerCase();
    if (!s) continue;
    if (s.startsWith('[') && s.endsWith(']')) s = s.slice(1, -1);
    const a = ipv4(s) ?? ipv6(s);
    if (!a) return null;
    if (!out.includes(a)) out.push(a);
  }
  return out.length <= MAX_OWN_ADDRESSES ? out : null;
}

/** one prefix as VPN_PREFIXES has always taken it: the start of an address ("10.8.0.", "fd00:8::") */
const PREFIX_RE = /^[0-9A-Fa-f:.]{1,39}$/;

/** "a, b" or ["a", "b"] → list of prefixes, or null when one is invalid or there are too many */
export function parseVpnPrefixes(v: unknown): string[] | null {
  const parts = typeof v === 'string' ? v.split(',') : Array.isArray(v) ? v : null;
  if (!parts) return null;
  const out: string[] = [];
  for (const p of parts) {
    if (typeof p !== 'string') return null;
    const s = p.trim();
    if (!s) continue;
    if (!PREFIX_RE.test(s) || !/[.:]/.test(s)) return null;
    if (!out.includes(s)) out.push(s);
  }
  return out.length <= MAX_VPN_PREFIXES ? out : null;
}

/** where the edge stands (the live lines end there): a known ISO 3166-1 alpha-2 code, else null */
export function parseHomeCountry(v: unknown): string | null {
  if (typeof v !== 'string' || !/^[A-Za-z]{2}$/.test(v.trim())) return null;
  const cc = v.trim().toUpperCase();
  return ISO_COUNTRIES.includes(cc) ? cc : null;
}

/** a whole number of days 1–3650 (number or digit string), else null */
export function parseKeepDays(v: unknown): number | null {
  const n = typeof v === 'number' ? v : typeof v === 'string' && /^\d{1,4}$/.test(v.trim()) ? Number(v.trim()) : NaN;
  return Number.isInteger(n) && n >= KEEP_DAYS.min && n <= KEEP_DAYS.max ? n : null;
}

/** VPN_PREFIXES from the environment: an invalid entry is skipped on its own, the valid ones stay (at most 20) */
export function envVpnPrefixes(v: string | undefined): string[] {
  const out: string[] = [];
  for (const p of (v ?? '').split(',')) {
    const one = parseVpnPrefixes(p);
    if (one?.length && !out.includes(one[0]) && out.length < MAX_VPN_PREFIXES) out.push(one[0]);
  }
  return out;
}

/** the defaults from the environment (invalid days fall back to 30 / 90; invalid prefixes are skipped one by one) */
export function envDefaults(env: NodeJS.ProcessEnv = process.env): MonitorSettings {
  return {
    vpnPrefixes: envVpnPrefixes(env.VPN_PREFIXES),
    keepRequestsDays: parseKeepDays(env.KEEP_REQUESTS_DAYS ?? '') ?? 30,
    keepEventsDays: parseKeepDays(env.KEEP_EVENTS_DAYS ?? '') ?? 90,
    homeCountry: null, // set in the dashboard only
    ownAddresses: [], // set in the dashboard only
  };
}

/** stored values over the defaults; a stored value that no longer passes the checks is ignored */
export function readMonitorSettingsFrom(get: (key: string) => string | null, env: NodeJS.ProcessEnv = process.env): MonitorSettings & { stored: Record<MonitorField, boolean> } {
  const d = envDefaults(env);
  const vpn = get(MONITOR_KEYS.vpnPrefixes);
  const req = get(MONITOR_KEYS.keepRequestsDays);
  const ev = get(MONITOR_KEYS.keepEventsDays);
  const home = get(MONITOR_KEYS.homeCountry);
  const own = get(MONITOR_KEYS.ownAddresses);
  const ownP = own === null ? null : parseOwnAddresses(own);
  const homeP = home === null ? null : parseHomeCountry(home);
  const vpnP = vpn === null ? null : parseVpnPrefixes(vpn);
  const reqP = req === null ? null : parseKeepDays(req);
  const evP = ev === null ? null : parseKeepDays(ev);
  return {
    vpnPrefixes: vpnP ?? d.vpnPrefixes,
    keepRequestsDays: reqP ?? d.keepRequestsDays,
    keepEventsDays: evP ?? d.keepEventsDays,
    homeCountry: homeP ?? d.homeCountry,
    ownAddresses: ownP ?? d.ownAddresses,
    stored: { vpnPrefixes: vpnP !== null, keepRequestsDays: reqP !== null, keepEventsDays: evP !== null, homeCountry: homeP !== null, ownAddresses: ownP !== null },
  };
}

export class MonitorSettingsError extends Error {
  field: MonitorField;
  constructor(field: MonitorField) { super(`invalid ${field}`); this.field = field; }
}

/** checks a (partial) update from the browser; null for a field = back to the default. Unknown keys are ignored. */
export function checkMonitorUpdate(input: unknown): Partial<Record<MonitorField, string | null>> {
  const out: Partial<Record<MonitorField, string | null>> = {};
  if (!input || typeof input !== 'object' || Array.isArray(input)) return out;
  const b = input as Record<string, unknown>;
  if (Object.hasOwn(b, 'vpnPrefixes')) {
    if (b.vpnPrefixes === null) out.vpnPrefixes = null;
    else { const p = parseVpnPrefixes(b.vpnPrefixes); if (!p) throw new MonitorSettingsError('vpnPrefixes'); out.vpnPrefixes = p.join(','); }
  }
  for (const k of ['keepRequestsDays', 'keepEventsDays'] as const) {
    if (!Object.hasOwn(b, k)) continue;
    if (b[k] === null) { out[k] = null; continue; }
    const n = parseKeepDays(b[k]);
    if (n === null) throw new MonitorSettingsError(k);
    out[k] = String(n);
  }
  if (Object.hasOwn(b, 'homeCountry')) {
    if (b.homeCountry === null) out.homeCountry = null;
    else { const cc = parseHomeCountry(b.homeCountry); if (!cc) throw new MonitorSettingsError('homeCountry'); out.homeCountry = cc; }
  }
  if (Object.hasOwn(b, 'ownAddresses')) {
    // an empty list removes the setting (the default is "none" anyway)
    if (b.ownAddresses === null) out.ownAddresses = null;
    else { const a = parseOwnAddresses(b.ownAddresses); if (!a) throw new MonitorSettingsError('ownAddresses'); out.ownAddresses = a.length ? a.join(',') : null; }
  }
  return out;
}

