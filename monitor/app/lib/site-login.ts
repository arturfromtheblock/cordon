// Sign-in in front of a site (Settings › App sign-in): login addresses (sites of kind "login") and what a protected site
// asks for. No imports, so the browser can load it; the checks themselves are in lib/sites.ts and in the control agent.

/** all: everything needs the sign-in except the exact paths in `free`; paths: only what lies under one of `paths` */
export type SiteLogin = { mode: 'all'; free: string[] } | { mode: 'paths'; paths: string[] };

export const LOGIN_MODES = ['all', 'paths'] as const;
export const MAX_LOGIN_PATHS = 20;
export const MAX_LOGIN_SITES = 5;

// suffixes under which strangers register names: browsers accept no cookie for them (and the sign-in service refuses to
// start with one). Same lists as control/site-login.mjs. Not the whole public suffix list, only the usual ones: "co.uk", "com.au" … and dynamic DNS names
const SHARED_2ND = new Set(['ac', 'co', 'com', 'edu', 'gob', 'gov', 'gv', 'mil', 'net', 'org']);
const SHARED = new Set(['dedyn.io', 'duckdns.org', 'dynv6.net', 'ddns.net', 'ddnss.de', 'dnshome.de', 'dyndns.org', 'freeddns.org', 'goip.de',
  'home-webserver.de', 'hopto.org', 'i234.me', 'mooo.com', 'myds.me', 'myfritz.net', 'myqnapcloud.com', 'no-ip.org', 'selfhost.eu', 'spdns.de', 'spdns.eu',
  'synology.me', 'zapto.org', 'github.io', 'pages.dev', 'workers.dev', 'or.at', 'or.jp', 'ne.jp', 'go.jp', 'or.kr']);

/** a login address covers its parent domain: login.example.com → example.com; null when that is no domain of one's own */
export function coversOf(host: string): string | null {
  const parent = host.slice(host.indexOf('.') + 1);
  if (!host.includes('.') || !parent.includes('.') || SHARED.has(parent)) return null;
  const l = parent.split('.');
  return l.length === 2 && l[1].length === 2 && SHARED_2ND.has(l[0]) ? null : parent;
}
/** the domain itself or a name below it */
export const isUnder = (host: string, covers: string) => host === covers || host.endsWith(`.${covers}`);

export interface LoginAddress { site: string; host: string; covers: string; enabled: boolean }
interface SiteLike { id: string; enabled: boolean; domains: string[]; kind?: 'login' | 'dashboard'; login?: SiteLogin | null }

export function loginAddresses(sites: readonly SiteLike[]): LoginAddress[] {
  return sites.flatMap((s) => {
    const covers = s.kind === 'login' && s.domains[0] ? coversOf(s.domains[0]) : null;
    return covers ? [{ site: s.id, host: s.domains[0], covers, enabled: s.enabled }] : [];
  });
}

/** the first domain of the list that no enabled login address covers, else null */
export const uncoveredDomain = (domains: readonly string[], list: readonly Pick<LoginAddress, 'covers' | 'enabled'>[]): string | null =>
  domains.find((h) => !list.some((a) => a.enabled && isUnder(h, a.covers))) ?? null;

/** protected sites with a domain that no enabled login address covers */
export function uncoveredSites(sites: readonly SiteLike[]): { site: string; host: string }[] {
  const list = loginAddresses(sites);
  return sites.flatMap((s) => {
    const host = s.login ? uncoveredDomain(s.domains, list) : null;
    return host ? [{ site: s.id, host }] : [];
  });
}
