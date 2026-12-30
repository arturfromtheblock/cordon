// Sections of the dashboard and how the phone navigations group them. Pure – tested in test/nav.test.ts.
import type { Permission } from './permissions.ts';
import type { TKey } from './i18n/en.ts';

export type IconName = 'chevron' | 'radar' | 'traffic' | 'shield' | 'control' | 'bans' | 'more' | 'search' | 'globe' | 'alert' | 'list'
  | 'gear' | 'fw' | 'lock' | 'wrench' | 'restart' | 'x' | 'unlock' | 'sites' | 'info' | 'check';

/** labelKey = i18n key of the name – show t(labelKey) */
export interface Section { href: string; labelKey: TKey; icon: IconName; group: 'watch' | 'defend' | 'admin' }
export const SECTIONS: Section[] = [
  { href: '/', labelKey: 'nav.overview', icon: 'radar', group: 'watch' },
  { href: '/requests', labelKey: 'nav.requests', icon: 'traffic', group: 'watch' },
  { href: '/countries', labelKey: 'nav.countries', icon: 'globe', group: 'watch' },
  { href: '/errors', labelKey: 'nav.errors', icon: 'alert', group: 'watch' },
  { href: '/firewall', labelKey: 'nav.firewall', icon: 'fw', group: 'defend' },
  { href: '/bans', labelKey: 'nav.bans', icon: 'bans', group: 'defend' },
  { href: '/threat-lists', labelKey: 'nav.threatLists', icon: 'list', group: 'defend' },
  { href: '/allowlist', labelKey: 'nav.allowlist', icon: 'list', group: 'defend' },
  { href: '/control', labelKey: 'nav.control', icon: 'control', group: 'defend' },
  { href: '/sites', labelKey: 'nav.sites', icon: 'sites', group: 'defend' },
  { href: '/settings', labelKey: 'nav.settings', icon: 'gear', group: 'admin' },
];

export type HubKey = 'overview' | 'traffic' | 'defense' | 'control';
export interface Hub { key: HubKey; labelKey: TKey; icon: IconName; pages: string[] }
/** "Four hubs": eleven pages in four places; the first page is where the tab leads */
export const HUBS: Hub[] = [
  { key: 'overview', labelKey: 'nav.overview', icon: 'radar', pages: ['/'] },
  { key: 'traffic', labelKey: 'nav.hubTraffic', icon: 'traffic', pages: ['/requests', '/countries', '/errors'] },
  { key: 'defense', labelKey: 'nav.hubDefense', icon: 'shield', pages: ['/firewall', '/bans', '/threat-lists', '/allowlist'] },
  { key: 'control', labelKey: 'nav.control', icon: 'control', pages: ['/control', '/sites', '/settings'] },
];

/** is the page at path the section href (or below it)? "/" only matches itself */
export const isActive = (path: string, href: string) => (href === '/' ? path === '/' : path === href || path.startsWith(`${href}/`));

/** the hub a page belongs to; an IP page counts as Defense (that is where one goes after a look-up) */
export function hubOf(path: string): Hub | null {
  if (path.startsWith('/ip/')) return HUBS.find((h) => h.key === 'defense')!;
  return HUBS.find((h) => h.pages.some((p) => isActive(path, p))) ?? null;
}

export const sectionOf = (href: string) => SECTIONS.find((s) => s.href === href)!;

/** an IP address typed into a search field → the IP page, or null if it cannot be one (the page checks it again) */
export function ipHref(raw: string): string | null {
  const ip = raw.trim();
  const v4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/.test(ip);
  const v6 = ip.includes(':') && ip.length <= 45 && /^[0-9a-fA-F:.]+$/.test(ip) && (ip.match(/::/g) ?? []).length <= 1;
  return v4 || v6 ? `/ip/${encodeURIComponent(ip.toLowerCase())}` : null;
}

/** 15300 → "15.3k" (de: "15,3k") – short figures for tiles */
export function compact(v: number, locale: 'en' | 'de' = 'en'): string {
  const dec = (s: string) => (locale === 'de' ? s.replace('.', ',') : s);
  if (v < 10000) return v.toLocaleString(locale === 'de' ? 'de-DE' : 'en-GB');
  if (v < 1_000_000) return dec(`${(v / 1000).toFixed(v < 100000 ? 1 : 0).replace(/\.0$/, '')}k`);
  return dec(`${(v / 1_000_000).toFixed(1).replace(/\.0$/, '')}M`);
}

/** Entries of the phone quick-action sheet ("Act now") and the permission each needs (same keys as CONTROL_NEED) */
export type QuickActionKey = 'ban' | 'threat_lists' | 'maintenance' | 'restart' | 'lockdown';
const QUICK_NEED: { key: QuickActionKey; need: Permission }[] = [
  { key: 'ban', need: 'bans' },
  { key: 'threat_lists', need: 'threat_lists' },
  { key: 'maintenance', need: 'modes' },
  { key: 'restart', need: 'services' },
  { key: 'lockdown', need: 'modes' },
];
/** the quick actions the person may use, in sheet order; empty = no quick-action button */
export function quickActions(perms: readonly string[]): QuickActionKey[] {
  const has = new Set(perms);
  return QUICK_NEED.filter((q) => has.has(q.need)).map((q) => q.key);
}
