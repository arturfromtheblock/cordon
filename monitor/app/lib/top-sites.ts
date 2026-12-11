// What the header shows next to the logo: the one site's domain, or how many sites the edge serves (their first
// domains in the tooltip). Pure, no imports besides types.
import type { Site } from './sites.ts';

export interface TopSites {
  /** 'one': show `domains[0]`; 'many': show the count, list `domains` in the tooltip */
  kind: 'one' | 'many';
  count: number;
  /** first domain of each enabled site, in the order of sites.json (at most `max`) */
  domains: string[];
  /** enabled sites beyond the listed ones */
  more: number;
}

/** enabled sites → header text; null when there is none (the caller falls back to the domain from .env) */
export function topSites(sites: readonly Pick<Site, 'enabled' | 'domains'>[] | null, max = 8): TopSites | null {
  const on = (sites ?? []).filter((s) => s.enabled && s.domains.length);
  if (!on.length) return null;
  const domains = on.slice(0, max).map((s) => s.domains[0]);
  return { kind: on.length === 1 ? 'one' : 'many', count: on.length, domains, more: on.length - domains.length };
}
