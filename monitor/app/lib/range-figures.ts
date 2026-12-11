// The figures next to the menu entries (Requests, Firewall, Errors) and on the phone navigation, for every time range
// at once. The menu is part of the layout, which Next.js does not render again when only ?r= changes – so the layout
// hands all four sets to the browser and the menu shows the one of the range in the address (24 h without one, as
// on every page). Long ranges read the hourly sums (lib/rollup.ts requestSource), never every request line.
// Takes the database handle first and imports with .ts, so the tests can load it without the app.
import type { DatabaseSync } from 'node:sqlite';
import { requestSource } from './rollup.ts';

export interface RangeFigures {
  requests: number;
  /** turned away by nginx (444, 429, TLS without a server name) */
  rejected: number;
  /** countries (two capital letters; LAN, VPN and unknown left out) */
  countries: number;
  /** requests the WAF blocked (403) */
  waf: number;
  /** nginx errors (error and worse, without ModSecurity lines) plus requests answered with 5xx */
  errors: number;
}

export function rangeFigures(d: DatabaseSync, from: number, to: number): RangeFigures {
  const s = requestSource(d, from, to);
  const r = d.prepare(`SELECT COALESCE(SUM(total), 0) AS requests, COALESCE(SUM(rejected), 0) AS rejected, COALESCE(SUM(s5xx), 0) AS s5xx,
      COUNT(DISTINCT CASE WHEN cc GLOB '[A-Z][A-Z]' THEN cc END) AS countries FROM ${s.sql}`).get(...s.params) as
    { requests: number; rejected: number; s5xx: number; countries: number };
  const waf = (d.prepare('SELECT COUNT(DISTINCT unique_id) AS n FROM waf WHERE http_code = 403 AND ts >= ? AND ts < ?').get(from, to) as { n: number }).n;
  const errs = (d.prepare("SELECT COUNT(*) AS n FROM nginx_errors WHERE modsec = 0 AND level IN ('error','crit','alert','emerg') AND ts >= ? AND ts < ?")
    .get(from, to) as { n: number }).n;
  return { requests: r.requests, rejected: r.rejected, countries: r.countries, waf, errors: errs + r.s5xx };
}
