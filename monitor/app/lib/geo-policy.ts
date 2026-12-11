// Country filter: either only the listed countries are allowed ("allow") or all except the listed ones ("block").
// The monitor checks the choice here, the control agent checks it again and writes control/geo.policy; the nginx
// container (geo-update.sh) downloads the country networks and writes geo/allow.conf. Pure – tested in test/geo-policy.test.ts.
import { ISO_COUNTRIES } from './iso-countries.ts';
import { KeyedError } from './messages.ts';

export const GEO_MODES = ['allow', 'block'] as const;
export type GeoMode = (typeof GEO_MODES)[number];
export interface GeoPolicy { mode: GeoMode; countries: string[] }
export const MAX_GEO_COUNTRIES = 250;
const KNOWN = new Set(ISO_COUNTRIES);

export class GeoPolicyError extends KeyedError {}

/** input from the browser → checked policy; throws GeoPolicyError with a message for the user */
export function validateGeoPolicy(raw: unknown): GeoPolicy {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) throw new GeoPolicyError('err.geo.missing');
  const r = raw as Record<string, unknown>;
  if (!(GEO_MODES as readonly unknown[]).includes(r.mode)) throw new GeoPolicyError('err.geo.mode');
  if (!Array.isArray(r.countries)) throw new GeoPolicyError('err.geo.listMissing');
  if (r.countries.length > MAX_GEO_COUNTRIES) throw new GeoPolicyError('err.geo.max', { max: MAX_GEO_COUNTRIES });
  const set = new Set<string>();
  for (const c of r.countries) {
    if (typeof c !== 'string' || !/^[A-Za-z]{2}$/.test(c)) throw new GeoPolicyError('err.geo.twoLetters');
    const cc = c.toUpperCase();
    if (!KNOWN.has(cc)) throw new GeoPolicyError('err.geo.unknown', { cc });
    set.add(cc);
  }
  const countries = [...set].sort();
  const mode = r.mode as GeoMode;
  // an empty allow list would leave only the own network and VPN – the application would be unreachable from outside
  if (mode === 'allow' && countries.length === 0) throw new GeoPolicyError('err.geo.allowOne');
  return { mode, countries };
}

/** the file the agent writes (control/geo.policy) – two plain lines the shell script can read without a parser */
export function renderGeoPolicy(p: GeoPolicy): string {
  return `# Country filter – written by Cordon (Settings → Countries). Changes here are overwritten.\nmode=${p.mode}\ncountries=${p.countries.join(' ')}\n`;
}

/** control/geo.policy → policy; null when missing or not in the expected form */
export function parseGeoPolicy(text: string | null | undefined): GeoPolicy | null {
  if (!text) return null;
  const mode = /^mode=(allow|block)$/m.exec(text)?.[1] as GeoMode | undefined;
  const list = /^countries=((?:[A-Z]{2}(?: [A-Z]{2})*)?)$/m.exec(text);
  if (!mode || !list) return null;
  const countries = list[1] ? list[1].split(' ') : [];
  if (countries.length > MAX_GEO_COUNTRIES || (mode === 'allow' && !countries.length)) return null;
  return { mode, countries };
}

export interface GeoApplied { mode: GeoMode | 'open'; countries: string[]; updated: string | null }
/**
 * First line of geo/allow.conf → what nginx actually uses. geo-update.sh writes
 * "# allowed countries: DE AT – updated 2026-10-26 10:00" or "# blocked countries: … – updated …";
 * the fail-open seed of the entrypoint means: no list loaded yet, everything open.
 */
export function parseGeoHeader(line: string | null | undefined): GeoApplied | null {
  if (!line) return null;
  if (/^(# (cordon|edge): fail-open seed|0\.0\.0\.0\/0 1;$)/.test(line)) return { mode: 'open', countries: [], updated: null };
  const m = /^# (allowed|blocked) countries: ([A-Z ]*?)\s*(?:– updated (.+))?$/.exec(line.trim());
  if (!m) return null;
  const countries = m[2].trim() ? m[2].trim().split(/\s+/).filter((c) => /^[A-Z]{2}$/.test(c)) : [];
  return { mode: m[1] === 'allowed' ? 'allow' : 'block', countries, updated: m[3]?.trim() || null };
}

/** true when nginx already uses exactly this policy */
export function geoApplied(p: GeoPolicy, a: GeoApplied | null): boolean {
  return !!a && a.mode === p.mode && a.countries.join(' ') === p.countries.join(' ');
}

/** the filter that counts right now: the one chosen in the monitor, else the one the edge reports (set in .env);
 *  null while neither is known – then a single country cannot be added or removed */
export function effectiveGeoPolicy(chosen: GeoPolicy | null, applied: GeoApplied | null): GeoPolicy | null {
  if (chosen) return chosen;
  if (applied && applied.mode !== 'open' && (applied.mode === 'block' || applied.countries.length)) return { mode: applied.mode, countries: [...applied.countries].sort() };
  return null;
}

/** true when visitors from this country get no answer under the policy */
export function geoBlocks(p: GeoPolicy, cc: string): boolean {
  return p.mode === 'block' ? p.countries.includes(cc) : !p.countries.includes(cc);
}

/**
 * One country blocked or let through again (the country card on the map): the policy with that one change. In block
 * mode the country joins or leaves the list, in allow mode the other way round. The result is checked like any other
 * policy – the last allowed country cannot be blocked this way.
 */
export function withCountry(p: GeoPolicy, country: unknown, block: boolean): GeoPolicy {
  if (typeof country !== 'string' || !/^[A-Za-z]{2}$/.test(country)) throw new GeoPolicyError('err.geo.twoLetters');
  const cc = country.toUpperCase();
  if (!KNOWN.has(cc)) throw new GeoPolicyError('err.geo.unknown', { cc });
  const listed = (p.mode === 'block') === block;
  const countries = listed ? [...p.countries, cc] : p.countries.filter((c) => c !== cc);
  if (p.mode === 'allow' && !countries.length) throw new GeoPolicyError('err.geo.lastAllowed');
  return validateGeoPolicy({ mode: p.mode, countries });
}
