// From a WAF hit to the narrowest exception that would have let it through: the rule, the path (id-like segments
// suggested as "*") and – when the hit names one – the parameter, cookie or header. Pure and without imports that
// need Node, so the firewall page (server) and the dialog (browser) share it. Tested in test/waf-exception.test.ts.
import { WAF_RULE_RE, WAF_TARGET_RE } from './waf-sets.ts';

const SEGMENT_RE = /^[A-Za-z0-9._~-]+$/;
const MAX_PATH = 200;

/** the variable a hit was found in ("ARGS:q"), when it is one an exception can name; else null.
 *  `data`: "Matched Data: … found within ARGS:q: …"; `matched`: "… against variable `ARGS:q' (Value: …" */
export function hitTarget(data: string | null, matched: string | null): string | null {
  // the text in front of "found within" is the visitor's own: a name counts only when nothing in the line names another one
  const all = data ? [...data.matchAll(/\bfound within ([A-Z_]+(?::[^:\s]+)?)/g)].map((x) => x[1]) : [];
  if (new Set(all).size > 1) return null;
  const m = (data ? /\bfound within ([A-Z_]+:[^:\s]+):/.exec(data) : null) ?? (matched ? /against variable `([A-Z_]+:[^'\s]+)'/.exec(matched) : null);
  return m && WAF_TARGET_RE.test(m[1]) ? m[1] : null;
}

/** a path segment that names one record rather than a place: numbers, UUIDs, long hex or mixed tokens */
function idLike(seg: string): boolean {
  if (/^\d+$/.test(seg)) return true;
  if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(seg)) return true;
  if (/^[0-9a-f]{16,}$/i.test(seg)) return true;
  return seg.length >= 16 && /\d/.test(seg) && /[A-Za-z]/.test(seg) && /^[A-Za-z0-9_-]+$/.test(seg);
}

/** request URI of a hit → the path pattern to suggest ("/api/c/7/notes" → "/api/c/" + "*" + "/notes"), or null when the path has characters a
 *  pattern cannot hold (then only a hand-written pattern can cover it) */
export function suggestPath(uri: string | null): string | null {
  if (typeof uri !== 'string' || uri[0] !== '/') return null;
  const path = uri.split(/[?#]/, 1)[0];
  if (path === '/') return '/';
  if (path.length > MAX_PATH) return null;
  const segs = path.slice(1).split('/');
  const out: string[] = [];
  for (const s of segs) {
    if (!SEGMENT_RE.test(s) || s === '.' || s === '..') return null;
    out.push(idLike(s) ? '*' : s);
  }
  return `/${out.join('/')}`;
}

export const excludable = (rule: string) => WAF_RULE_RE.test(rule);

/** "ARGS:q" → kind and name for the texts of the dialog and the site form */
export function targetParts(target: string): { kind: 'arg' | 'argName' | 'cookie' | 'cookieName' | 'header'; name: string } {
  const i = target.indexOf(':');
  const c = target.slice(0, i), name = target.slice(i + 1);
  return { kind: c === 'ARGS' ? 'arg' : c === 'ARGS_NAMES' ? 'argName' : c === 'REQUEST_COOKIES' ? 'cookie' : c === 'REQUEST_COOKIES_NAMES' ? 'cookieName' : 'header', name };
}

/** does a path pattern ("/a/" + "*" + "/b", "*" = one segment, or "/" alone) match this request path exactly */
export function patternMatches(pattern: string, path: string): boolean {
  if (pattern === '/') return path === '/';
  const a = pattern.slice(1).split('/'), b = path.slice(1).split('/');
  return path[0] === '/' && a.length === b.length && a.every((s, i) => (s === '*' ? b[i] !== '' : s === b[i]));
}

/** is a hit already covered by one of the site's exceptions (same rule, the path matches, and the exception is for
 *  the whole request or for exactly the hit's target) */
export function covered(list: readonly { rule: string; path: string; target: string | null }[], rule: string, uri: string | null, target: string | null): boolean {
  if (typeof uri !== 'string') return false;
  const path = uri.split(/[?#]/, 1)[0];
  return list.some((x) => x.rule === rule && patternMatches(x.path, path) && (x.target === null || x.target === target));
}

/** the day of an ISO date as fixed text ("2026-11-11" → de "11.11.2026"): no clock and no Intl, so server and browser
 *  always agree */
export function isoDay(at: string | null, locale: string): string {
  const m = at ? /^(\d{4})-(\d{2})-(\d{2})T/.exec(at) : null;
  if (!m) return '';
  return locale === 'de' ? `${m[3]}.${m[2]}.${m[1]}` : `${m[1]}-${m[2]}-${m[3]}`;
}

/** the site that serves a host name (exact domain), or null */
export function siteForHost<S extends { id: string; domains: string[] }>(sites: readonly S[], host: string | null): S | null {
  if (typeof host !== 'string' || !host) return null;
  const h = host.toLowerCase().replace(/:\d+$/, '');
  return sites.find((s) => s.domains.includes(h)) ?? null;
}
