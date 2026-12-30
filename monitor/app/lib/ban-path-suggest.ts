// From a request somebody made (WAF hit, tried path) to the ban path that would catch it: which pattern to offer, and the
// answer to "can this path be banned" for a table of requests. Pure – the page (server) and the dialog (browser) share
// it. Tested in test/ban-path-suggest.test.ts.
import { banPathHits, banPathProblem, type BanPathRule } from './ban-paths.ts';
import type { BpStop } from './ban-path-check.ts';

/** a decoded path (uriPath) as a ban path, or null when none can stand for it: the start page and other ordinary paths,
 *  characters a pattern cannot hold, a "*" that was part of the request (it would act as a placeholder) */
export function banCandidate(path: string): string | null {
  return path.includes('*') || banPathProblem({ path }) !== null ? null : path;
}

/** a WAF hit whose match lies in the requested path itself (config.json, .env …), not in a parameter, cookie, header or
 *  the method: there the path may well be an ordinary page somebody attacked. Only the first kind is offered in one go. */
export const pathHit = (data: string | null): boolean => {
  // the text in front of "found within" is the visitor's own: with a second one in it nobody can tell which is ModSecurity's
  const all = [...(data ?? '').matchAll(/\bfound within ([A-Z_]*)/g)];
  return all.length > 0 && all.every((m) => /^REQUEST_(?:FILENAME|BASENAME|URI|URI_RAW|LINE)$/.test(m[1]));
};
/** the same question for a tried path: not found or closed without an answer, and nothing passed along */
export const pathProbe = (uri: string, status: number): boolean => (status === 404 || status === 444) && !uri.includes('?');

export interface BanPathChoice { kind: 'exact' | 'anywhere' | 'folder'; path: string }

/** the patterns to offer for a path, narrowest first: exactly this path, the hidden folder it lies in (/a/.git/config →
 *  **\/.git/) or the same file name at any depth (/api/config.json → **\/config.json) */
export function banPathChoices(path: string): BanPathChoice[] {
  const out: BanPathChoice[] = [{ kind: 'exact', path }];
  const segs = path.split('/').filter(Boolean);
  const name = segs[segs.length - 1] ?? '';
  const hidden = segs.slice(0, path.endsWith('/') ? undefined : -1).find((s) => /^\.[A-Za-z0-9]/.test(s));
  const wide: BanPathChoice | null = hidden ? { kind: 'folder', path: `**/${hidden}/` }
    : !path.endsWith('/') && name.includes('.') ? { kind: 'anywhere', path: `**/${name}` } : null;
  if (wide && banPathProblem({ path: wide.path }) === null) out.push(wide);
  return out;
}

/** banned: a rule covers it already · needed: a page of an app or a path entered for a site, cannot be banned ·
 *  answered: an app sent content for it once, the person decides in the dialog · free: nobody needs it */
export type BanPathState = 'banned' | 'needed' | 'answered' | 'free';

export function banPathState(path: string, rules: readonly Pick<BanPathRule, 'path'>[], stop: BpStop | undefined): { state: BanPathState; rule: string | null } {
  const rule = rules.find((r) => banPathHits(r.path, path))?.path ?? null;
  if (rule) return { state: 'banned', rule };
  return { state: !stop ? 'free' : stop.why === 'log' ? 'answered' : 'needed', rule: null };
}
