// What finally happened to a request that matched a WAF rule. Pure – tested in test/waf.test.ts.
// ModSecurity only knows its own decision (403 or not). nginx may still close the request afterwards
// (444: probe path, unknown host, ban, country), so the status from the access log decides when it is known.
import { makeT, type T } from './i18n/index.ts';

export type WafOutcome = 'blocked' | 'dropped' | 'limited' | 'rejected' | 'passed' | 'logged';

/** Access log statuses that mean "nginx answered itself, the application never saw the request" */
export const CORDON_REJECT_STATUSES = [444, 429, 400] as const;

export function wafOutcome(httpCode: number | null, edgeStatus: number | null): WafOutcome {
  if (httpCode === 403 || edgeStatus === 403) return 'blocked';
  if (edgeStatus === 444) return 'dropped';
  if (edgeStatus === 429) return 'limited';
  if (edgeStatus === 400) return 'rejected';
  if (edgeStatus !== null) return 'passed';
  return 'logged';
}

/** Badge text and hover text of an outcome, in the language of `t` */
export function wafOutcomeLabel(o: WafOutcome, t: T['t'] = makeT('en').t): string {
  return t(`waf.${o}`);
}
export function wafOutcomeHint(o: WafOutcome, t: T['t'] = makeT('en').t): string {
  return t(`waf.${o}Hint`);
}
