// What the user-agent rules and the bot check did with a request (access log uar= / bot=, v0.14.0), for the badges of
// the request lists and for the figures. A 444 with uar=1 was closed by a user-agent rule,
// one with uar=3 by Cordon's own list of attack tools. A 403 the bot check sent
// (check page, refusal without page, forged solution) is the edge's own answer: not a WAF block, not the application's
// refusal and not a server error. Pure, no imports besides types – tested in test/request-mark.test.ts.
import type { TKey } from './i18n/index.ts';

export type RequestMark = 'attackTool' | 'userAgent' | 'checked' | 'checkFailed' | 'checkPassed';

/** the mark of a request, or null for none */
export function requestMark(status: number, uar: number | null | undefined, bot: string | null | undefined): RequestMark | null {
  if (bot === 'p') return 'checkPassed';
  if (bot === 'f') return 'checkFailed';
  if (bot === 'c' || bot === 'd') return 'checked';
  if (status === 444 && uar === 1) return 'userAgent';
  if (status === 444 && uar === 3) return 'attackTool';
  return null;
}

/** badge class (existing tones of .badge), label and hover text of a mark */
export const MARK_VIEW: Readonly<Record<RequestMark, { tone: string; label: TKey; hint: TKey }>> = {
  attackTool: { tone: 'rej', label: 'rq.mark.attackTool', hint: 'rq.mark.attackToolHint' },
  userAgent: { tone: 'rej', label: 'rq.mark.userAgent', hint: 'rq.mark.userAgentHint' },
  checked: { tone: 'info', label: 'rq.mark.checked', hint: 'rq.mark.checkedHint' },
  checkFailed: { tone: 'warn', label: 'rq.mark.checkFailed', hint: 'rq.mark.checkFailedHint' },
  checkPassed: { tone: 'ok', label: 'rq.mark.checkPassed', hint: 'rq.mark.checkPassedHint' },
};

/** hover text of "checked": the check page was shown (c) or the request was refused without one (d: not a page view) */
export const checkedHint = (bot: string | null | undefined): TKey => (bot === 'd' ? 'rq.mark.refusedHint' : 'rq.mark.checkedHint');

/** true for a 403 the bot check sent itself – its status badge is neutral, not the WAF colour */
export const isBotAnswer = (status: number, bot: string | null | undefined) => status === 403 && (bot === 'c' || bot === 'd' || bot === 'f');

/** SQL: rejected by nginx – probe path/country/ban/user-agent rule (444), rate limit (429), TLS without domain name ("- - -" 400) */
export const REJECTED = `(status IN (444, 429) OR (status = 400 AND method IS NULL))`;

/** SQL: closed because of its user agent – by a rule (1) or by the list of attack tools (3) */
export const UA_CLOSED = '(status = 444 AND uar IN (1, 3))';

/** SQL: a 403 that is not the bot check's own answer (the WAF's block or the application's refusal). `bot` is NULL on
 *  every line without a bot check, so the condition also holds for rows stored before the column existed. */
export const BLOCKED_403 = `(status = 403 AND (bot IS NULL OR bot NOT IN ('c', 'd', 'f')))`;
