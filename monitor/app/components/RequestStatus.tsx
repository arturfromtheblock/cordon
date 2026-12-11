// Status cell of a request line (Requests, Overview › Latest requests): the status code, "allowlisted", and what the
// user-agent rules or the bot check did with it (lib/request-mark.ts). No hooks – usable in server components.
// The code itself looks like the template's status codes (codeClass); the bot check's 403 is a plain 4xx there.
import { checkedHint, MARK_VIEW, requestMark } from '@/lib/request-mark';
import type { T } from '@/lib/i18n';

export function RequestStatus({ status, allow, uar, bot, t }: { status: number; allow: string | null; uar: number | null; bot: string | null; t: T['t'] }) {
  const mark = requestMark(status, uar, bot);
  const view = mark ? MARK_VIEW[mark] : null;
  return (
    <>
      {/* the bot check's own 403 is not a WAF block: neutral instead of the WAF colour */}
      <span className={`code-b ${codeClass(status)}`}>{status}</span>
      {allow ? <> <span className="badge info" title={t('rq.allowlistTitle', { flags: allow })}>{t('rq.allowlisted')}</span></> : null}
      {view ? <> <span className={`badge ${view.tone}`} title={t(mark === 'checked' ? checkedHint(bot) : view.hint)}>{t(view.label)}</span></> : null}
    </>
  );
}

/** status code look (design v7 template): 2xx hairline, 4xx mist, 444 ink, 5xx ink ring */
export function codeClass(status: number): string {
  return status === 444 ? 's444' : status >= 500 ? 's5' : status >= 400 ? 's4' : 's2';
}
