// Request-side parts shared by the admin routes of user management: the password step-up with its audit row and
// the optional e-mail delivery of invitation/reset links. Input checks and error answers live in lib/route-input.ts.
import { passwordOk } from './auth';
import { audit } from './audit';
import { readInviteSettings, smtpForSending } from './invite-settings';
import { sendInvite, type MailCategory } from './mail';
import { stepUpSkip } from './stepup-store';
import type { StepUpArea } from './stepup';
import { fail, str } from './route-input';
import type { Translate } from './messages';
import type { TKey } from './i18n';

/** Checks the actor's password for a sensitive action. Returns null when it is right; otherwise writes the refused
 *  audit row (detail 'password') and returns the 403 answer. */
export function stepUp(u: { id: number; email: string }, pw: unknown, label: string, target: string | null, t: Translate, area?: StepUpArea): Response | null {
  // area: the prompt can be switched off for it (Settings › System); people, roles, passkeys and the invitation settings pass none and always ask
  if (area && stepUpSkip().includes(area)) return null;
  const password = str(pw, 200);
  if (password !== null && passwordOk(u.id, password)) return null;
  audit(u.email, label, target, null, false, 'password');
  return fail(t('err.api.wrongPassword'), 403);
}

/** Sends the link by e-mail when the delivery is 'link_mail'. mailed = a mail actually went out; mailError = the
 *  client note when sending failed. The link itself is always shown to the admin, so a mail failure never fails the
 *  request. */
export async function deliverLink(
  kind: 'invite' | 'reset', to: string, link: string, meta: { by: string; role: string | null; expiresAt: number },
  t: Translate, mailT: Translate = t,
): Promise<{ mailed: boolean; mailError?: string }> {
  if (readInviteSettings().delivery !== 'link_mail') return { mailed: false };
  const r = await sendInvite(smtpForSending(), to, link, kind, meta, undefined, mailT);
  return r.ok ? { mailed: true } : { mailed: false, mailError: mailErrorText(t, r.category) };
}

const CAT_KEY = {
  connection: 'err.mail.cat.connection', tls: 'err.mail.cat.tls', auth: 'err.mail.cat.auth', rejected: 'err.mail.cat.rejected',
  not_configured: 'err.mail.cat.notConfigured',
} as const satisfies Record<MailCategory, TKey>;

/** The client note for a failed send; the category says what went wrong without SMTP details */
export function mailErrorText(t: Translate, category: MailCategory): string {
  return t('err.mail.notSent', { reason: t(CAT_KEY[category]) });
}
