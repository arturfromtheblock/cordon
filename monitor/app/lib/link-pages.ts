// The public link pages (/invite, /reset): { step: 'check', token } shows e-mail and role, { step: 'accept', token,
// password } sets the password and signs in – under the dashboard's own domain (Settings › Access) it answers with a one-time
// token instead: there a passkey is created first, a password opens nothing. Same origin only; an unusable link counts as a failure of the client
// address (same limit as sign-in), so tokens cannot be guessed.
import { headers } from 'next/headers';
import { audit } from './audit';
import { clientIp, createSession, failureDelay, recordFailure, requestVia, sameOrigin, tooManyFailures } from './auth';
import { createAccessLink } from './access';
import { db } from './db';
import { passwordProblem } from './password-rules';
import { body, errorResponse, fail, str } from './route-input';
import { getT } from './i18n/server';
import { isDemo } from './demo-flag';
import { tm } from './messages';
import { peekToken, redeemInvite, redeemReset, TokenError } from './tokens';

export async function linkStep(kind: 'invite' | 'reset', req: Request): Promise<Response> {
  const h = await headers();
  const { t } = await getT(); // no session yet: the browser's language
  if (!sameOrigin(h)) return fail(t('err.api.origin'), 403);
  if (isDemo()) return fail(t('demo.blocked'), 403);
  const ip = await clientIp();
  if (tooManyFailures(null, ip)) return fail(t('err.api.tooManyFailed'), 429);
  const b = await body(req);
  if (b.step !== 'check' && b.step !== 'accept') return fail(t('err.api.unknownStep'));
  const token = str(b.token, 200) ?? '';
  // no audit row for unusable links: they are rate-limited per address and counted in login_failures instead
  const invalid = async () => {
    recordFailure('link', ip);
    await failureDelay();
    return fail(t('link.invalid'), 400);
  };
  const d = db();
  const open = peekToken(d, kind, token);
  if (!open) return invalid();
  if (b.step === 'check') return Response.json({ email: open.email, role: open.role });

  const password = str(b.password, 200);
  if (password === null) return fail(t('err.api.invalidPassword'));
  // checked here so the rule text reaches the page (redeem* throws a plain Error for it)
  const problem = passwordProblem(password, open.email);
  if (problem) return fail(tm(t, problem));
  try {
    const { userId } = kind === 'invite' ? redeemInvite(d, token, password) : redeemReset(d, token, password);
    audit(open.email, kind === 'invite' ? 'Invitation accepted' : 'Password reset completed', null, null, true);
    const via = await requestVia();
    if (via) return Response.json({ ok: true, enroll: createAccessLink(d, { userId, host: via }).token });
    await createSession(userId, h.get('user-agent'), ip, 'password');
    return Response.json({ ok: true });
  } catch (e) {
    if (e instanceof TokenError && e.code === 'invalid') return invalid(); // used or revoked since the check above
    return errorResponse(e, kind, t);
  }
}
