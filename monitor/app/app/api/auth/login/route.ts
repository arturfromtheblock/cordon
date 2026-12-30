import { headers } from 'next/headers';
import { accountJustPaused, checkCredentials, clientIp, createSession, failureDelay, requestVia, sameOrigin, tooManyFailures } from '@/lib/auth';
import { audit } from '@/lib/audit';
import { getT } from '@/lib/i18n/server';

export const access = 'public';

export async function POST(req: Request) {
  const h = await headers();
  const { t } = await getT(); // not signed in: the browser's language
  if (!sameOrigin(h)) return Response.json({ error: t('err.api.origin') }, { status: 403 });
  // the dashboard's own domain opens with a passkey only; no password is even looked at there
  if (await requestVia()) return Response.json({ error: t('err.access.passkeyOnly') }, { status: 403 });
  const body = (await req.json().catch(() => ({}))) as { email?: unknown; password?: unknown };
  const email = typeof body.email === 'string' ? body.email.trim().slice(0, 200) : '';
  const password = typeof body.password === 'string' ? body.password.slice(0, 200) : '';
  if (!email || !password) return Response.json({ error: t('err.api.loginEmpty') }, { status: 400 });
  const ip = await clientIp();
  if (tooManyFailures(email, ip)) return Response.json({ error: t('err.api.tooManyFailed') }, { status: 429 });
  const u = checkCredentials(email, password, ip);
  if (!u || u === 'disabled' || u === 'passkey') {
    // the refusal of a disabled account or a missing passkey is already logged by checkCredentials ('Sign-in refused (…)')
    if (!u) audit(email.toLowerCase(), 'Sign-in failed', ip === '-' ? null : ip, null, false);
    // the account's password sign-in is paused from now on (lib/login-limit.ts) – once per pause, not per refusal
    if (accountJustPaused(email)) audit(email.toLowerCase(), 'Sign-in paused (too many failures)', null, null, false, '20 failures in 15 minutes from any address; passkeys and the last sign-in address still work');
    await failureDelay();
    return Response.json({ error: t('err.api.loginWrong') }, { status: 401 });
  }
  await createSession(u.id, h.get('user-agent'), ip, 'password');
  audit(u.email, 'Signed in', ip === '-' ? null : ip, null, true);
  return Response.json({ ok: true, mustChange: !!u.must_change });
}
