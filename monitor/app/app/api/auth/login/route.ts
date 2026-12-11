import { headers } from 'next/headers';
import { checkCredentials, clientIp, createSession, failureDelay, sameOrigin, tooManyFailures } from '@/lib/auth';
import { audit } from '@/lib/audit';
import { getT } from '@/lib/i18n/server';

export const access = 'public';

export async function POST(req: Request) {
  const h = await headers();
  const { t } = await getT(); // not signed in: the browser's language
  if (!sameOrigin(h)) return Response.json({ error: t('err.api.origin') }, { status: 403 });
  const body = (await req.json().catch(() => ({}))) as { email?: unknown; password?: unknown };
  const email = typeof body.email === 'string' ? body.email.trim().slice(0, 200) : '';
  const password = typeof body.password === 'string' ? body.password.slice(0, 200) : '';
  if (!email || !password) return Response.json({ error: t('err.api.loginEmpty') }, { status: 400 });
  const ip = await clientIp();
  if (tooManyFailures(email, ip)) return Response.json({ error: t('err.api.tooManyFailed') }, { status: 429 });
  const u = checkCredentials(email, password, ip);
  if (!u || u === 'disabled') {
    // a disabled account's refusal is already logged by checkCredentials ('Sign-in refused (disabled)')
    if (!u) audit(email.toLowerCase(), 'Sign-in failed', ip === '-' ? null : ip, null, false);
    await failureDelay();
    return Response.json({ error: t('err.api.loginWrong') }, { status: 401 });
  }
  await createSession(u.id, h.get('user-agent'), ip);
  audit(u.email, 'Signed in', null, null, true);
  return Response.json({ ok: true, mustChange: !!u.must_change });
}
