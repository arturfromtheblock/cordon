import { apiUser, currentSessionId, passwordOk, passwordProblem, setPassword, verifyPassword, stillAllowed } from '@/lib/auth';
import { audit } from '@/lib/audit';
import { db, get } from '@/lib/db';
import { getT } from '@/lib/i18n/server';
import { tm } from '@/lib/messages';
import { signOutOthers } from '@/lib/users-admin';

export async function POST(req: Request) {
  const u = await apiUser({ need: null, allowMustChange: true });
  if (u instanceof Response) return u;
  const { t } = await getT();
  const body = (await req.json().catch(() => ({}))) as { password?: unknown; current?: unknown };
  const again = await stillAllowed(u, { need: null, allowMustChange: true });
  if (again instanceof Response) return again;
  const pw = typeof body.password === 'string' ? body.password : '';
  // for the mandatory change right after sign-in the fresh session is enough, otherwise the old password is required
  if (!u.must_change && !passwordOk(u.id, typeof body.current === 'string' ? body.current : '')) {
    return Response.json({ error: t('err.api.wrongPassword') }, { status: 403 });
  }
  // compare with the stored hash directly – passwordOk would count the (expected) mismatch as a failed step-up attempt
  const old = get<{ pw_hash: string }>('SELECT pw_hash FROM users WHERE id = ?', u.id);
  if (u.must_change && ((!!process.env.ADMIN_INITIAL_PASSWORD && pw === process.env.ADMIN_INITIAL_PASSWORD) || (!!old && pw.length <= 200 && verifyPassword(pw, old.pw_hash)))) {
    return Response.json({ error: t('err.api.passwordSame') }, { status: 400 });
  }
  const problem = passwordProblem(pw, u.email);
  if (problem) return Response.json({ error: tm(t, problem) }, { status: 400 });
  // also invalidates open reset links (e.g. passkey sign-in after an admin reset, then this must_change dialog)
  setPassword(u.id, pw);
  // end all other sessions of this user
  signOutOthers(db(), u.id, await currentSessionId());
  audit(u.email, 'Password changed', null, null, true);
  return Response.json({ ok: true });
}
