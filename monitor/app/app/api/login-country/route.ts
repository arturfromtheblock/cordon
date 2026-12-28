// "Sign-in from a new country" on or off (Settings › Notifications). Admin only, with the password (area "system").
import { apiUser, stillAllowed } from '@/lib/auth';
import { audit } from '@/lib/audit';
import { db } from '@/lib/db';
import { body, errorResponse, fail } from '@/lib/route-input';
import { getT } from '@/lib/i18n/server';
import { passwordFor } from '@/lib/stepup-store';
import { saveLoginCountry } from '@/lib/login-country';
import { learnSignIns } from '@/lib/signins';

const LABEL = 'Sign-ins from new countries changed';

export async function POST(req: Request) {
  const u = await apiUser({ need: 'admin' });
  if (u instanceof Response) return u;
  const { t } = await getT();
  const b = await body(req);
  const again = await stillAllowed(u, { need: 'admin' });
  if (again instanceof Response) return again;
  if (typeof b.enabled !== 'boolean') return fail(t('err.login.invalid'));
  if (!passwordFor('system')(again.id, typeof b.password === 'string' ? b.password : '')) {
    audit(again.email, LABEL, null, null, false, 'password');
    return fail(t('err.api.wrongPassword'), 403);
  }
  try { saveLoginCountry(db(), again.id, b.enabled); } catch (e) {
    audit(again.email, LABEL, null, null, false, 'not_allowed');
    return errorResponse(e, 'login-country', t);
  }
  audit(again.email, LABEL, b.enabled ? 'on' : 'off', null, true);
  if (b.enabled) learnSignIns();
  return Response.json({ ok: true });
}
