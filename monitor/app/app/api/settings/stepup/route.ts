// Password prompt per area (Settings › System). Admin only, and this change itself always asks for the password.
import { apiUser, stillAllowed } from '@/lib/auth';
import { audit } from '@/lib/audit';
import { db } from '@/lib/db';
import { body, fail } from '@/lib/route-input';
import { getT } from '@/lib/i18n/server';
import { stepUp } from '@/lib/user-routes';
import { STEPUP_AREAS, stepUpSkipFrom } from '@/lib/stepup';
import { saveStepUpSkip, stepUpSkip } from '@/lib/stepup-store';

const LABEL = 'Password prompt changed';

export async function POST(req: Request) {
  const u = await apiUser({ need: 'admin' });
  if (u instanceof Response) return u;
  const { t } = await getT();
  const b = await body(req);
  const again = await stillAllowed(u, { need: 'admin' });
  if (again instanceof Response) return again;
  const skip = stepUpSkipFrom(b.ask);
  if (!skip) return fail(t('err.stepup.invalid'));
  const refused = stepUp(u, b.password, LABEL, null, t);
  if (refused) return refused;
  const before = stepUpSkip();
  try {
    saveStepUpSkip(db(), u.id, skip);
  } catch {
    audit(u.email, LABEL, null, null, false, 'not_allowed');
    return fail(t('err.api.notAllowed'), 403);
  }
  const off = STEPUP_AREAS.filter((a) => skip.includes(a) && !before.includes(a)), on = STEPUP_AREAS.filter((a) => !skip.includes(a) && before.includes(a));
  audit(u.email, LABEL, [off.length ? `off: ${off.join(' ')}` : '', on.length ? `on: ${on.join(' ')}` : ''].filter(Boolean).join('; ') || 'no change', null, true);
  return Response.json({ ok: true });
}
