// Log forwarding (Settings › System): save and test. Admin only, both with the password (area "system"). The test goes to the
// saved receiver only, at most every 5 seconds. Logic: lib/forward*.ts.
import { apiUser, stillAllowed } from '@/lib/auth';
import { audit } from '@/lib/audit';
import { db } from '@/lib/db';
import { body, errorResponse, fail } from '@/lib/route-input';
import { getT } from '@/lib/i18n/server';
import { passwordFor } from '@/lib/stepup-store';
import { checkForward } from '@/lib/forward';
import { applyForward, forwardTarget as target, SAVE } from '@/lib/forward-apply';
import { readForward } from '@/lib/forward-store';
import { testForward } from '@/lib/forward-tick';
import { FORWARD_ERROR_KEY } from '@/lib/forward-view';

const TEST = 'Log forwarding tested';
const TEST_GAP_MS = 5_000;
const g = globalThis as { __cordonForwardTest?: number };

export async function POST(req: Request) {
  const u = await apiUser({ need: 'admin' });
  if (u instanceof Response) return u;
  const { t } = await getT();
  const b = await body(req);
  const again = await stillAllowed(u, { need: 'admin' });
  if (again instanceof Response) return again;
  if (b.action !== 'save' && b.action !== 'test') return fail(t('err.forward.invalid'));
  const label = b.action === 'save' ? SAVE : TEST;
  if (!passwordFor('system')(again.id, typeof b.password === 'string' ? b.password : '')) {
    audit(again.email, label, null, null, false, 'password');
    return fail(t('err.api.wrongPassword'), 403);
  }
  const before = readForward(db());

  if (b.action === 'test') {
    if (!before.host) return fail(t('err.forward.noTarget'), 409);
    const now = Date.now();
    if (g.__cordonForwardTest !== undefined && now - g.__cordonForwardTest < TEST_GAP_MS) return fail(t('err.forward.rate'), 429);
    g.__cordonForwardTest = now;
    const r = await testForward(before, again.email);
    audit(again.email, TEST, target(before), null, r.ok, r.ok ? null : r.category);
    return r.ok ? Response.json({ ok: true }) : fail(t(FORWARD_ERROR_KEY[r.category]), 502);
  }

  const r = checkForward(b);
  if ('problem' in r) {
    audit(again.email, SAVE, null, null, false, r.problem);
    return fail(t(`err.forward.${r.problem}`));
  }
  try { applyForward(again, r.config); } catch (e) {
    audit(again.email, SAVE, null, null, false, 'not_allowed');
    return errorResponse(e, 'forward', t);
  }
  return Response.json({ ok: true });
}
