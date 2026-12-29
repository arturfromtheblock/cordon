// The setup assistant (/setup): the step last seen, put aside, finished. Admin only; no password – it changes nothing but
// what the assistant shows.
import { apiUser, stillAllowed } from '@/lib/auth';
import { db } from '@/lib/db';
import { body, errorResponse, fail } from '@/lib/route-input';
import { getT } from '@/lib/i18n/server';
import { saveSetup } from '@/lib/setup-state';
import { isSetupStep } from '@/lib/setup-steps';

export async function POST(req: Request) {
  const u = await apiUser({ need: 'admin' });
  if (u instanceof Response) return u;
  const { t } = await getT();
  const b = await body(req);
  const again = await stillAllowed(u, { need: 'admin' });
  if (again instanceof Response) return again;
  const { step, state } = b;
  if ((step !== undefined && !isSetupStep(step)) || (state !== undefined && state !== 'later' && state !== 'done') || (step === undefined && state === undefined)) return fail(t('err.api.unknownAction'));
  try { saveSetup(db(), again.id, { step, state }); } catch (e) { return errorResponse(e, 'setup', t); }
  return Response.json({ ok: true });
}
