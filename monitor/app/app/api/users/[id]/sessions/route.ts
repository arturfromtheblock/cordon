// Ends the sessions of a person: one (12-hex id prefix from the People list) or all. Admin only, password every time.
import { apiUser, stillAllowed } from '@/lib/auth';
import { audit } from '@/lib/audit';
import { db, get } from '@/lib/db';
import { body, errorResponse, fail, idParam, refusalCode, sessionPrefix } from '@/lib/route-input';
import { getT } from '@/lib/i18n/server';
import { adminSignOut } from '@/lib/users-admin';
import { stepUp } from '@/lib/user-routes';

const LABEL = 'Sessions signed out';

export async function DELETE(req: Request, ctx: { params: Promise<{ id: string }> }) {
  const u = await apiUser({ need: 'admin' });
  if (u instanceof Response) return u;
  const { t } = await getT();
  const id = idParam((await ctx.params).id);
  if (id === null) return fail(t('err.api.notFound'), 404);
  const b = await body(req);
  const again = await stillAllowed(u, { need: 'admin' });
  if (again instanceof Response) return again;
  const sessionId = b.sessionId === undefined ? undefined : sessionPrefix(b.sessionId);
  if (sessionId === null) return fail(t('err.api.sessionNotFound'), 404);
  const who = get<{ email: string }>('SELECT email FROM users WHERE id = ?', id)?.email ?? `#${id}`;
  const refused = stepUp(u, b.password, LABEL, who, t);
  if (refused) return refused;
  try {
    const ended = adminSignOut(db(), u.id, id, sessionId);
    if (sessionId !== undefined && ended === 0) {
      audit(u.email, LABEL, who, null, false, 'not_found');
      return fail(t('err.api.sessionNotFound'), 404);
    }
    audit(u.email, LABEL, who, null, true, `${ended} ended`);
    return Response.json({ ok: true, ended });
  } catch (e) {
    audit(u.email, LABEL, who, null, false, refusalCode(e));
    return errorResponse(e, 'users/sessions', t);
  }
}
