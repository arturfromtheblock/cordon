// Your own sessions: list them and sign them out (one, or all others). Every signed-in person, no password.
import { apiUser, currentSessionId, destroySession, stillAllowed } from '@/lib/auth';
import { audit } from '@/lib/audit';
import { db } from '@/lib/db';
import { body, errorResponse, fail, refusalCode, sessionPrefix } from '@/lib/route-input';
import { ownSessions, signOutOthers, signOutUser } from '@/lib/users-admin';
import { ownSessionView } from '@/lib/session-view';
import { getT } from '@/lib/i18n/server';

const LABEL = 'Sessions signed out';

export async function GET() {
  const u = await apiUser({ need: null, read: true });
  if (u instanceof Response) return u;
  return Response.json({ sessions: ownSessionView(ownSessions(db(), u.id, await currentSessionId()), await getT()) });
}

/** { sessionId } ends that session (your current one signs you out); without it all your other sessions end */
export async function DELETE(req: Request) {
  const u = await apiUser({ need: null });
  if (u instanceof Response) return u;
  const { t } = await getT();
  const b = await body(req);
  const again = await stillAllowed(u, { need: null });
  if (again instanceof Response) return again;
  const sessionId = b.sessionId === undefined ? undefined : sessionPrefix(b.sessionId);
  if (sessionId === null) return fail(t('err.api.sessionNotFound'), 404);
  const current = await currentSessionId();
  try {
    let ended: number;
    if (sessionId === undefined) {
      ended = signOutOthers(db(), u.id, current);
    } else {
      ended = signOutUser(db(), u.id, sessionId);
      if (ended === 0) {
        audit(u.email, LABEL, u.email, null, false, 'not_found');
        return fail(t('err.api.sessionNotFound'), 404);
      }
      if (current.startsWith(sessionId)) await destroySession();
    }
    audit(u.email, LABEL, u.email, null, true, `${ended} ended`);
    return Response.json({ ok: true, ended });
  } catch (e) {
    audit(u.email, LABEL, u.email, null, false, refusalCode(e));
    return errorResponse(e, 'sessions', t);
  }
}
