// Invitations: create (link, optionally by e-mail) and revoke. Admin only, password every time.
import { headers } from 'next/headers';
import { apiUser, requestVia, stillAllowed } from '@/lib/auth';
import { linkDomain } from '@/lib/access';
import { isHosted } from '@/lib/hosted';
import { readSitesFile } from '@/lib/sites-view';
import { audit } from '@/lib/audit';
import { db } from '@/lib/db';
import { linkFor } from '@/lib/links';
import { body, errorResponse, fail, posInt, refusalCode, str } from '@/lib/route-input';
import { roleName } from '@/lib/roles';
import { getT } from '@/lib/i18n/server';
import { createInvite, revokeInvite } from '@/lib/tokens';
import { deliverLink, stepUp } from '@/lib/user-routes';

export async function POST(req: Request) {
  const u = await apiUser({ need: 'admin' });
  if (u instanceof Response) return u;
  const { t } = await getT();
  const b = await body(req);
  const again = await stillAllowed(u, { need: 'admin' });
  if (again instanceof Response) return again;
  const email = str(b.email, 200)?.trim().toLowerCase();
  const roleId = posInt(b.roleId);
  if (!email) return fail(t('err.api.email'));
  if (roleId === null) return fail(t('err.api.unknownRole'));
  const label = 'Invitation created';
  const refused = stepUp(u, b.password, label, email, t);
  if (refused) return refused;
  try {
    const { token, expiresAt } = createInvite(db(), { actorId: u.id, email, roleId });
    const link = linkFor('invite', token, (await headers()).get('host'), linkDomain(await requestVia(), isHosted(), readSitesFile()));
    const role = roleName(db(), roleId);
    const { mailed, mailError } = await deliverLink('invite', email, link, { by: u.email, role, expiresAt }, t); // the invitation is written in the sender's language
    audit(u.email, label, email, null, true, mailError ?? null);
    return Response.json({ link, expiresAt, mailed, ...(mailError ? { mailError } : {}) });
  } catch (e) {
    audit(u.email, label, email, null, false, refusalCode(e));
    return errorResponse(e, 'invites', t);
  }
}

export async function DELETE(req: Request) {
  const u = await apiUser({ need: 'admin' });
  if (u instanceof Response) return u;
  const { t } = await getT();
  const b = await body(req);
  const again = await stillAllowed(u, { need: 'admin' });
  if (again instanceof Response) return again;
  const email = str(b.email, 200)?.trim().toLowerCase();
  if (!email) return fail(t('err.api.email'));
  const label = 'Invitation revoked';
  const refused = stepUp(u, b.password, label, email, t);
  if (refused) return refused;
  try {
    if (!revokeInvite(db(), email)) {
      audit(u.email, label, email, null, false, 'not_found');
      return fail(t('err.api.inviteNotFound'), 404);
    }
    audit(u.email, label, email, null, true);
    return Response.json({ ok: true });
  } catch (e) {
    audit(u.email, label, email, null, false, refusalCode(e));
    return errorResponse(e, 'invites', t);
  }
}
