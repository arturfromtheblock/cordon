// Administration of one person: change role, disable, enable, force a password reset, remove. Admin only, password
// every time. The rules (not on yourself, only by an active admin, last active admin, no reset while disabled) live
// in lib/admin-rules.ts, lib/users-admin.ts and lib/tokens.ts.
import { headers } from 'next/headers';
import { getT, readLocale } from '@/lib/i18n/server';
import { makeT } from '@/lib/i18n';
import { apiUser, requestVia, stillAllowed } from '@/lib/auth';
import { linkDomain } from '@/lib/access';
import { isHosted } from '@/lib/hosted';
import { readSitesFile } from '@/lib/sites-view';
import { audit } from '@/lib/audit';
import { db, get } from '@/lib/db';
import { linkFor } from '@/lib/links';
import { body, errorResponse, fail, idParam, posInt, refusalCode } from '@/lib/route-input';
import { roleName } from '@/lib/roles';
import { createReset } from '@/lib/tokens';
import { disableUser, enableUser, removeUser, setRole } from '@/lib/users-admin';
import { deliverLink, stepUp } from '@/lib/user-routes';

const LABEL = {
  role: 'Role changed',
  disable: 'User disabled',
  enable: 'User enabled',
  reset: 'Password reset started',
  remove: 'User removed',
} as const;
type Action = keyof typeof LABEL;
const isAction = (v: unknown): v is Action => typeof v === 'string' && Object.hasOwn(LABEL, v);

export async function POST(req: Request, ctx: { params: Promise<{ id: string }> }) {
  const u = await apiUser({ need: 'admin' });
  if (u instanceof Response) return u;
  const { t } = await getT();
  const id = idParam((await ctx.params).id);
  if (id === null) return fail(t('err.api.notFound'), 404);
  const b = await body(req);
  const again = await stillAllowed(u, { need: 'admin' });
  if (again instanceof Response) return again;
  if (!isAction(b.action)) return fail(t('err.api.unknownAction'));
  const action = b.action;
  const label = LABEL[action];
  const roleId = action === 'role' ? posInt(b.roleId) : null;
  if (action === 'role' && roleId === null) return fail(t('err.api.unknownRole'));
  const target = get<{ email: string; role_id: number | null }>('SELECT email, role_id FROM users WHERE id = ?', id);
  const who = target?.email ?? `#${id}`;
  const refused = stepUp(u, b.password, label, who, t);
  if (refused) return refused;
  const refuse = (code: string, res: Response) => { audit(u.email, label, who, null, false, code); return res; };
  try {
    const d = db();
    switch (action) {
      case 'role': {
        setRole(d, u.id, id, roleId!);
        audit(u.email, label, who, null, true, roleName(d, roleId));
        return Response.json({ ok: true });
      }
      case 'disable': disableUser(d, u.id, id); break;
      case 'enable': enableUser(d, u.id, id); break;
      case 'remove': removeUser(d, u.id, id); break;
      case 'reset': {
        // self → self, actor no longer an active admin → not_admin, unknown → not_found, disabled → disabled
        const { token, expiresAt } = createReset(d, { actorId: u.id, userId: id });
        // createReset found the person (else it threw not_found), so target was loaded above
        const link = linkFor('reset', token, (await headers()).get('host'), linkDomain(await requestVia(), isHosted(), readSitesFile()));
        // the reset mail goes out in the saved language of the person it is for, else in the sender's
        const targetLocale = readLocale(id);
        const { mailed, mailError } = await deliverLink('reset', target!.email, link, { by: u.email, role: roleName(d, target!.role_id), expiresAt }, t, targetLocale ? makeT(targetLocale).t : t);
        audit(u.email, label, who, null, true, mailError ?? null);
        return Response.json({ link, expiresAt, mailed, ...(mailError ? { mailError } : {}) });
      }
    }
    audit(u.email, label, who, null, true);
    return Response.json({ ok: true });
  } catch (e) {
    return refuse(refusalCode(e), errorResponse(e, `users/${action}`, t));
  }
}
