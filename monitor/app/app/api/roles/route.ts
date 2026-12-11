// Roles: create, update (name and permissions), delete. Admin only, password every time. The Admin role is fixed.
import { apiUser, stillAllowed } from '@/lib/auth';
import { audit } from '@/lib/audit';
import { db } from '@/lib/db';
import type { Permission } from '@/lib/permissions';
import { createRole, deleteRole, roleName as nameOf, updateRole } from '@/lib/roles';
import { body, errorResponse, fail, posInt, refusalCode, str } from '@/lib/route-input';
import { stepUp } from '@/lib/user-routes';
import { getT } from '@/lib/i18n/server';
import type { Translate } from '@/lib/messages';

const ROLE_NAME_MAX = 40;
const MAX_KEYS = 32;

/** name and permission list with their types checked; the module validates the values */
function fields(b: Record<string, unknown>, t: Translate): { name: string; perms: Permission[] } | Response {
  const name = str(b.name, ROLE_NAME_MAX);
  if (name === null) return fail(t('err.role.nameLength', { max: ROLE_NAME_MAX }));
  const p = b.permissions;
  if (!Array.isArray(p) || p.length > MAX_KEYS || !p.every((k) => typeof k === 'string' && k.length <= 40)) {
    return fail(t('err.role.permission'));
  }
  return { name, perms: p as Permission[] };
}

const roleName = (id: number) => nameOf(db(), id) ?? `#${id}`;

export async function POST(req: Request) {
  const u = await apiUser({ need: 'admin' });
  if (u instanceof Response) return u;
  const { t } = await getT();
  const b = await body(req);
  const again = await stillAllowed(u, { need: 'admin' });
  if (again instanceof Response) return again;
  const f = fields(b, t);
  if (f instanceof Response) return f;
  const label = 'Role created';
  const target = f.name.trim();
  const refused = stepUp(u, b.password, label, target, t);
  if (refused) return refused;
  try {
    const id = createRole(db(), u.id, f.name, f.perms);
    audit(u.email, label, target, null, true, f.perms.join(',') || null);
    return Response.json({ ok: true, id });
  } catch (e) {
    audit(u.email, label, target, null, false, refusalCode(e));
    return errorResponse(e, 'roles', t);
  }
}

export async function PATCH(req: Request) {
  const u = await apiUser({ need: 'admin' });
  if (u instanceof Response) return u;
  const { t } = await getT();
  const b = await body(req);
  const again = await stillAllowed(u, { need: 'admin' });
  if (again instanceof Response) return again;
  const id = posInt(b.id);
  if (id === null) return fail(t('err.role.notFound'), 404);
  const f = fields(b, t);
  if (f instanceof Response) return f;
  const label = 'Role updated';
  const target = roleName(id);
  const refused = stepUp(u, b.password, label, target, t);
  if (refused) return refused;
  try {
    updateRole(db(), u.id, id, f.name, f.perms);
    const renamed = f.name.trim() !== target ? `renamed to ${f.name.trim()}; ` : '';
    audit(u.email, label, target, null, true, `${renamed}${f.perms.join(',') || 'no permissions'}`);
    return Response.json({ ok: true });
  } catch (e) {
    audit(u.email, label, target, null, false, refusalCode(e));
    return errorResponse(e, 'roles', t);
  }
}

export async function DELETE(req: Request) {
  const u = await apiUser({ need: 'admin' });
  if (u instanceof Response) return u;
  const { t } = await getT();
  const b = await body(req);
  const again = await stillAllowed(u, { need: 'admin' });
  if (again instanceof Response) return again;
  const id = posInt(b.id);
  if (id === null) return fail(t('err.role.notFound'), 404);
  const label = 'Role deleted';
  const target = roleName(id);
  const refused = stepUp(u, b.password, label, target, t);
  if (refused) return refused;
  try {
    deleteRole(db(), u.id, id);
    audit(u.email, label, target, null, true);
    return Response.json({ ok: true });
  } catch (e) {
    audit(u.email, label, target, null, false, refusalCode(e));
    return errorResponse(e, 'roles', t);
  }
}
