// Settings › Access: the dashboard's own domain and device certificates. Admins only, always with the password. Logic:
// lib/access-run.ts; the agent checks everything again. The person's own one-time link: /api/access/link.
import { apiUser, passwordOk, stillAllowed, userById } from '@/lib/auth';
import { audit } from '@/lib/audit';
import { runAccess } from '@/lib/access-run';
import { agent } from '@/lib/control';
import { can } from '@/lib/permissions';
import { getT } from '@/lib/i18n/server';
import { body } from '@/lib/route-input';
import { siteCtx } from '@/lib/sites-view';

export async function POST(req: Request) {
  const u = await apiUser({ need: 'admin' });
  if (u instanceof Response) return u;
  const { t } = await getT();
  const b = await body(req);
  const now = await stillAllowed(u, { need: 'admin' });
  if (now instanceof Response) return now;
  const stillHas = (id: number) => { const p = userById(id); return !!p && !p.must_change && can(p.perms, 'admin'); };
  const res = await runAccess(b, now, { agent, passwordOk, audit, t, ctx: siteCtx(), stillHas });
  // the certificate of a device is in the answer once: nothing on the way keeps it
  return Response.json(res.json, { status: res.status, headers: { 'Cache-Control': 'no-store' } });
}
