// A one-time link for the person's own first passkey under the dashboard's own domain (lib/access.ts). Everybody for
// themselves; always with the password. The link is shown once and never logged.
import { apiUser, passwordOk, requestVia, stillAllowed } from '@/lib/auth';
import { audit } from '@/lib/audit';
import { createAccessLink, dashboardDomain } from '@/lib/access';
import { db } from '@/lib/db';
import { getT } from '@/lib/i18n/server';
import { body, fail, str } from '@/lib/route-input';
import { readSitesFile } from '@/lib/sites-view';

export async function POST(req: Request) {
  const u = await apiUser({ need: null });
  if (u instanceof Response) return u;
  const { t, f } = await getT();
  const b = await body(req);
  const now = await stillAllowed(u, { need: null });
  if (now instanceof Response) return now;
  if (!passwordOk(now.id, str(b.password, 200) ?? '')) { audit(now.email, 'Passkey link created', null, null, false, 'password'); return fail(t('err.api.wrongPassword'), 403); }
  const host = (await requestVia()) ?? dashboardDomain(readSitesFile());
  if (!host) return fail(t('err.access.off'), 409);
  const { token, expiresAt } = createAccessLink(db(), { userId: now.id, host });
  audit(now.email, 'Passkey link created', host, null, true);
  return Response.json({ ok: true, link: `https://${host}/enroll#${token}`, expires: f.time(expiresAt) });
}
