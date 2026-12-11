// Notification channels and thresholds. Reading the list needs a session; the settings in the answer, changing them and
// every secret handling need `admin` plus the password. Secrets are write-only (lib/notify/config.ts). Logic: lib/notify/api.ts.
import { apiUser, stillAllowed } from '@/lib/auth';
import { passwordFor } from '@/lib/stepup-store';
import { audit } from '@/lib/audit';
import { db } from '@/lib/db';
import { can } from '@/lib/permissions';
import { secretKeyOk } from '@/lib/secret-box';
import { body } from '@/lib/route-input';
import { getT } from '@/lib/i18n/server';
import { getNotifications, saveNotifications } from '@/lib/notify/api';

export async function GET() {
  const u = await apiUser({ need: null, read: true });
  if (u instanceof Response) return u;
  return Response.json(getNotifications(db(), can(u.perms, 'admin'), secretKeyOk()));
}

export async function POST(req: Request) {
  const u = await apiUser({ need: 'admin' });
  if (u instanceof Response) return u;
  const { t } = await getT();
  const b = await body(req);
  const again = await stillAllowed(u, { need: 'admin' });
  if (again instanceof Response) return again;
  return saveNotifications(b, again, { d: db(), t, now: Date.now(), secretOk: secretKeyOk(), audit, passwordOk: (pw) => typeof pw === 'string' && passwordFor('system')(again.id, pw) });
}
