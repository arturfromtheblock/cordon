// Sends one test message through a channel. Admin only, password every time. Logic: lib/notify/api.ts.
import { apiUser, stillAllowed } from '@/lib/auth';
import { passwordFor } from '@/lib/stepup-store';
import { audit } from '@/lib/audit';
import { db } from '@/lib/db';
import { secretKeyOk } from '@/lib/secret-box';
import { body } from '@/lib/route-input';
import { getT } from '@/lib/i18n/server';
import { testNotification } from '@/lib/notify/api';

export async function POST(req: Request) {
  const u = await apiUser({ need: 'admin' });
  if (u instanceof Response) return u;
  const { t } = await getT();
  const b = await body(req);
  const again = await stillAllowed(u, { need: 'admin' });
  if (again instanceof Response) return again;
  return testNotification(b, again, { d: db(), t, now: Date.now(), secretOk: secretKeyOk(), audit, passwordOk: (pw) => typeof pw === 'string' && passwordFor('system')(again.id, pw) });
}
