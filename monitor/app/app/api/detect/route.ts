// Detection (Bans › Detection): changes need the permission "ban_rules" and the password (Settings › System › Password
// prompt), like the other ban rules; the logic is in lib/detect-run.ts. The page reads the setting on the server.
import { apiUser, stillAllowed, userById } from '@/lib/auth';
import { can } from '@/lib/permissions';
import { passwordFor } from '@/lib/stepup-store';
import { audit } from '@/lib/audit';
import { agent } from '@/lib/control';
import { body } from '@/lib/route-input';
import { getT } from '@/lib/i18n/server';
import { runDetectOp } from '@/lib/detect-run';

export async function POST(req: Request) {
  const u = await apiUser({ need: 'ban_rules' });
  if (u instanceof Response) return u;
  const { t } = await getT();
  const b = await body(req);
  const now = await stillAllowed(u, { need: 'ban_rules' });
  if (now instanceof Response) return now;
  const res = await runDetectOp(b, now, { agent, passwordOk: passwordFor('ban_rules'), audit, now: () => new Date(), t, stillHas: stillHasBanRules });
  return Response.json(res.json, { status: res.status });
}

// asked inside the queue, right before the agent write: role and lock state read fresh from the database
function stillHasBanRules(id: number): boolean {
  const p = userById(id);
  return !!p && !p.must_change && can(p.perms, 'ban_rules');
}
