// Bot check: state of the nginx script module and the signing key (reading: anyone signed in – no key material, only
// whether it exists) and "Reset all checks" (permission "ban_rules" and the password; lib/ua-rules-run.ts).
import { apiUser, stillAllowed, userById } from '@/lib/auth';
import { can } from '@/lib/permissions';
import { passwordFor } from '@/lib/stepup-store';
import { audit } from '@/lib/audit';
import { agent } from '@/lib/control';
import { body } from '@/lib/route-input';
import { getT } from '@/lib/i18n/server';
import { readBotState, runBotReset } from '@/lib/ua-rules-run';

export async function GET() {
  const u = await apiUser({ need: null, read: true });
  if (u instanceof Response) return u;
  return Response.json({ ok: true, state: await readBotState(agent) });
}

export async function POST(req: Request) {
  const u = await apiUser({ need: 'ban_rules' });
  if (u instanceof Response) return u;
  const { t } = await getT();
  const b = await body(req);
  // the body can arrive long after the headers: check the person again as they are now (also refuses in demo mode)
  const now = await stillAllowed(u, { need: 'ban_rules' });
  if (now instanceof Response) return now;
  if (b.action !== 'reset') return Response.json({ ok: false, error: t('err.api.unknownAction') }, { status: 400 });
  const res = await runBotReset(b, now, { agent, passwordOk: passwordFor('ban_rules'), audit, now: () => new Date(), t, stillHas: stillHasBanRules });
  return Response.json(res.json, { status: res.status });
}

// asked inside the queue, right before the agent write: role and lock state read fresh from the database
function stillHasBanRules(id: number): boolean {
  const p = userById(id);
  return !!p && !p.must_change && can(p.perms, 'ban_rules');
}
