// Protection service in front (Settings › System). Admin only; saving asks for the password (area "system"), "Check" does not:
// it looks up the domains of the sites at a public name server, at most every 5 seconds. Logic: lib/front*.ts.
import { apiUser, stillAllowed, userById } from '@/lib/auth';
import { audit } from '@/lib/audit';
import { agent } from '@/lib/control';
import { db } from '@/lib/db';
import { isDemo } from '@/lib/demo-flag';
import { checkDomains, requestsOfService } from '@/lib/front-check';
import { readFront, runFrontSave } from '@/lib/front-run';
import { getT } from '@/lib/i18n/server';
import { can } from '@/lib/permissions';
import { body, fail } from '@/lib/route-input';
import { readSitesFile } from '@/lib/sites-view';
import { passwordFor } from '@/lib/stepup-store';

const CHECK_GAP_MS = 5000;
const g = globalThis as { __cordonFrontCheck?: number };

export async function POST(req: Request) {
  const u = await apiUser({ need: 'admin' });
  if (u instanceof Response) return u;
  const { t } = await getT();
  const b = await body(req);
  const now = await stillAllowed(u, { need: 'admin' });
  if (now instanceof Response) return now;
  if (b.op === 'check') {
    if (isDemo()) return fail(t('demo.blocked'), 403);
    const at = Date.now();
    if (g.__cordonFrontCheck !== undefined && at - g.__cordonFrontCheck < CHECK_GAP_MS) return fail(t('err.failover.rate'), 429);
    g.__cordonFrontCheck = at;
    const v = await readFront(agent);
    if (typeof v === 'string') return fail(t('front.unavailable'), 502);
    const domains = (readSitesFile() ?? []).filter((s) => s.enabled).flatMap((s) => s.domains);
    return Response.json({ ok: true, domains: await checkDomains(domains, v.inForce), own: requestsOfService(db(), v.inForce, at) });
  }
  if (b.op !== 'set') return fail(t('err.api.unknownAction'));
  const stillHas = (id: number) => { const p = userById(id); return !!p && !p.must_change && can(p.perms, 'admin'); };
  const res = await runFrontSave(b, now, { agent, passwordOk: passwordFor('system'), audit, now: () => new Date(), t, stillHas });
  return Response.json(res.json, { status: res.status });
}
