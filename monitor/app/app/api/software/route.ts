// Lockfile of the app behind a site, for the vulnerability check (lib/software-run.ts). Permission "sites" and its password.
import { apiUser, stillAllowed, userById } from '@/lib/auth';
import { audit } from '@/lib/audit';
import { agent } from '@/lib/control';
import { db } from '@/lib/db';
import { getT } from '@/lib/i18n/server';
import { can } from '@/lib/permissions';
import { body, fail } from '@/lib/route-input';
import { runSoftwareAction } from '@/lib/software-run';
import { passwordFor } from '@/lib/stepup-store';
import { MAX_UPLOAD } from '@/lib/vulns-upload';
import { kickVulnCheck } from '@/lib/vulns-tick';

export async function POST(req: Request) {
  const u = await apiUser({ need: 'sites' });
  if (u instanceof Response) return u;
  const { t } = await getT();
  // refused before it is read; JSON makes a text at most a little more than twice as long here (quotes, line ends)
  const size = Number(req.headers.get('content-length'));
  if (!Number.isFinite(size) || size <= 0 || size > MAX_UPLOAD * 2.2) return fail(t('vuln.up.err.tooLarge'), 413);
  const b = await body(req);
  const now = await stillAllowed(u, { need: 'sites' });
  if (now instanceof Response) return now;
  const stillHas = (id: number) => { const p = userById(id); return !!p && !p.must_change && can(p.perms, 'sites'); };
  const r = await runSoftwareAction(b, now, { d: db(), agent, passwordOk: passwordFor('sites'), audit, t, stillHas, kick: kickVulnCheck, now: Date.now });
  return Response.json(r.json, { status: r.status });
}
