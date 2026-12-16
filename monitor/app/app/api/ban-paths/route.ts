// Ban paths (Bans › Ban paths). Reading: anyone signed in – the preview of the "Add rule" dialog (what a pattern would
// have hit in the last 24 hours; nothing the request log does not show). Changing: permission "ban_rules" and the
// password (Settings › System › Password prompt), like the other ban rules; the logic is in lib/ban-paths-run.ts.
import { apiUser, stillAllowed, userById } from '@/lib/auth';
import { can } from '@/lib/permissions';
import { passwordFor } from '@/lib/stepup-store';
import { audit } from '@/lib/audit';
import { agent } from '@/lib/control';
import { db } from '@/lib/db';
import { body } from '@/lib/route-input';
import { getT } from '@/lib/i18n/server';
import { BP_PATH_MAX } from '@/lib/ban-path-limits';
import { banPathProblem, siteConflict } from '@/lib/ban-paths';
import { bpMessage } from '@/lib/ban-path-messages';
import { bpPreview } from '@/lib/ban-path-preview';
import { runBanPathsOp, sitePaths } from '@/lib/ban-paths-run';
import { readSitesFile } from '@/lib/sites-view';

export async function GET(req: Request) {
  const u = await apiUser({ need: null, read: true });
  if (u instanceof Response) return u;
  const { t } = await getT();
  const path = (new URL(req.url).searchParams.get('path') ?? '').trim();
  if (!path || path.length > BP_PATH_MAX) return Response.json({ ok: true, n: 0, ips: 0, used: 0, own: 0, top: [], partial: false, problem: null });
  const problem = banPathProblem({ path });
  // only a valid pattern is looked up (the query is bounded by the last 24 hours and a row limit)
  if (problem !== null) return Response.json({ ok: true, n: 0, ips: 0, used: 0, own: 0, top: [], partial: false, problem: bpMessage(problem, t) });
  const c = siteConflict(path, sitePaths(readSitesFile()));
  const p = bpPreview(db(), path, Date.now());
  return Response.json({ ok: true, ...p, problem: c ? t('bp.err.site', { path, site: c }) : null });
}

export async function POST(req: Request) {
  const u = await apiUser({ need: 'ban_rules' });
  if (u instanceof Response) return u;
  const { t } = await getT();
  const b = await body(req);
  const now = await stillAllowed(u, { need: 'ban_rules' });
  if (now instanceof Response) return now;
  const res = await runBanPathsOp(b, now, { agent, passwordOk: passwordFor('ban_rules'), audit, now: () => new Date(), sites: () => sitePaths(readSitesFile()), t, stillHas: stillHasBanRules });
  return Response.json(res.json, { status: res.status });
}

// asked inside the queue, right before the agent write: role and lock state read fresh from the database
function stillHasBanRules(id: number): boolean {
  const p = userById(id);
  return !!p && !p.must_change && can(p.perms, 'ban_rules');
}
