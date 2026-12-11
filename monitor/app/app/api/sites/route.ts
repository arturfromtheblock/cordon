// Sites, their certificates and API ingest hosts. Reading: anyone signed in (no secrets – the agent never returns key
// material or tokens). Changing: permission "sites" and the password every time; the logic is in lib/sites-run.ts.
import { apiUser, stillAllowed, userById } from '@/lib/auth';
import { passwordFor } from '@/lib/stepup-store';
import { can } from '@/lib/permissions';
import { audit } from '@/lib/audit';
import { agent } from '@/lib/control';
import { body } from '@/lib/route-input';
import { getT } from '@/lib/i18n/server';
import { AGENT, call, jobViews, publicSitesReport, type CertJob, type SitesReport } from '@/lib/sites-client';
import { runSitesAction } from '@/lib/sites-run';
import { siteCtx } from '@/lib/sites-view';

export async function GET(req: Request) {
  const u = await apiUser({ need: null, read: true });
  if (u instanceof Response) return u;
  const { t, f } = await getT();
  if (new URL(req.url).searchParams.get('jobs') === '1') {
    // times formatted here and errors translated, like on the page (the browser formats nothing itself)
    const j = await call<{ running: boolean; jobs: CertJob[] }>(agent, 'GET', AGENT.certJobs, undefined, t);
    return j.ok ? Response.json({ ok: true, running: j.data.running, jobs: jobViews(j.data.jobs, t, f.ago) }) : Response.json(j.json, { status: j.status });
  }
  const r = await call<SitesReport>(agent, 'GET', AGENT.sites, undefined, t);
  return r.ok ? Response.json({ ok: true, ...publicSitesReport(r.data, t) }) : Response.json(r.json, { status: r.status });
}

export async function POST(req: Request) {
  const u = await apiUser({ need: 'sites' });
  if (u instanceof Response) return u;
  const { t } = await getT();
  const b = await body(req);
  // the body can arrive long after the headers: check the person again as they are now
  // "check" writes nothing (the wizard's "Next"), so the demo allows it; saving stays refused there
  const now = await stillAllowed(u, { need: 'sites', demoOk: b.action === 'check' });
  if (now instanceof Response) return now;
  // stillHas runs inside the queue, right before each agent write: role and lock state read fresh from the database
  const stillHas = (id: number) => { const p = userById(id); return !!p && !p.must_change && can(p.perms, 'sites'); };
  const res = await runSitesAction(b, now, { agent, passwordOk: passwordFor('sites'), audit, t, ctx: siteCtx(), stillHas });
  return Response.json(res.json, { status: res.status });
}
