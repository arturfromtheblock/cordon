// Settings › System (admin, password every time): stack values applied on the host (pending until
// sudo ./setup.sh --apply), certificate settings and the live monitor settings. Logic in lib/sites-run.ts.
import { apiUser, stillAllowed } from '@/lib/auth';
import { passwordFor } from '@/lib/stepup-store';
import { audit } from '@/lib/audit';
import { agent } from '@/lib/control';
import { db } from '@/lib/db';
import { requireActiveAdmin } from '@/lib/admin-rules';
import { body } from '@/lib/route-input';
import { getT } from '@/lib/i18n/server';
import { AGENT, call, type AcmeReport, type StackReport } from '@/lib/sites-client';
import { runSystemAction } from '@/lib/sites-run';
import { monitorSettingsView, saveMonitorSettingsNow } from '@/lib/settings-store';
import { siteCtx } from '@/lib/sites-view';

export async function GET() {
  const u = await apiUser({ need: 'admin', read: true });
  if (u instanceof Response) return u;
  const { t } = await getT();
  const [stack, acme] = await Promise.all([
    call<StackReport>(agent, 'GET', AGENT.stack, undefined, t),
    call<AcmeReport>(agent, 'GET', AGENT.acme, undefined, t),
  ]);
  return Response.json({
    ok: true,
    stack: stack.ok ? stack.data : null, stackError: stack.ok ? null : stack.json.error,
    acme: acme.ok ? acme.data : null, acmeError: acme.ok ? null : acme.json.error,
    monitor: monitorSettingsView(),
  });
}

export async function POST(req: Request) {
  const u = await apiUser({ need: 'admin' });
  if (u instanceof Response) return u;
  const { t } = await getT();
  const b = await body(req);
  const now = await stillAllowed(u, { need: 'admin' });
  if (now instanceof Response) return now;
  const res = await runSystemAction(b, now, {
    agent, passwordOk: passwordFor('system'), audit, t, ctx: siteCtx(),
    // agent writes: the person must still be an active admin right before the call; the monitor settings check it
    // again inside their own transaction (saveMonitorSettings)
    requireActiveAdmin: (id) => requireActiveAdmin(db(), id),
    saveMonitor: saveMonitorSettingsNow,
  });
  return Response.json(res.json, { status: res.status });
}
