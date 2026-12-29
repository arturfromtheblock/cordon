// Sign-in in front of apps (Settings › App sign-in). Admin only. People always ask for the password (they decide who gets
// into the apps); switching and durations follow the area "system". Secrets, hashes and the SMTP password never come back
// from here. Logic: lib/app-login-run.ts; the agent checks everything again.
import { apiUser, stillAllowed } from '@/lib/auth';
import { body } from '@/lib/route-input';
import { getT } from '@/lib/i18n/server';
import { appLoginDeps, loadAppLogin } from '@/lib/app-login-server';
import { runAppLogin } from '@/lib/app-login-run';

export async function GET() {
  const u = await apiUser({ need: 'admin', read: true });
  if (u instanceof Response) return u;
  return Response.json({ ok: true, view: await loadAppLogin(await getT()) });
}

export async function POST(req: Request) {
  const u = await apiUser({ need: 'admin' });
  if (u instanceof Response) return u;
  const b = await body(req);
  const now = await stillAllowed(u, { need: 'admin' });
  if (now instanceof Response) return now;
  const res = await runAppLogin(b, now, await appLoginDeps());
  return Response.json(res.json, { status: res.status });
}
