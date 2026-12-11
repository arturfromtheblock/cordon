// Control › Updates: state of the update job, the versions on GitHub and the end of the deploy log (admins only).
// Polled while a job runs – also while deploy.sh restarts the dashboard itself (the client retries).
import { apiUser } from '@/lib/auth';
import { updateStatus } from '@/lib/control';
import { newerVersion } from '@/lib/updates';
import { getT } from '@/lib/i18n/server';

export async function GET() {
  const u = await apiUser({ need: 'admin', read: true });
  if (u instanceof Response) return u;
  const s = await updateStatus(true);
  if (!s) {
    const { t } = await getT();
    return Response.json({ ok: false, error: t('layout.agentDownTitle') }, { status: 503 });
  }
  const running = process.env.APP_VERSION || 'dev';
  return Response.json({ ok: true, ...s, version: running, available: newerVersion(running, s.versions?.tags ?? []) });
}
