// Regular checks (Settings › System): new versions of Cordon and its images (kept by the agent, control/update-check.mjs) and
// known vulnerabilities in the apps (lib/vulns-tick.ts). Admin only, with the password (area "system").
import { apiUser, stillAllowed } from '@/lib/auth';
import { audit } from '@/lib/audit';
import { agent, forgetUpdateStatus } from '@/lib/control';
import { db } from '@/lib/db';
import { body, errorResponse, fail } from '@/lib/route-input';
import { getT } from '@/lib/i18n/server';
import { passwordFor } from '@/lib/stepup-store';
import { saveVulnCheck } from '@/lib/vulns-store';

const LABEL = { updates: 'Regular check for new versions changed', vulns: 'Check for known vulnerabilities changed' } as const;

export async function POST(req: Request) {
  const u = await apiUser({ need: 'admin' });
  if (u instanceof Response) return u;
  const { t } = await getT();
  const b = await body(req);
  const again = await stillAllowed(u, { need: 'admin' });
  if (again instanceof Response) return again;
  const { check, enabled } = b;
  if ((check !== 'updates' && check !== 'vulns') || typeof enabled !== 'boolean') return fail(t('err.checks.invalid'));
  if (!passwordFor('system')(again.id, typeof b.password === 'string' ? b.password : '')) {
    audit(again.email, LABEL[check], null, null, false, 'password');
    return fail(t('err.api.wrongPassword'), 403);
  }
  if (check === 'updates') {
    const r = await agent('POST', '/update/auto-check', { enabled, by: again.email });
    audit(again.email, LABEL.updates, enabled ? 'on' : 'off', null, r.ok, r.ok ? null : `status ${r.status}`);
    if (!r.ok) return fail(t('err.checks.agent'), 502);
    forgetUpdateStatus();
    return Response.json({ ok: true });
  }
  try { saveVulnCheck(db(), again.id, enabled); } catch (e) {
    audit(again.email, LABEL.vulns, null, null, false, 'not_allowed');
    return errorResponse(e, 'checks', t);
  }
  audit(again.email, LABEL.vulns, enabled ? 'on' : 'off', null, true);
  return Response.json({ ok: true });
}
