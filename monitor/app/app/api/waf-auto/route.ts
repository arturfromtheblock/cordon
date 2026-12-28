// The nightly update of the nginx/WAF image (Settings › System): on or off and at which hour. Admin only, with the password
// (area "system"). The agent keeps the setting and starts the update itself (control/waf-auto.mjs).
import { apiUser, stillAllowed } from '@/lib/auth';
import { audit } from '@/lib/audit';
import { agent, forgetUpdateStatus } from '@/lib/control';
import { body, fail } from '@/lib/route-input';
import { getT } from '@/lib/i18n/server';
import { passwordFor } from '@/lib/stepup-store';
import { hourText } from '@/lib/waf-auto';

const LABEL = 'Nightly firewall update changed';

export async function POST(req: Request) {
  const u = await apiUser({ need: 'admin' });
  if (u instanceof Response) return u;
  const { t } = await getT();
  const b = await body(req);
  const again = await stillAllowed(u, { need: 'admin' });
  if (again instanceof Response) return again;
  const { enabled, hour } = b;
  if (typeof enabled !== 'boolean' || typeof hour !== 'number' || !Number.isInteger(hour) || hour < 0 || hour > 23) return fail(t('err.waf.invalid'));
  if (!passwordFor('system')(again.id, typeof b.password === 'string' ? b.password : '')) {
    audit(again.email, LABEL, null, null, false, 'password');
    return fail(t('err.api.wrongPassword'), 403);
  }
  const r = await agent('POST', '/update/waf-auto', { enabled, hour, by: again.email });
  audit(again.email, LABEL, enabled ? hourText(hour) : 'off', null, r.ok, r.ok ? null : `status ${r.status}`);
  if (!r.ok) return fail(t('err.waf.agent'), 502);
  forgetUpdateStatus();
  return Response.json({ ok: true });
}
