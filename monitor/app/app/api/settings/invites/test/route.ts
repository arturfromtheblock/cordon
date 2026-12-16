// Sends a test e-mail with the stored SMTP settings to your own address. Admin only, password every time.
import { apiUser, stillAllowed } from '@/lib/auth';
import { audit } from '@/lib/audit';
import { smtpForSending } from '@/lib/invite-settings';
import { sendMail, testMail } from '@/lib/mail';
import { body, fail } from '@/lib/route-input';
import { getT } from '@/lib/i18n/server';
import { secretKeyOk } from '@/lib/secret-box';
import { mailErrorText, stepUp } from '@/lib/user-routes';

const LABEL = 'Test e-mail sent';

export async function POST(req: Request) {
  const u = await apiUser({ need: 'admin' });
  if (u instanceof Response) return u;
  const { t } = await getT();
  const b = await body(req);
  const again = await stillAllowed(u, { need: 'admin' });
  if (again instanceof Response) return again;
  // no area: always asks, like saving the invitation settings
  const refused = stepUp(u, b.password, LABEL, u.email, t);
  if (refused) return refused;
  if (!secretKeyOk()) {
    audit(u.email, LABEL, u.email, null, false, 'no_secret');
    return fail(t('err.api.noSecret'), 409);
  }
  const settings = smtpForSending();
  if (!settings) {
    audit(u.email, LABEL, u.email, null, false, 'not_configured');
    return fail(t('err.smtp.incomplete'), 400);
  }
  const r = await sendMail(settings, u.email, testMail(u.email, t));
  if (!r.ok) {
    audit(u.email, LABEL, u.email, null, false, r.category);
    return Response.json({ ok: false, mailError: mailErrorText(t, r.category) });
  }
  audit(u.email, LABEL, u.email, null, true);
  return Response.json({ ok: true });
}
