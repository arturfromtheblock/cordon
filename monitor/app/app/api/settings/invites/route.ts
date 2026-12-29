// Invitation settings: delivery (link / link + e-mail) and SMTP. Admin only, password every time.
// The SMTP password is write-only: an empty or missing value keeps the stored one.
import { apiUser, stillAllowed } from '@/lib/auth';
import { audit } from '@/lib/audit';
import { readInviteSettings, saveInviteSettings } from '@/lib/invite-settings';
import type { Delivery, SmtpSettings } from '@/lib/mail';
import { secretKeyOk } from '@/lib/secret-box';
import { body, errorResponse, fail, refusalCode, str } from '@/lib/route-input';
import { stepUp } from '@/lib/user-routes';
import { getT } from '@/lib/i18n/server';
import type { Translate } from '@/lib/messages';
import { passMailSettings } from '@/lib/app-login-server';

const LABEL = 'Invitation settings saved';
type SmtpInput = Partial<SmtpSettings> & { password?: string };

/** The smtp object with every field type-checked and capped; a string names the bad field */
function smtpInput(v: unknown, t: Translate): SmtpInput | undefined | string {
  if (v === undefined || v === null) return undefined;
  if (typeof v !== 'object' || Array.isArray(v)) return t('err.smtp.settings');
  const s = v as Record<string, unknown>;
  const out: SmtpInput = {};
  if (s.host !== undefined) { const h = str(s.host, 253); if (h === null) return t('err.smtp.host'); out.host = h; }
  if (s.port !== undefined) {
    if (typeof s.port !== 'number' || !Number.isInteger(s.port)) return t('err.smtp.port');
    out.port = s.port;
  }
  if (s.security !== undefined) {
    if (s.security !== 'tls' && s.security !== 'starttls') return t('err.smtp.security');
    out.security = s.security;
  }
  if (s.user !== undefined) { const x = str(s.user, 200); if (x === null) return t('err.smtp.user'); out.user = x; }
  if (s.from !== undefined) { const x = str(s.from, 200); if (x === null) return t('err.smtp.from'); out.from = x; }
  if (s.password !== undefined) {
    const x = str(s.password, 500);
    if (x === null) return t('err.smtp.password');
    if (x) out.password = x;
  }
  return out;
}

export async function POST(req: Request) {
  const u = await apiUser({ need: 'admin' });
  if (u instanceof Response) return u;
  const { t } = await getT();
  const b = await body(req);
  const again = await stillAllowed(u, { need: 'admin' });
  if (again instanceof Response) return again;
  if (b.delivery !== 'link' && b.delivery !== 'link_mail') return fail(t('err.smtp.delivery'));
  const delivery: Delivery = b.delivery;
  const smtp = smtpInput(b.smtp, t);
  if (typeof smtp === 'string') return fail(smtp);
  // no area: always asks (lib/stepup.ts) – the SMTP server receives every mailed invitation and reset link
  const refused = stepUp(u, b.password, LABEL, null, t);
  if (refused) return refused;
  // the mail path needs MONITOR_SECRET (sealed SMTP password); the link path keeps working without it
  if (!secretKeyOk() && (delivery === 'link_mail' || !!smtp?.password)) {
    audit(u.email, LABEL, null, null, false, 'no_secret');
    return fail(t('err.api.noSecret'), 409);
  }
  try {
    saveInviteSettings({ delivery, smtp });
    audit(u.email, LABEL, null, null, true, delivery);
    // the sign-in in front of apps sends with the same server
    const warning = smtp ? await passMailSettings(u.email) : null;
    return Response.json({ ok: true, settings: readInviteSettings(), ...(warning ? { warning } : {}) });
  } catch (e) {
    audit(u.email, LABEL, null, null, false, refusalCode(e));
    return errorResponse(e, 'settings/invites', t);
  }
}
