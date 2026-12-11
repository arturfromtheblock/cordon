// The one e-mail address check (sign-in seed, invitations, SMTP sender, Let's Encrypt contact). Pure module.
// The control agent checks the Let's Encrypt contact again with the same rule (monitor/control/sites.mjs emailOk);
// both test suites read test/fixtures/email-cases.json, so keep the two in step.
import { normHost } from './sites.ts';

export const EMAIL_MAX = 200;
// local part: plain characters only – no quotes, backticks, $, |, &, spaces or line breaks (acme.sh stores the contact
// in a file it sources as shell code); the domain part must be a valid host name
const EMAIL_LOCAL_RE = /^[A-Za-z0-9._%+-]{1,64}$/;

/** true for a plain address such as name@example.com (at most EMAIL_MAX characters) */
export function emailOk(v: unknown): v is string {
  if (typeof v !== 'string' || v.length > EMAIL_MAX) return false;
  const i = v.indexOf('@');
  return i > 0 && EMAIL_LOCAL_RE.test(v.slice(0, i)) && normHost(v.slice(i + 1)) !== null;
}
