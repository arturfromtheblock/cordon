// Public: the page behind a one-time link (lib/access.ts) creates the first passkey for the dashboard's own domain and signs
// in with it. Answers only under that domain. An unusable link counts as a failure of the client address, like /api/invite.
import { headers } from 'next/headers';
import { generateRegistrationOptions, verifyRegistrationResponse, type RegistrationResponseJSON } from '@simplewebauthn/server';
import { clientIp, createSession, failureDelay, recordFailure, requestVia, sameOrigin, tooManyFailures } from '@/lib/auth';
import { audit } from '@/lib/audit';
import { domainPasskeys, MAX_PASSKEYS, peekAccessLink, redeemAccessLink } from '@/lib/access';
import { db } from '@/lib/db';
import { getT } from '@/lib/i18n/server';
import { isDemo } from '@/lib/demo-flag';
import { body, fail, str } from '@/lib/route-input';
import { passkeyConfig, saveChallenge, takeChallenge, userHandle } from '@/lib/webauthn';

export const access = 'public';

export async function POST(req: Request) {
  const h = await headers();
  const { t } = await getT(); // no session yet: the browser's language
  if (!sameOrigin(h)) return fail(t('err.api.origin'), 403);
  if (isDemo()) return fail(t('demo.blocked'), 403);
  const via = await requestVia();
  if (!via) return fail(t('err.access.wrongAddress'), 409);
  const ip = await clientIp();
  if (tooManyFailures(null, ip)) return fail(t('err.api.tooManyFailed'), 429);
  const b = await body(req);
  if (b.step !== 'check' && b.step !== 'options' && b.step !== 'verify') return fail(t('err.api.unknownStep'));
  const token = str(b.token, 200) ?? '', d = db();
  const invalid = async () => { recordFailure('link', ip); await failureDelay(); return fail(t('link.invalid'), 401); };
  const who = peekAccessLink(d, token, via);
  if (!who) return invalid();
  if (b.step === 'check') return Response.json({ ok: true, email: who.email });
  const cfg = passkeyConfig(via);

  if (b.step === 'options') {
    const existing = domainPasskeys(d, who.userId, via);
    if (existing.length >= MAX_PASSKEYS) return fail(t('err.passkey.max', { max: MAX_PASSKEYS }));
    const options = await generateRegistrationOptions({
      rpName: 'Cordon', rpID: cfg.rpID, userName: who.email, userDisplayName: who.email, userID: userHandle(who.userId), attestationType: 'none',
      excludeCredentials: existing.map((p) => ({ id: p.id, transports: p.transports ? JSON.parse(p.transports) : undefined })),
      authenticatorSelection: { residentKey: 'required', userVerification: 'required' },
    });
    await saveChallenge('reg', options.challenge, who.userId);
    return Response.json({ ok: true, options });
  }

  const ch = await takeChallenge('reg');
  if (!ch || ch.user_id !== who.userId) return fail(t('err.passkey.expiredStart'));
  const name = (str(b.name, 200) ?? '').trim().slice(0, 60) || 'Passkey';
  try {
    const v = await verifyRegistrationResponse({ response: b.response as RegistrationResponseJSON, expectedChallenge: ch.challenge, expectedOrigin: cfg.origin, expectedRPID: cfg.rpID, requireUserVerification: true });
    if (!v.verified) return fail(t('err.passkey.verify'));
    const c = v.registrationInfo.credential;
    if (!redeemAccessLink(d, token, via, who.userId, { id: c.id, publicKey: c.publicKey, counter: c.counter, transports: c.transports ? JSON.stringify(c.transports) : null, name })) return invalid();
  } catch (e) {
    audit(who.email, 'Passkey added', name, null, false, (e as Error).message);
    return fail(t('err.passkey.verify'));
  }
  audit(who.email, 'Passkey added', name, null, true, via);
  await createSession(who.userId, h.get('user-agent'), ip, 'passkey');
  audit(who.email, 'Signed in with passkey', name, null, true, ip === '-' ? null : ip);
  return Response.json({ ok: true });
}
