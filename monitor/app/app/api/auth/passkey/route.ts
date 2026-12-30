// Sign-in with a passkey (discoverable credential – no email address needed).
import { headers } from 'next/headers';
import { generateAuthenticationOptions, verifyAuthenticationResponse, type AuthenticationResponseJSON } from '@simplewebauthn/server';
import { clientIp, createSession, requestVia, sameOrigin, recordFailure, tooManyFailures, userById } from '@/lib/auth';
import { audit } from '@/lib/audit';
import { get, run } from '@/lib/db';
import { getT } from '@/lib/i18n/server';
import { anonChallengeAllowed, passkeyById, passkeyConfig, saveChallenge, takeChallenge } from '@/lib/webauthn';

export const access = 'public';

export async function POST(req: Request) {
  const h = await headers();
  const { t } = await getT(); // not signed in: the browser's language
  const bad = (error: string, status = 400) => Response.json({ error }, { status });
  if (!sameOrigin(h)) return bad(t('err.api.origin'), 403);
  const via = await requestVia();
  const cfg = passkeyConfig(via);
  if (!cfg.enabled) return bad(cfg.reasonKey ? t(cfg.reasonKey) : t('err.passkey.unavailable'), 409);
  const ip = await clientIp();
  if (tooManyFailures(null, ip)) return bad(t('err.api.tooManyFailed'), 429);
  const b = (await req.json().catch(() => ({}))) as { step?: unknown; response?: unknown };

  if (b.step === 'options') {
    if (!anonChallengeAllowed(ip)) return bad(t('err.passkey.tooManyOptions'), 429);
    try {
      const options = await generateAuthenticationOptions({ rpID: cfg.rpID, userVerification: 'required' });
      await saveChallenge('auth', options.challenge, null, ip);
      return Response.json({ ok: true, options });
    } catch (e) { console.error('[passkey] options failed:', (e as Error).message); return bad(t('err.passkey.tooManyOptions'), 429); }
  }

  if (b.step === 'verify') {
    const ch = await takeChallenge('auth');
    if (!ch) return bad(t('err.passkey.expired'));
    const resp = b.response as AuthenticationResponseJSON;
    const pk = typeof resp?.id === 'string' ? passkeyById(resp.id, via) : undefined;
    const fail = (why: string) => { recordFailure('-passkey-', ip); audit('-', 'Passkey sign-in failed', ip === '-' ? null : ip, null, false, why); return bad(t('err.passkey.unknown'), 401); };
    if (!pk) return fail('unknown credential');
    try {
      const v = await verifyAuthenticationResponse({
        response: resp, expectedChallenge: ch.challenge, expectedOrigin: cfg.origin, expectedRPID: cfg.rpID, requireUserVerification: true,
        credential: { id: pk.id, publicKey: new Uint8Array(pk.public_key), counter: pk.counter, transports: pk.transports ? JSON.parse(pk.transports) : undefined },
      });
      if (!v.verified) return fail('signature not valid');
      run('UPDATE passkeys SET counter = ?, last_used = ? WHERE id = ?', v.authenticationInfo.newCounter, Date.now(), pk.id);
    } catch (e) { return fail((e as Error).message); }
    const u = userById(pk.user_id);
    if (!u) {
      // blocked: same answer as an unknown passkey
      const blocked = get<{ email: string }>('SELECT email FROM users WHERE id = ? AND disabled_at IS NOT NULL', pk.user_id);
      if (!blocked) return fail('user removed');
      recordFailure('-passkey-', ip);
      audit(blocked.email, 'Sign-in refused (disabled)', ip === '-' ? null : ip, null, false, 'passkey');
      return bad(t('err.passkey.unknown'), 401);
    }
    await createSession(u.id, h.get('user-agent'), ip, 'passkey');
    audit(u.email, 'Signed in with passkey', pk.name, null, true, ip === '-' ? null : ip);
    return Response.json({ ok: true, mustChange: !!u.must_change });
  }
  return bad(t('err.api.unknownStep'));
}
