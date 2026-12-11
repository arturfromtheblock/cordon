// Managing your own passkeys: create (options → verify) and remove. Asks for the password every time.
import { generateRegistrationOptions, verifyRegistrationResponse, type RegistrationResponseJSON } from '@simplewebauthn/server';
import { apiUser, passwordOk, stillAllowed } from '@/lib/auth';
import { audit } from '@/lib/audit';
import { all, run } from '@/lib/db';
import { getT } from '@/lib/i18n/server';
import { passkeyConfig, saveChallenge, takeChallenge, userHandle } from '@/lib/webauthn';

const bad = (error: string, status = 400) => Response.json({ error }, { status });

export async function POST(req: Request) {
  const u = await apiUser({ need: null });
  if (u instanceof Response) return u;
  const { t } = await getT();
  const cfg = passkeyConfig();
  if (!cfg.enabled) return bad(cfg.reasonKey ? t(cfg.reasonKey) : t('err.passkey.unavailable'), 409);
  const b = (await req.json().catch(() => ({}))) as { step?: unknown; password?: unknown; name?: unknown; response?: unknown };
  const again = await stillAllowed(u, { need: null });
  if (again instanceof Response) return again;

  if (b.step === 'options') {
    if (!passwordOk(u.id, typeof b.password === 'string' ? b.password : '')) return bad(t('err.api.wrongPassword'), 403);
    const existing = all<{ id: string; transports: string | null }>('SELECT id, transports FROM passkeys WHERE user_id = ?', u.id);
    if (existing.length >= 10) return bad(t('err.passkey.max', { max: 10 }));
    const options = await generateRegistrationOptions({
      rpName: 'Cordon', rpID: cfg.rpID, userName: u.email, userDisplayName: u.email, userID: userHandle(u.id),
      attestationType: 'none',
      excludeCredentials: existing.map((p) => ({ id: p.id, transports: p.transports ? JSON.parse(p.transports) : undefined })),
      authenticatorSelection: { residentKey: 'required', userVerification: 'required' },
    });
    await saveChallenge('reg', options.challenge, u.id);
    return Response.json({ ok: true, options });
  }

  if (b.step === 'verify') {
    const ch = await takeChallenge('reg');
    if (!ch || ch.user_id !== u.id) return bad(t('err.passkey.expiredStart'));
    const name = typeof b.name === 'string' && b.name.trim() ? b.name.trim().slice(0, 60) : 'Passkey';
    try {
      const v = await verifyRegistrationResponse({
        response: b.response as RegistrationResponseJSON, expectedChallenge: ch.challenge,
        expectedOrigin: cfg.origin, expectedRPID: cfg.rpID, requireUserVerification: true,
      });
      if (!v.verified) return bad(t('err.passkey.verify'));
      const c = v.registrationInfo.credential;
      run('INSERT INTO passkeys(id, user_id, public_key, counter, transports, name, created_at) VALUES (?,?,?,?,?,?,?)',
        c.id, u.id, c.publicKey, c.counter, c.transports ? JSON.stringify(c.transports) : null, name, Date.now());
      audit(u.email, 'Passkey added', name, null, true);
      return Response.json({ ok: true });
    } catch (e) {
      audit(u.email, 'Passkey added', name, null, false, (e as Error).message);
      return bad(t('err.passkey.verify'));
    }
  }
  return bad(t('err.api.unknownStep'));
}

export async function DELETE(req: Request) {
  const u = await apiUser({ need: null });
  if (u instanceof Response) return u;
  const { t } = await getT();
  const b = (await req.json().catch(() => ({}))) as { id?: unknown; password?: unknown };
  const again = await stillAllowed(u, { need: null });
  if (again instanceof Response) return again;
  if (!passwordOk(u.id, typeof b.password === 'string' ? b.password : '')) return bad(t('err.api.wrongPassword'), 403);
  const r = run('DELETE FROM passkeys WHERE id = ? AND user_id = ?', typeof b.id === 'string' ? b.id : '', u.id);
  if (!r.changes) return bad(t('err.passkey.notFound'), 404);
  audit(u.email, 'Passkey removed', null, null, true);
  return Response.json({ ok: true });
}
