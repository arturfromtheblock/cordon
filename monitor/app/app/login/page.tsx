import { redirect } from 'next/navigation';
import { currentUser, requestVia } from '@/lib/auth';
import { LoginForm } from '@/components/LoginForm';
import { SignInStory } from '@/components/SignInStory';
import { passkeyConfig } from '@/lib/webauthn';
import { anyPasskeyRule } from '@/lib/passkey-rule';
import { getT } from '@/lib/i18n/server';
import { DEMO_DEFAULT_PASSWORD, DEMO_EMAIL, demoPassword, isDemo } from '@/lib/demo-flag';
import { checkDemoConflict } from '@/lib/demo-guard';
import { db } from '@/lib/db';

export const dynamic = 'force-dynamic';

export default async function LoginPage() {
  if (await currentUser()) redirect('/');
  const { t } = await getT();
  const conflict = checkDemoConflict(db());
  const via = await requestVia();
  const pk = passkeyConfig(via);
  const rule = !via && !conflict && anyPasskeyRule(db());
  return (
    <main className="signin">
      <SignInStory />
      <section className="form">
        <div>
          <h1 style={{ fontSize: 28 }}>{t('login.title')}</h1>
          <p className="muted" style={{ marginTop: -8 }}>{via ? t('login.subDomain') : process.env.CORDON_TLS === '1' ? t('login.subTls') : t('login.subPlain')}</p>
          {/* demo data and real data mixed: anonymous visitors only learn that sign-in is off; the reason is in the server log */}
          {conflict ? <p className="note bad" role="alert">{t('demo.conflict')}</p> : null}
          {isDemo() && !conflict ? (
            <div className="demo-hint" role="note" aria-labelledby="demo-hint-h">
              <span className="badge info demo-badge" id="demo-hint-h">{t('demo.loginTitle')}</span>
              <p>{t('demo.loginText')}</p>
              <dl>
                <dt>{t('demo.loginEmail')}</dt><dd><code>{DEMO_EMAIL}</code></dd>
                <dt>{t('demo.loginPassword')}</dt><dd>{demoPassword() === DEMO_DEFAULT_PASSWORD ? <code>{DEMO_DEFAULT_PASSWORD}</code> : t('demo.loginPasswordSet')}</dd>
              </dl>
            </div>
          ) : null}
          {/* a role needs passkeys, but the dashboard runs without HTTPS now: say how to get in again */}
          {rule && !pk.enabled ? <p className="note bad">{t('login.ruleNoHttps', { reason: pk.reasonKey ? t(pk.reasonKey) : '' })}</p> : null}
          <LoginForm passkeys={pk.enabled} rule={rule && pk.enabled} only={via !== null} />
        </div>
      </section>
    </main>
  );
}
