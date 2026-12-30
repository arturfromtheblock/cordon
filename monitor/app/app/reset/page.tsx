// Public: opened from the link of a password reset (token in the URL fragment). Needs no session.
import { MIN_PASSWORD } from '@/lib/password-rules';
import { LinkPasswordForm } from '@/components/LinkPasswordForm';
import { SignInStory } from '@/components/SignInStory';
import { getT } from '@/lib/i18n/server';

export const dynamic = 'force-dynamic';

export default async function ResetPage() {
  const { t } = await getT();
  return (
    <main className="signin">
      <SignInStory />
      <section className="form">
        <div>
          <h1 style={{ fontSize: 28 }}>{t('reset.title')}</h1>
          <p className="muted" style={{ marginTop: -8 }}>{t('reset.lead')}</p>
          <LinkPasswordForm kind="reset" minLength={MIN_PASSWORD} />
        </div>
      </section>
    </main>
  );
}
