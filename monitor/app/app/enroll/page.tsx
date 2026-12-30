// Public: opened from the one-time link that creates the first passkey for the dashboard's own domain (token in the URL
// fragment). Needs no session.
import { EnrollForm } from '@/components/EnrollForm';
import { SignInStory } from '@/components/SignInStory';
import { getT } from '@/lib/i18n/server';

export const dynamic = 'force-dynamic';

export default async function EnrollPage() {
  const { t } = await getT();
  return (
    <main className="signin">
      <SignInStory />
      <section className="form">
        <div>
          <h1 style={{ fontSize: 28 }}>{t('enroll.title')}</h1>
          <p className="muted" style={{ marginTop: -8 }}>{t('enroll.lead')}</p>
          <EnrollForm />
        </div>
      </section>
    </main>
  );
}
