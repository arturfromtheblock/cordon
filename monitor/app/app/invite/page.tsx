// Public: opened from the link in an invitation (token in the URL fragment). Needs no session.
import { MIN_PASSWORD } from '@/lib/password-rules';
import { LinkPasswordForm } from '@/components/LinkPasswordForm';
import { Logo } from '@/components/Logo';
import { getT } from '@/lib/i18n/server';

export const dynamic = 'force-dynamic';

export default async function InvitePage() {
  const { t } = await getT();
  return (
    <main className="signin">
      <section className="story">
        <span className="brand" style={{ fontSize: 20 }}><Logo size={40} /> Cordon</span>
        <div>
          <p className="big">{t('login.big')}</p>
          <p className="lead">{t('login.lead')}</p>
        </div>
        <span />
      </section>
      <section className="form">
        <div>
          <h1 style={{ fontSize: 28 }}>{t('invite.title')}</h1>
          <p className="muted" style={{ marginTop: -8 }}>{t('invite.lead')}</p>
          <LinkPasswordForm kind="invite" minLength={MIN_PASSWORD} />
        </div>
      </section>
    </main>
  );
}
