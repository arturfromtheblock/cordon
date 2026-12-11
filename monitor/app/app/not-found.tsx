import Link from 'next/link';
import { Logo } from '@/components/Logo';
import { getT } from '@/lib/i18n/server';

export default async function NotFound() {
  const { t } = await getT();
  return (
    <main style={{ minHeight: '100vh', display: 'flex', alignItems: 'center', justifyContent: 'center', padding: 24 }}>
      <div className="card" style={{ maxWidth: 380, width: '100%' }}>
        <Link href="/" className="brand" style={{ display: 'inline-flex', alignItems: 'center', gap: 8, color: 'var(--text)' }}><Logo size={28} /> Cordon</Link>
        <h1>{t('notfound.title')}</h1>
        <Link href="/">{t('notfound.back')}</Link>
      </div>
    </main>
  );
}
