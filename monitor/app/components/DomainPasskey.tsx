'use client';
// The person's own first passkey for the dashboard's domain (Settings › Your account and › Access): a one-time link, opened
// under that domain on the device that is to hold the passkey. Always asks for the password (/api/access/link).
import { useState } from 'react';
import { useT } from '@/lib/i18n/client';
import { CopyField } from './IngestForm';
import { StepUpButton, send } from './StepUp';

export function DomainPasskey({ host, count }: { host: string; count: number }) {
  const { t } = useT();
  const [made, setMade] = useState<{ link: string; expires: string } | null>(null);
  const create = async (password: string) => {
    const r = await send('/api/access/link', 'POST', { password });
    if (!r.ok) return r.error;
    setMade({ link: String(r.data.link), expires: String(r.data.expires) });
    return null;
  };
  return (
    <>
      <p className="muted small" style={{ margin: 0 }}>{count ? t(count === 1 ? 'access.key.single' : 'access.key.some', { n: count, host }) : t('access.key.none', { host })} {t('access.key.how')}</p>
      {made ? (
        <div className="link-result" role="status">
          <CopyField value={made.link} label={t('access.key.link')} />
          <span className="small muted">{t('access.key.valid', { time: made.expires })}</span>
        </div>
      ) : null}
      <div><StepUpButton label={t('access.key.create')} buttonClass={count ? 'btn sm' : 'btn primary'} title={t('access.key.create')} description={t('access.key.createDesc', { host })} confirmLabel={t('access.key.confirm')} onConfirm={create} /></div>
    </>
  );
}
