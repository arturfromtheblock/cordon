'use client';
// The CNAME records that forward the certificate check of each domain to the ACME alias, ready to copy (setup assistant).
import { useT } from '@/lib/i18n/client';
import { CopyField } from './IngestForm';

export function CnameList({ target, names }: { target: string; names: string[] }) {
  const { t } = useT();
  return (
    <div className="setup-cname">
      {names.length ? (
        <div className="field">
          <span>{t(names.length === 1 ? 'setup.cname.name' : 'setup.cname.names')}</span>
          {names.map((n) => <CopyField key={n} value={n} label={t('setup.cname.name')} />)}
        </div>
      ) : null}
      <div className="field"><span>{t('setup.cname.target')}</span><CopyField value={target} label={t('setup.cname.target')} /></div>
    </div>
  );
}
