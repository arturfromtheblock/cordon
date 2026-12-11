'use client';
import { useState } from 'react';
import { ConfirmAction } from './ConfirmAction';
import { useT } from '@/lib/i18n/client';

/** Ban an IP permanently by hand (manual.conf) */
export function BanForm() {
  const { t } = useT();
  const [ip, setIp] = useState('');
  const valid = /^(\d{1,3}\.){3}\d{1,3}$/.test(ip.trim()) || /^[0-9a-fA-F:]{3,}$/.test(ip.trim());
  return (
    <div className="toolbar">
      <div className="field" style={{ flex: '1 1 200px' }}>
        <label htmlFor="ban-ip">{t('bview.ipAddress')}</label>
        <input id="ban-ip" className="input" value={ip} onChange={(e) => setIp(e.target.value)} placeholder={t('banForm.placeholder')} autoComplete="off" />
      </div>
      <ConfirmAction
        label={t('ip.banButton')} buttonClass="btn danger lg" disabled={!valid}
        title={t('banForm.title', { ip: ip.trim() })}
        description={t('bans.formDesc')}
        payload={{ action: 'ban', ip: ip.trim() }} confirmLabel={t('banForm.confirm')} variant="danger" noPassword askReason />
    </div>
  );
}
