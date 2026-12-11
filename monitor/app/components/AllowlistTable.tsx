// Allowlist entries as a table: address and note, what it skips, time left, who added it; remove behind the password.
// Rendered on the server (times are formatted there – no Intl in the browser); only the remove button is a client part.
import { ConfirmAction } from './ConfirmAction';
import { getT } from '@/lib/i18n/server';
import { AllowFlags } from './AllowFlags';
import type { WafMode } from '@/lib/allowlist';

export interface AllowRow {
  cidr: string; note: string; createdBy: string; created: string; left: string; soon: boolean;
  f2b: boolean; rate: boolean; bans: boolean; geo: boolean; waf: WafMode;
}

export async function AllowlistTable({ rows, canEdit }: { rows: AllowRow[]; canEdit: boolean }) {
  const { t } = await getT();
  return (
    <table className="t stack allow-t">
      <thead><tr><th>{t('alf.colAddress')}</th><th>{t('alf.colSkips')}</th><th>{t('alf.colExpires')}</th><th>{t('alf.colBy')}</th>{canEdit ? <th /> : null}</tr></thead>
      <tbody>
        {rows.map((e) => (
          <tr key={e.cidr}>
            <td className="full">
              <span>{e.cidr}</span>
              {e.note ? <span className="sub" style={{ overflowWrap: 'anywhere' }}>{e.note}</span> : null}
            </td>
            <td><AllowFlags e={e} t={t} /></td>
            <td className={`nowrap${e.soon ? '' : ' muted'}`}>{e.left}</td>
            <td className="muted">
              <span style={{ overflowWrap: 'anywhere' }}>{e.createdBy}</span>
              <span className="sub">{e.created}</span>
            </td>
            {canEdit ? (
              <td className="right act">
                <ConfirmAction label={t('ui.remove')} buttonClass="btn xs danger" variant="danger" title={t('alf.removeTitle', { cidr: e.cidr })}
                  description={t('alf.removeText')}
                  payload={{ action: 'allowlist', op: 'remove', cidr: e.cidr }} confirmLabel={t('ui.remove')} />
              </td>
            ) : null}
          </tr>
        ))}
      </tbody>
    </table>
  );
}
