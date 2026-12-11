// The badges of what an allowlist entry skips. No server-only imports: the table (server) and the add form (client) both use it.
import type { T } from '@/lib/i18n';
import type { AllowRow } from './AllowlistTable';

/** the badges of what an entry skips; `t` is passed in because the form (client) and the table (server) both use it */
export function AllowFlags({ e, t }: { e: Pick<AllowRow, 'f2b' | 'rate' | 'bans' | 'geo' | 'waf'>; t: T['t'] }) {
  return (
    <span className="flagset">
      {e.f2b ? <span className="badge info" title={t('pg.allow.legendFail')}>F2B</span> : null}
      {e.rate ? <span className="badge info" title={t('pg.allow.legendRate')}>{t('pg.allow.badgeRate')}</span> : null}
      {e.bans ? <span className="badge info" title={t('pg.allow.legendBans')}>{t('pg.allow.badgeBans')}</span> : null}
      {e.geo ? <span className="badge info" title={t('pg.allow.legendGeo')}>{t('pg.allow.badgeGeo')}</span> : null}
      {e.waf === 'off' ? <span className="badge waf" title={t('pg.allow.legendWafOff')}>{t('pg.allow.badgeWafOff')}</span>
        : e.waf === 'detect' ? <span className="badge warn" title={t('pg.allow.legendWafDetect')}>{t('pg.allow.badgeWafDetect')}</span> : null}
    </span>
  );
}
