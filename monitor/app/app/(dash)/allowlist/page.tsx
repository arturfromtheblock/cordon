import { pageSlice, parsePaging } from '@/lib/paging';
import { Pager } from '@/components/Pager';
import { readAllowlist } from '@/lib/allowlist-store';
import { MAX_ENTRIES, prefillIp } from '@/lib/allowlist';
import { AllowlistTable, type AllowRow } from '@/components/AllowlistTable';
import { AllowlistForm } from '@/components/AllowlistForm';
import { pageUser } from '@/lib/auth';
import { firstParams } from '@/lib/range';
import { getT } from '@/lib/i18n/server';

export const dynamic = 'force-dynamic';

export default async function AllowlistPage({ searchParams }: { searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const me = await pageUser();
  if (!me) return null; // every page checks the session itself – client navigation skips the layout
  const { t, f } = await getT();
  const canEdit = me.perms.has('allowlist');
  const sp = firstParams(await searchParams);
  // ?ip= from an IP page: only a plain address of bounded length without a zone id is taken over into the form (the API
  // checks everything again)
  const ip = prefillIp(sp.ip);
  const list = await readAllowlist();
  const now = Date.now();
  const { rows: entries, page: allowPage } = pageSlice(list === 'unavailable' ? [] : list.entries, parsePaging(sp));
  const rows: AllowRow[] = entries.map((e) => {
    const exp = e.expires ? Date.parse(e.expires) : null;
    return {
      cidr: e.cidr, note: e.note, createdBy: e.createdBy, created: f.when(Date.parse(e.created)),
      left: f.remaining(exp, now), soon: exp !== null && exp - now < 3600000,
      f2b: e.f2b, rate: e.rate, bans: e.bans, geo: e.geo, waf: e.waf,
    };
  });
  return (
    <>
      <div className="page-head">
        <div><h1>{t('nav.allowlist')}</h1><p className="lead">{t('pg.allow.lead')}</p></div>
      </div>

      <section className="card">
        <div className="card-head">
          <h2>{t('pg.allow.entries')}</h2>
          {list !== 'unavailable' ? <span className="small faint">{t('pg.allow.count', { n: f.n(allowPage.total), max: f.n(MAX_ENTRIES) })}</span> : null}
        </div>
        {list === 'unavailable' ? <p className="note bad" role="status">{t('pg.allow.unknown')}</p>
          : rows.length === 0 ? <p className="empty">{t('pg.allow.empty')}</p>
          : <AllowlistTable rows={rows} canEdit={canEdit} />}
        <Pager page={allowPage} sp={sp} label={t('pg.allow.entries')} />
        <p className="card-foot">{t('pg.allow.foot')}</p>
      </section>

      <div className="row">
        {canEdit ? <AllowlistForm initialIp={ip} /> : null}
        <section className="card" style={{ flex: '2 1 340px' }}>
          <h2>{t('pg.allow.skips')}</h2>
          <div className="list allow-legend">
            <div className="li"><span className="badge info">F2B</span><span className="muted">{t('pg.allow.legendFail')}</span></div>
            <div className="li"><span className="badge info">{t('pg.allow.badgeRate')}</span><span className="muted">{t('pg.allow.legendRate')}</span></div>
            <div className="li"><span className="badge info">{t('pg.allow.badgeBans')}</span><span className="muted">{t('pg.allow.legendBans')}</span></div>
            <div className="li"><span className="badge info">{t('pg.allow.badgeGeo')}</span><span className="muted">{t('pg.allow.legendGeo')}</span></div>
            <div className="li"><span className="badge waf">{t('pg.allow.badgeWafOff')}</span><span className="muted">{t('pg.allow.legendWafOff')}</span></div>
            <div className="li"><span className="badge warn">{t('pg.allow.badgeWafDetect')}</span><span className="muted">{t('pg.allow.legendWafDetect')}</span></div>
          </div>
          <p className="muted" style={{ lineHeight: 1.5 }}>{t('pg.allow.rules')}</p>
          {canEdit ? null : <p className="note">{t('pg.noRole')}</p>}
          <p className="card-foot">{t('pg.allow.limits')}</p>
        </section>
      </div>
    </>
  );
}
