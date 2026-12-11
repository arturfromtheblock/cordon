import { pageSlice, parsePaging } from '@/lib/paging';
import { Pager } from '@/components/Pager';
import { firstParams } from '@/lib/range';
import { get } from '@/lib/db';
import { applyState, INTERVALS, listThreatLists, MAX_ENTRIES, PRESETS, readExceptions } from '@/lib/threat';
import { AddThreatList, ThreatExceptions, ThreatLists } from '@/components/ThreatAdmin';
import { pageUser } from '@/lib/auth';
import { getT } from '@/lib/i18n/server';

export const dynamic = 'force-dynamic';

export default async function ThreatListsPage({ searchParams }: { searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const me = await pageUser();
  if (!me) return null; // every page checks the session itself – client navigation skips the layout
  const { t, f } = await getT();
  const n = f.n;
  const canEdit = me.perms.has('threat_lists');
  const sp = firstParams(await searchParams);
  const lists = listThreatLists();
  const st = applyState();
  const day = Date.now() - 86400000;
  const hits = get<{ n: number; ips: number }>('SELECT COUNT(*) AS n, COUNT(DISTINCT ip) AS ips FROM requests WHERE ban = 2 AND ts >= ?', day)!;
  const active = lists.filter((l) => l.enabled).length;
  const { rows: pageLists, page: listPage } = pageSlice(lists, parsePaging(sp));
  const rows = pageLists.map((l) => ({
    id: l.id, name: l.name, url: l.url, interval_h: l.interval_h, enabled: l.enabled, last_error: l.last_error, entries: l.entries, skipped: l.skipped,
    last_ok: l.last_ok ? f.ago(l.last_ok) : null,
    next: l.last_run ? f.until(Math.max(Date.now() + 60000, l.last_run + (l.last_error ? Math.min(l.interval_h * 3600000, 1800000) : l.interval_h * 3600000))) : t('pg.threat.withinMinute'),
  }));
  return (
    <>
      <div className="page-head">
        <div><h1>{t('nav.threatLists')}</h1><p className="lead">{t('pg.threat.lead')}</p></div>
      </div>

      {st.error ? <p className="note bad">{t('pg.threat.installFailed', { error: st.error })}</p> : null}

      <section className="kpis" aria-label={t('bview.keyFigures')}>
        <div className="kpi"><span className="label">{t('pg.threat.lists')}</span><span className="value">{n(active)}</span><span className="sub">{lists.length - active ? t('pg.threat.paused', { n: n(lists.length - active) }) : t('pg.threat.allActive')}</span></div>
        <div className="kpi"><span className="label">{t('pg.threat.networks')}</span><span className="value">{n(st.count)}</span><span className="sub">{st.truncated ? t('pg.threat.limit', { n: n(MAX_ENTRIES) }) : st.excepted ? t('pg.threat.excepted', { n: n(st.excepted) }) : t('pg.threat.addrRanges')}</span></div>
        <div className="kpi"><span className="label">{t('pg.threat.requests')}</span><span className="value c-warn">{n(hits.n)}</span><span className="sub">{t('pg.threat.addressesDay', { n: n(hits.ips) })}</span></div>
        <div className="kpi"><span className="label">{t('pg.threat.installed')}</span><span className="value" style={{ fontSize: 30, lineHeight: 1.3 }}>{st.at ? f.ago(st.at) : '–'}</span><span className="sub">{t('pg.threat.inNginx')}</span></div>
      </section>

      <ThreatLists lists={rows} intervals={INTERVALS} canEdit={canEdit} pager={<Pager page={listPage} sp={sp} label={t('pg.threat.lists')} />} />

      <div className="row">
        {canEdit ? <AddThreatList presets={PRESETS} existing={lists.map((l) => l.url)} intervals={INTERVALS} /> : null}
        <ThreatExceptions initial={readExceptions().text} canEdit={canEdit} />
      </div>
    </>
  );
}
