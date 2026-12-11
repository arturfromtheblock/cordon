import { pageSlice, parsePaging } from '@/lib/paging';
import { Pager } from '@/components/Pager';
import Link from 'next/link';
import { getRange, rangeLabel } from '@/lib/range';
import { trafficByCountry } from '@/lib/queries';
import { pct } from '@/lib/format';
import { countryName, flagEmoji } from '@/lib/country';
import { RangeSwitch } from '@/components/RangeSwitch';
import { pageUser } from '@/lib/auth';
import { firstParams } from '@/lib/range';
import { readGeoApplied } from '@/lib/geo-policy-store';
import type { GeoApplied } from '@/lib/geo-policy';
import { getT } from '@/lib/i18n/server';
import type { T } from '@/lib/i18n';


function geoText(g: GeoApplied, t: T['t'], locale: T['locale']): string {
  const list = g.countries.map((cc) => countryName(cc, locale)).join(', ');
  const one = g.countries.length === 1;
  if (g.mode === 'open') return t('cty.geoOpen');
  if (g.mode === 'allow') return t(one ? 'cty.geoAllowOne' : 'cty.geoAllowMany', { list });
  return g.countries.length ? t(one ? 'cty.geoBlockOne' : 'cty.geoBlockMany', { list }) : t('cty.geoNone');
}

export const dynamic = 'force-dynamic';

export default async function Countries({ searchParams }: { searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  if (!(await pageUser())) return null; // every page checks the session itself – client navigation skips the layout
  const { t, f, locale } = await getT();
  const n = f.n;
  const sp = firstParams(await searchParams);
  const r = getRange(sp.r);
  const range = rangeLabel(r.key, t);
  const rows = trafficByCountry(r, 400); // every country seen (about 250 at most); the table shows one page of them
  const { rows: shown, page: ctyPage } = pageSlice(rows, parsePaging(sp));
  const geo = readGeoApplied();
  const max = Math.max(1, ...rows.map((x) => x.total));
  const total = rows.reduce((s, x) => s + x.total, 0);
  const own = rows.filter((x) => x.cc === 'LAN' || x.cc === 'VPN').reduce((s, x) => s + x.total, 0);
  const topRej = [...rows].sort((a, b) => (b.rejected ?? 0) - (a.rejected ?? 0))[0];
  return (
    <>
      <div className="page-head">
        <div><h1>{t('cty.title')}</h1><p className="lead">{geo === 'unavailable' ? t('cty.geoUnknown') : geo ? geoText(geo, t, locale) : t('cty.geoDefault')}. {t('cty.leadEnd')} <Link href="/settings?tab=countries">{t('cty.change')}</Link></p></div>
        <RangeSwitch current={r.key} />
      </div>
      <section className="kpis" aria-label={t('bview.keyFigures')}>
        <div className="kpi"><span className="label">{t('cty.seen')}</span><span className="value">{n(rows.filter((x) => x.cc && x.cc !== 'LAN' && x.cc !== 'VPN').length)}</span><span className="sub">{t('cty.seenSub', { range })}</span></div>
        <div className="kpi"><span className="label">{t('cty.own')}</span><span className="value">{total ? `${Math.round((own / total) * 100)} %` : '–'}</span><span className="sub">{t('cty.ownSub', { n: n(own) })}</span></div>
        <div className="kpi"><span className="label">{t('cty.mostRejected')}</span><span className="value c-warn" style={{ fontSize: 28, lineHeight: 1.3 }}>{topRej && topRej.rejected ? countryName(topRej.cc, locale) : '–'}</span><span className="sub">{topRej && topRej.rejected ? t('cty.rejectedSub', { n: n(topRej.rejected) }) : t('cty.nothingRejected')}</span></div>
      </section>
      <section className="card">
        <div className="legend">
          <span><i className="sw" style={{ background: 'var(--passed)' }} />{t('cty.passed')}</span>
          <span><i className="sw" style={{ background: 'var(--warn)' }} />{t('cty.rejected')}</span>
        </div>
        {rows.length === 0 ? <p className="empty">{t('cty.empty')}</p> : (
          <div className="scroll-x">
            <table className="t stack" style={{ minWidth: 640 }}>
              <thead><tr><th>{t('bview.country')}</th><th style={{ width: '38%' }}>{t('cty.share')}</th><th className="right">{t('cty.requests')}</th><th className="right">{t('cty.rejectedCol')}</th><th className="right">{t('bview.addresses')}</th></tr></thead>
              <tbody>
                {shown.map((x) => (
                  <tr key={x.cc ?? 'unknown'}>
                    <td><Link href={`/requests?r=${r.key}${x.cc ? `&cc=${encodeURIComponent(x.cc)}` : ''}`} style={{ color: 'var(--text)' }}><span aria-hidden="true" style={{ marginRight: 6 }}>{flagEmoji(x.cc)}</span>{countryName(x.cc, locale)}</Link>{x.cc && x.cc.length === 2 ? <span className="faint small"> {x.cc}</span> : null}</td>
                    <td className="full">
                      <span className="meter stacked">
                        <span style={{ width: `${pct(x.total - (x.rejected ?? 0), max)}%`, background: 'var(--passed)' }} />
                        <span style={{ width: `${pct(x.rejected ?? 0, max)}%`, background: 'var(--warn)' }} />
                      </span>
                    </td>
                    <td className="right">{n(x.total)}</td>
                    <td className="right c-warn">{n(x.rejected ?? 0)}</td>
                    <td className="right muted m-hide">{n(x.ips)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        <Pager page={ctyPage} sp={sp} label={t('cty.title')} />
        <p className="card-foot">{t('cty.credit')} <a href="https://db-ip.com">DB-IP</a> (CC BY 4.0).</p>
      </section>
    </>
  );
}
