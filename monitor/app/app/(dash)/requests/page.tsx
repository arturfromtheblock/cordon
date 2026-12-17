import Link from 'next/link';
import { getRange, rangeLabel } from '@/lib/range';
import { requestCount, requestList, statusClasses } from '@/lib/queries';
import { paginate, parsePaging } from '@/lib/paging';
import { Pager } from '@/components/Pager';
import { RequestStatus } from '@/components/RequestStatus';
import { UA_PARAM, UA_PARAM_MAX, UA_TAB } from '@/lib/ua-limits';
import { RangeSwitch } from '@/components/RangeSwitch';
import { Ip } from '@/components/Ip';
import { pageUser } from '@/lib/auth';
import { firstParams } from '@/lib/range';
import { db } from '@/lib/db';
import { hostFilter, OTHER_HOSTS, OWN_HOSTS } from '@/lib/site-stats';
import { requestFilterFrom } from '@/lib/request-filter';
import { hostKind, normHost } from '@/lib/host-kind';
import { getT } from '@/lib/i18n/server';

export const dynamic = 'force-dynamic';

export default async function Requests({ searchParams }: { searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const me = await pageUser();
  if (!me) return null; // every page checks the session itself – client navigation skips the layout
  const { t, f } = await getT();
  // "Block this user agent" in a request's details: only for those who may change the user-agent rules
  const canRules = me.perms.has('ban_rules');
  const n = f.n;
  const sp = firstParams(await searchParams);
  const r = getRange(sp.r);
  // sites to choose from: every host name a site answers to, the own public addresses (when set), "other host names"
  // (address scans, foreign names, none), and whatever single name a link asked for
  const { filter, known, own } = requestFilterFrom(sp);
  const knownSet = new Set(known);
  const chosen = hostFilter(sp.host, known, filter.ownHosts);
  const chosenValue = chosen ? (sp.host ?? '').trim().toLowerCase() : '';
  const hosts = [...known, ...(own.length ? [OWN_HOSTS] : []), OTHER_HOSTS];
  if (chosenValue && !hosts.includes(chosenValue)) hosts.push(chosenValue);
  const keep = chosenValue ? `&host=${encodeURIComponent(chosenValue)}` : '';
  const pg = paginate(requestCount(r, filter), parsePaging(sp));
  const rows = requestList(r, filter, { offset: pg.offset, limit: pg.per });
  const cls = statusClasses(r);
  const count = (c: string) => cls.find((x) => x.cls === c)?.n ?? 0;
  const total = cls.reduce((s, x) => s + x.n, 0);
  const quick: { label: string; only?: string; status?: string; n?: number }[] = [
    { label: t('rq.quick.all'), n: total },
    { label: t('rq.quick.rejected'), only: 'rejected', n: count('rejected') },
    { label: t('rq.quick.external'), only: 'external' },
    { label: t('rq.quick.server'), status: '5xx', n: count('5xx') },
    { label: t('rq.quick.client'), status: '4xx', n: count('4xx') },
    { label: t('rq.quick.redirects'), status: '3xx', n: count('3xx') },
    { label: t('rq.quick.userAgent'), only: 'ua' },
    { label: t('rq.quick.botCheck'), only: 'bot' },
  ];
  const isOn = (c: { only?: string; status?: string }) => (sp.only ?? '') === (c.only ?? '') && (sp.status ?? '') === (c.status ?? '');
  const filtered = !!(sp.ip || sp.q || sp.cc || sp.status || sp.only || chosenValue);
  // the export takes the same filter and range as the page (all rows, not one page)
  const exportQs = new URLSearchParams({ r: r.key });
  for (const k of ['ip', 'status', 'q', 'cc', 'only'] as const) if (sp[k]) exportQs.set(k, sp[k]!);
  if (chosenValue) exportQs.set('host', chosenValue);
  return (
    <>
      <div className="page-head">
        <div><h1>{t('rq.title')}</h1><p className="lead">{t('rq.lead', { range: rangeLabel(r.key, t) })}</p></div>
        <RangeSwitch current={r.key} params={sp} />
      </div>

      <section className="card">
        <nav className="chips" aria-label={t('rq.quickFilters')}>
          {quick.map((c) => (
            <Link key={c.label} href={`?r=${r.key}${c.only ? `&only=${c.only}` : ''}${c.status ? `&status=${c.status}` : ''}${keep}`} aria-current={isOn(c) && !sp.ip && !sp.q && !sp.cc ? 'true' : undefined}>
              {c.label}{c.n !== undefined ? <span className="n">{n(c.n)}</span> : null}
            </Link>
          ))}
        </nav>
        <form className="toolbar" method="get">
          <input type="hidden" name="r" value={r.key} />
          {sp.only ? <input type="hidden" name="only" value={sp.only} /> : null}
          <div className="field"><label htmlFor="f-ip">{t('bview.ipAddress')}</label><input id="f-ip" name="ip" className="input sm" placeholder="203.0.113.42" defaultValue={sp.ip ?? ''} /></div>
          <div className="field wide"><label htmlFor="f-q">{t('rq.pathContains')}</label><input id="f-q" name="q" className="input sm" placeholder="/wp-login" defaultValue={sp.q ?? ''} /></div>
          <div className="field narrow"><label htmlFor="f-s">{t('bview.status')}</label><input id="f-s" name="status" className="input sm" placeholder="444, 5xx" defaultValue={sp.status ?? ''} /></div>
          <div className="field"><label htmlFor="f-host">{t('overview.site')}</label>
            <select id="f-host" name="host" className="input sm" defaultValue={chosenValue}>
              <option value="">{t('rq.allSites')}</option>
              {hosts.map((h) => <option key={h} value={h}>{h === '-' ? t('overview.noHost') : h === OTHER_HOSTS ? t('overview.otherHosts') : h === OWN_HOSTS ? t('rq.ownHosts') : h}</option>)}
            </select>
          </div>
          <div className="field narrow"><label htmlFor="f-cc">{t('bview.country')}</label><input id="f-cc" name="cc" className="input sm" placeholder="DE" maxLength={3} defaultValue={sp.cc ?? ''} /></div>
          <div className="actions">
            <button type="submit" className="btn primary" style={{ height: 40 }}>{t('rq.apply')}</button>
            {filtered ? <Link href={`?r=${r.key}`} className="btn" style={{ height: 40 }}>{t('rq.reset')}</Link> : null}
            {pg.total > 0 ? (
              <a href={`/api/requests/export?${exportQs}`} className="btn" style={{ height: 40 }} download
                title={t('rq.exportTitle', { n: n(pg.total) })}>{t('rq.export')}</a>
            ) : null}
          </div>
        </form>
      </section>

      <section className="card">
        {rows.length === 0 ? <p className="empty">{t('rq.empty')}</p> : (
          <div className="scroll-x">
            <table className="t stack" style={{ minWidth: 920 }}>
              <thead><tr><th>{t('bview.time')}</th><th>{t('bview.ipAddress')}</th><th>{t('bview.status')}</th><th>{t('overview.site')}</th><th>{t('rq.request')}</th><th className="right">{t('rq.duration')}</th><th>{t('rq.client')}</th></tr></thead>
              <tbody>
                {rows.map((x) => (
                  <tr key={x.id}>
                    <td className="faint nowrap">{f.when(x.ts)}</td>
                    <td><Ip ip={x.ip} cc={x.cc} /></td>
                    <td className="nowrap"><RequestStatus status={x.status} allow={x.allow} uar={x.uar} bot={x.bot} t={t} /></td>
                    <HostCell host={x.host} kind={hostKind(x.host, knownSet, own)} range={r.key} t={t} />
                    <td className="uri full">
                      {x.uri ? <><span className="faint">{x.method}</span> {x.uri}</> : <span className="faint">{t('rq.noSni')}</span>}
                      {/* details of the request (works without JavaScript): the whole User-Agent – hidden as a column on
                          small screens – and, with the permission for ban rules, the way to a rule for it */}
                      {x.ua ? (
                        <details className="rq-more">
                          <summary>{t('rq.details')}</summary>
                          <div className="rq-more-body">
                            <span className="faint">{t('rq.userAgent')}</span>
                            <span className="rq-ua">{x.ua}</span>
                            {canRules ? <Link className="btn xs" href={`/bans?tab=${UA_TAB}&${UA_PARAM}=${encodeURIComponent(x.ua.slice(0, UA_PARAM_MAX))}`}>{t('rq.blockAgent')}</Link> : null}
                          </div>
                        </details>
                      ) : null}
                    </td>
                    <td className="muted right nowrap m-hide">{x.rt !== null ? `${Math.round(x.rt * 1000)} ms` : ''}</td>
                    <td className="small faint ellipsis m-hide" style={{ maxWidth: 240 }} title={x.ua ?? ''}>{x.ua ?? ''}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        <Pager page={pg} sp={sp} label={t('rq.title')} />
      </section>
    </>
  );
}

/** the Site column: the host name the client sent, and what it is when it is not one of the sites – an own public
 *  address ("own line") or a name that belongs to no site ("foreign host"); "_" and "-" (no name) show as a dash */
function HostCell({ host, kind, range, t }: { host: string | null; kind: ReturnType<typeof hostKind>; range: string; t: Awaited<ReturnType<typeof getT>>['t'] }) {
  if (kind === 'none' || !host) return <td className="muted"><span className="faint" title={t('rq.kind.none')}>–</span></td>;
  const shown = normHost(host);
  return (
    <td className="muted">
      <div className="host-cell">
        <Link href={`?r=${range}&host=${encodeURIComponent(host)}`} className="muted" title={host}>{shown}</Link>
        {kind === 'own' ? <span className="badge info" title={t('rq.kindTitle.own')}>{t('rq.kind.own')}</span> : null}
        {kind === 'foreign' ? <span className="badge neutral" title={t('rq.kindTitle.foreign')}>{t('rq.kind.foreign')}</span> : null}
      </div>
    </td>
  );
}
