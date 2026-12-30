import net from 'node:net';
import Link from 'next/link';
import { notFound } from 'next/navigation';
import { liveEvents, type LiveEvent } from '@/lib/queries';
import { db } from '@/lib/db';
import type { ReactNode } from 'react';
import { ipActions, ipBanCount, ipBanned, ipBans, ipGroup, ipHours, ipPathCount, ipPathPage, ipRules, ipSums, ipUaPage, ipWaf, ipWafCount } from '@/lib/ip-report';
import { pageSlice, paginate, parsePaging } from '@/lib/paging';
import { pickTab, tabHref } from '@/lib/tabs';
import { chartSeries } from '@/lib/report-series';
import { attackFamilies } from '@/lib/abuse-text';
import { ATTACK_KIND } from '@/lib/attack-kinds';
import { uriPath } from '@/lib/ban-path-preview';
import { banCandidate, pathHit, pathProbe } from '@/lib/ban-path-suggest';
import { threatListsWith } from '@/lib/threat';
import { reverseDns } from '@/lib/abuse';
import { PageTabs } from '@/components/PageTabs';
import { BarList, ColumnChart } from '@/components/ReportParts';
import { BanPathHit, BanPathHits, BanPathsMany } from '@/components/BanPathHit';
import { Pager } from '@/components/Pager';
import { activeBans } from '@/lib/bans';
import { country } from '@/lib/geo';
import { countryName, flagEmoji } from '@/lib/country';
import { firstParams } from '@/lib/range';
import { ConfirmAction } from '@/components/ConfirmAction';
import { FitList } from '@/components/FitList';
import { AbuseReport } from '@/components/AbuseReport';
import { isPrivate } from '@/lib/geo';
import { isAllowable } from '@/lib/allowlist';
import { statusTone } from '@/lib/explain';
import { pageUser } from '@/lib/auth';
import { abuseContactQuick } from '@/lib/rdap';
import { banLevelLabel, fMinutes, readPolicy } from '@/lib/policy';
import { banEnds, type BanEnd } from '@/lib/ban-end';
import { isCrossSiteJail, jailHint } from '@/lib/jail-xs';
import { wafRuleText } from '@/lib/waf-watch';
import { getT } from '@/lib/i18n/server';
import type { T } from '@/lib/i18n';

export const dynamic = 'force-dynamic';

// a timeline line longer than this gets its full text as a tooltip (it may be cut after three lines)
const LONG = 120;
const DOT: Record<string, string> = { ban: 'var(--ban)', waf: 'var(--waf)', rej: 'var(--rej)', rate: 'var(--rate)', ok: 'var(--ok)', neutral: 'var(--faint)' };
function story(e: LiveEvent, t: T['t'], ends: Map<string, BanEnd>): { title: string; detail: string } {
  if (e.kind === 'Ban') return { title: t('ip.storyBan'), detail: isCrossSiteJail(e.msg) ? t('jail.xsStory', { jail: e.msg }) : t('ip.storyBanDetail', { jail: e.msg || t('ip.storyUnknownJail') }) };
  if (e.kind === 'Unban') {
    const end = ends.get(e.key);
    if (end?.why === 'expired') return { title: t('ip.storyExpired'), detail: t('ip.storyExpiredDetail', { length: fMinutes(end.minutes, t) }) };
    return end?.why === 'hand' ? { title: t('ip.storyUnban'), detail: t('ip.storyUnbanDetail') } : { title: t('ip.storyEnded'), detail: t('ip.storyEndedDetail') };
  }
  if (e.kind.startsWith('WAF')) return { title: e.kind === 'WAF' ? t('ip.storyWafBlocked') : t('ip.storyWafMatched'), detail: e.msg };
  const [head, ...rest] = e.msg.split(' · ');
  return { title: `${head} (${e.kind})`, detail: rest.join(' · ') || '' };
}

const TABS = ['overview', 'waf', 'paths', 'bans'] as const;
/** "_" in the log = the client named no host */
const named = (host: string | null) => (host === '_' ? '' : host ?? '');

// Address page: who it is and what can be done on top (the buttons have a row of their own, so their place never depends
// on the length of the texts), key figures, then four views: overview, WAF hits, paths, bans.
export default async function IpPage({ params, searchParams }: { params: Promise<{ ip: string }>; searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const me = await pageUser();
  if (!me) return null; // every page checks the session itself – client navigation skips the layout
  const { t, f, locale } = await getT();
  const n = f.n;
  const canBan = me.perms.has('bans'), canRules = me.perms.has('ban_rules');
  // Next.js hands over the segment decoded already; a second decode only matters for older links and must not throw
  // on a literal "%" (/ip/%25 → URIError → 500)
  const raw = (await params).ip;
  let ip = raw;
  try { ip = decodeURIComponent(raw); } catch { notFound(); }
  if (!net.isIP(ip)) notFound();
  const d = db(), sp = firstParams(await searchParams);
  const tab = pickTab(sp.tab, TABS);
  const s = ipSums(d, ip);
  const wafTotal = ipWafCount(d, ip), pathTotal = ipPathCount(d, ip), banned = ipBanned(d, ip), banTotal = ipBanCount(d, ip);
  const ban = activeBans().find((b) => b.ip === ip);
  const cc = country(ip);
  // network owner (hosting provider / ISP) and its abuse address via RDAP – cached for a day, never blocks the page long
  const owner = isPrivate(ip) ? null : await abuseContactQuick(ip, isPrivate);
  const self = `/ip/${encodeURIComponent(ip)}`;
  const banText = !ban ? t('ip.notBanned') : ban.kind !== 'temporary' ? t('ip.banPermanent') : ban.bantime === null ? t('ip.banNow')
    : ban.until ? t('ip.banForEnds', { level: banLevelLabel(ban.bantime, ban.kind, t), until: f.until(ban.until) }) : t('ip.banFor', { level: banLevelLabel(ban.bantime, ban.kind, t) });
  const code = (x: number | null) => (x === null ? '–' : <span className={`badge ${statusTone(x)}`}>{x}</span>);
  const link = (key: (typeof TABS)[number], label: string, count?: number) => ({ key, label, count: count === undefined ? undefined : n(count), href: tabHref(sp, key, TABS[0]), current: tab === key });
  return (
    <>
      <Link href="/bans" className="small">{t('ip.back')}</Link>
      <header className="ip-head">
        <div className="ip-title">
          <h1>{ip}</h1>
          <span className={`badge ${ban ? 'warn' : 'ok'} ip-state`}>{banText}</span>
        </div>
        <p className="lead">{flagEmoji(cc) ? <span aria-hidden="true" style={{ marginRight: 6 }}>{flagEmoji(cc)}</span> : null}{countryName(cc, locale)}{owner?.org || owner?.network ? ` · ${owner.org ?? owner.network}` : ''}{s.first ? t('ip.firstLast', { first: f.when(s.first), last: f.when(s.last!) }) : t('ip.noStored')}</p>
        <div className="ip-acts">
          <Link href={`${self}/report`} className="btn">{t('ip.report')}</Link>
          {me.perms.has('abuse') && !isPrivate(ip) && (s.total || wafTotal || banned) ? <AbuseReport ip={ip} /> : null}
          {me.perms.has('allowlist') && isAllowable(ip) ? <Link href={`/allowlist?ip=${encodeURIComponent(ip)}`} className="btn">{t('ip.addAllowlist')}</Link> : null}
          {canBan && (!ban || ban.kind === 'temporary') ? (
            <ConfirmAction label={t('ip.banButton')} buttonClass="btn danger" variant="danger" title={t('banForm.title', { ip })}
              description={t('ip.banDesc')} payload={{ action: 'ban', ip }} confirmLabel={t('banForm.confirm')} noPassword askReason />
          ) : null}
          {ban && canBan ? (
            <ConfirmAction label={t('ip.unban')} title={t('bans.unbanTitle', { ip })} description={t('bans.unbanDesc')} payload={{ action: 'unban', ip }} confirmLabel={t('bans.unban')} noPassword askReason />
          ) : null}
        </div>
      </header>

      <section className="kpis sm ip-kpis" aria-label={t('bview.keyFigures')}>
        <div className="kpi"><span className="value">{n(s.total)}</span><span className="label">{t('ip.kpiRequests')}</span></div>
        <div className="kpi"><span className="value c-warn">{n(s.rejected + s.blocked)}</span><span className="label">{t('rep.kpiStopped')}</span></div>
        <div className="kpi"><span className="value">{n(s.passed)}</span><span className="label">{t('rep.kpiPassed')}</span></div>
        <div className="kpi"><span className="value">{n(wafTotal)}</span><span className="label">{t('ip.kpiWaf')}</span></div>
        <div className="kpi"><span className="value">{n(pathTotal)}</span><span className="label">{t('ip.kpiPaths')}</span></div>
        <div className="kpi"><span className={`value${banned ? ' c-bad' : ''}`}>{n(banned)}</span><span className="label">{t('ip.kpiBans')}</span></div>
      </section>

      <PageTabs label={t('ip.tabs')} items={[link('overview', t('ip.tabOverview')), link('waf', t('ip.wafTitle'), wafTotal), link('paths', t('ip.paths'), pathTotal), link('bans', t('ip.bansTitle'), banTotal)]} />

      {tab === 'overview' ? await overview() : tab === 'waf' ? wafHits() : tab === 'paths' ? paths() : bans()}
    </>
  );

  async function overview() {
    const rdns = await reverseDns(ip, 800);
    const events = liveEvents(40, Date.now() - 90 * 86400000, ip, t);
    const ends = banEnds(d, ip, Date.now() - 90 * 86400000, readPolicy().policy.stages);
    // newest first in `events`; shown oldest → newest. FitList keeps the newest ones that fit (rank = age), at least 10 rows
    const timeline = events.slice(0, 40).map((e, rank) => ({ e, rank })).reverse();
    const firstShown = timeline[0]?.e.ts;
    const chart = chartSeries(ipHours(d, ip), f);
    const kinds = attackFamilies(ipRules(d, ip));
    const hosts = ipGroup<{ host: string; n: number }>(d, ip, 'host').filter((x) => named(x.host));
    const statuses = ipGroup<{ status: number; n: number }>(d, ip, 'status');
    const { rows: uas, page: uaPage } = ipUaPage(d, ip, parsePaging(sp, 'u'));
    const lists = threatListsWith(ip);
    const facts: [string, ReactNode][] = [
      [t('rep.owner'), [owner?.org, owner?.network].filter(Boolean).join(' · ') || t('rep.unknown')],
      [t('rep.contact'), owner?.emails[0] ?? t('rep.unknown')],
      [t('rep.rdns'), rdns === undefined ? t('rep.unknown') : rdns ?? t('rep.none')],
      [t('rep.lists'), lists.length ? lists.join(', ') : t('rep.listsNo')],
      [t('rep.hosts'), hosts.slice(0, 5).map((x) => `${x.host} (${n(x.n)})`).join(', ') || '–'],
      [t('rep.bytes'), f.bytes(s.bytes)],
      [t('ip.answers'), statuses.length ? <span className="rep-codes">{statuses.slice(0, 8).map((x) => <span key={x.status} className={`badge ${statusTone(x.status)}`}>{x.status} × {n(x.n)}</span>)}</span> : '–'],
    ];
    return (
      <>
        {s.total ? (
          <div className="row">
            <section className="card" style={{ flex: '3 1 560px' }}>
              <h2>{t('rep.activity')} <span className="faint">{t(`rep.per.${chart.unit}`)}</span></h2>
              <ColumnChart bars={chart.bars} label={t('rep.activity')} stopped={t('rep.kpiStopped')} rest={t('rep.other')} n={n} />
            </section>
            <section className="card" style={{ flex: '2 1 360px' }}>
              <h2>{t('rep.kinds')}</h2>
              {kinds.length ? <BarList n={n} rows={kinds.slice(0, 5).map((k) => ({ key: String(k.family), label: t(`rep.k.${ATTACK_KIND[k.family]}`), n: k.n }))} /> : <p className="empty">{t('rep.noKinds')}</p>}
            </section>
          </div>
        ) : null}
        <div className="row">
          <section className="card" style={{ flex: '3 1 560px' }}>
            <div className="card-head"><h2>{t('ip.happened')}</h2><Link href={`/requests?r=30d&ip=${encodeURIComponent(ip)}`}>{t('ip.allRequests')}</Link></div>
            {timeline.length === 0 ? <p className="empty">{t('ip.nothing')}</p> : (
              <FitList className="ip-tl" min={10} sig={timeline.map((x) => x.e.key).join(',')}><ol className="tl">
                {s.first && firstShown && s.first < firstShown - 60000 ? (
                  <li data-fit={0}><span className="when">{f.when(s.first)}</span><span className="rail"><i style={{ background: 'var(--passed)' }} /><b /></span>
                    <span className="what"><span>{t('ip.firstContact')}</span><span className="d">{t('ip.firstContactDetail')}</span></span></li>
                ) : null}
                {timeline.map(({ e, rank }) => {
                  const st = story(e, t, ends);
                  return (
                    <li key={e.key} data-fit={rank} hidden={rank >= 9}><span className="when">{f.when(e.ts)}</span><span className="rail"><i style={{ background: DOT[e.tone] }} /><b /></span>
                      <span className="what"><span title={st.title.length > LONG ? st.title : undefined}>{st.title}</span>{st.detail ? <span className="d" title={st.detail.length > LONG ? st.detail : undefined}>{st.detail}</span> : null}</span></li>
                  );
                })}
              </ol></FitList>
            )}
            <p className="card-foot">{t('ip.timelineFoot')}</p>
          </section>
          <div className="stack-col" style={{ flex: '2 1 360px' }}>
            <section className="card">
              <h2>{t('ip.about')}</h2>
              <dl className="setup-facts rep-facts">{facts.map(([k, v]) => <div key={k}><dt className="muted">{k}</dt><dd>{v}</dd></div>)}</dl>
            </section>
            <section className="card">
              <h2>{t('rq.client')}</h2>
              {uas.length === 0 ? <p className="empty">{t('ip.noUa')}</p> : (
                <table className="t ip-t">
                  <thead><tr><th>{t('ip.colUa')}</th><th className="right">{t('ip.colCount')}</th></tr></thead>
                  <tbody>{uas.map((u) => <tr key={u.ua}><td className="any">{u.ua}</td><td className="right nowrap">{n(u.n)}</td></tr>)}</tbody>
                </table>
              )}
              <Pager page={uaPage} sp={sp} k="u" label={t('rq.client')} />
            </section>
          </div>
        </div>
      </>
    );
  }

  function wafHits() {
    const page = paginate(wafTotal, parsePaging(sp, 'w'));
    const waf = ipWaf(d, ip, { limit: page.per, offset: page.offset }).map((w) => ({ ...w, path: banCandidate(uriPath(w.uri)) }));
    return (
      <BanPathHits paths={canRules ? waf.flatMap((w) => w.path ?? []) : []}>
        <section className="card">
          <div className="card-head"><h2>{t('ip.wafTitle')}</h2><span className="ip-tools">{canRules ? <BanPathsMany paths={waf.flatMap((w) => (w.path && pathHit(w.data) ? w.path : []))} note={`WAF, ${ip}`} /> : null}<Link href={`/firewall?r=30d&ip=${encodeURIComponent(ip)}`}>{t('fw.title')}</Link></span></div>
          {waf.length === 0 ? <p className="empty">{t('ip.noWaf')}</p> : (
            <table className="t stack rep-t">
              <thead><tr><th>{t('bview.time')}</th><th>{t('fw.requestMatch')}</th><th>{t('ip.colAnswer')}</th>{canRules ? <th /> : null}</tr></thead>
              <tbody>
                {waf.map((w) => (
                  <tr key={w.id}>
                    <td className="faint nowrap">{f.when(w.ts)}</td>
                    <td className="any full"><span><span className="faint">{w.method} {named(w.host)}</span>{w.uri}</span>
                      <span className="sub">{w.rule_id} · {wafRuleText(w.rule_id, w.msg, t)}{w.data ? `: ${w.data.slice(0, 160)}` : ''}</span></td>
                    <td>{code(w.http_code)}</td>
                    {canRules ? <td className="act bp-cell"><BanPathHit path={w.path} note={`WAF ${w.rule_id}, ${ip}`} /></td> : null}
                  </tr>
                ))}
              </tbody>
            </table>
          )}
          <Pager page={page} sp={sp} k="w" label={t('ip.wafTitle')} />
          {canRules && waf.length ? <p className="card-foot">{t('ip.pathsHint')}</p> : null}
        </section>
      </BanPathHits>
    );
  }

  function paths() {
    const { rows, page } = ipPathPage(d, ip, parsePaging(sp, 'p'));
    const list = rows.map((p) => ({ ...p, path: banCandidate(uriPath(p.uri)) }));
    return (
      <BanPathHits paths={canRules ? list.flatMap((p) => p.path ?? []) : []}>
        <section className="card">
          <div className="card-head"><h2>{t('ip.paths')}</h2><span className="ip-tools">{canRules ? <BanPathsMany paths={list.flatMap((p) => (p.path && pathProbe(p.uri, p.status) ? p.path : []))} note={ip} /> : null}<Link href={`/requests?r=30d&ip=${encodeURIComponent(ip)}`}>{t('ip.allRequests')}</Link></span></div>
          {list.length === 0 ? <p className="empty">{t('ip.noPaths')}</p> : (
            <table className="t stack rep-t">
              <thead><tr><th>{t('ip.colPath')}</th><th>{t('ip.colAnswer')}</th><th className="right">{t('ip.colCount')}</th><th>{t('ip.colLast')}</th>{canRules ? <th /> : null}</tr></thead>
              <tbody>
                {list.map((p) => (
                  <tr key={`${p.status} ${p.uri}`}>
                    <td className="any full mono">{p.uri}</td>
                    <td>{code(p.status)}</td>
                    <td className="right nowrap">{n(p.n)}<span className="only-phone faint"> ×</span></td>
                    <td className="faint nowrap">{f.when(p.last)}</td>
                    {canRules ? <td className="act bp-cell"><BanPathHit path={p.path} note={ip} /></td> : null}
                  </tr>
                ))}
              </tbody>
            </table>
          )}
          <Pager page={page} sp={sp} k="p" label={t('ip.paths')} />
          {canRules && list.length ? <p className="card-foot">{t('ip.pathsHint')}</p> : null}
        </section>
      </BanPathHits>
    );
  }

  function bans() {
    const page = paginate(banTotal, parsePaging(sp, 'b')), hist = ipBans(d, ip, { limit: page.per, offset: page.offset });
    const { rows: actions, page: actPage } = pageSlice(me!.perms.has('action_log') ? ipActions(d, ip) : [], parsePaging(sp, 'a'));
    return (
      <>
        <section className="card">
          <h2>{t('ip.bansTitle')}</h2>
          {hist.length === 0 ? <p className="empty">{t('ip.noBans')}</p> : (
            <table className="t stack rep-t">
              <thead><tr><th>{t('bview.time')}</th><th>{t('ip.colAction')}</th><th>Jail</th></tr></thead>
              <tbody>{hist.map((h) => (
                <tr key={h.id}>
                  <td className="faint nowrap">{f.when(h.ts)}</td>
                  <td><span className={`badge ${h.action === 'unban' ? 'ok' : 'ban'}`}>{t(h.action === 'unban' ? 'bans.histUnban' : h.action === 'restore' ? 'bans.histRestore' : 'bans.histBan')}</span></td>
                  <td className="any full">{h.jail}{jailHint(h.jail) ? <span className="sub">{t(jailHint(h.jail)!)}</span> : null}</td>
                </tr>))}
              </tbody>
            </table>
          )}
          <Pager page={page} sp={sp} k="b" label={t('ip.bansTitle')} />
        </section>
        {actPage.total ? (
          <section className="card">
            <h2>{t('rep.actions')}</h2>
            <table className="t stack rep-t">
              <thead><tr><th>{t('bview.time')}</th><th>{t('pg.control.colWho')}</th><th>{t('pg.control.colWhat')}</th></tr></thead>
              <tbody>{actions.map((a) => (
                <tr key={a.id}>
                  <td className="faint nowrap">{f.when(a.ts)}</td>
                  <td><span className="rep-who">{a.actor}</span></td>
                  <td className="any full">{a.ok ? '' : `${t('pg.control.failed')}: `}{a.action} {a.target}{a.reason ? <span className="sub">{a.reason}</span> : null}</td>
                </tr>))}
              </tbody>
            </table>
            <Pager page={actPage} sp={sp} k="a" label={t('rep.actions')} />
          </section>
        ) : null}
      </>
    );
  }
}
