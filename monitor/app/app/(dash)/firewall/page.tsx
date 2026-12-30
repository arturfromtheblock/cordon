import { pageSlice, paginate, pagingSuffix, parsePaging } from '@/lib/paging';
import { Pager } from '@/components/Pager';
import Link from 'next/link';
import { getRange } from '@/lib/range';
import { internalWafHits, kpis, topRules, topWafIps, wafCount, wafList } from '@/lib/queries';
import { pct } from '@/lib/format';
import { RangeSwitch } from '@/components/RangeSwitch';
import { Ip } from '@/components/Ip';
import { pageUser } from '@/lib/auth';
import { firstParams } from '@/lib/range';
import { wafOutcome, wafOutcomeHint, wafOutcomeLabel } from '@/lib/waf';
import { getT } from '@/lib/i18n/server';
import type { T } from '@/lib/i18n';
import { wafEngine } from '@/lib/waf-engine';
import { agent } from '@/lib/control';
import { AGENT, call, type SitesReport } from '@/lib/sites-client';
import { covered, excludable, hitTarget, siteForHost, suggestPath } from '@/lib/waf-exception';
import { PageTabs } from '@/components/PageTabs';
import { WatchLevel } from '@/components/WatchLevel';
import { pickTab, tabHref } from '@/lib/tabs';
import { db } from '@/lib/db';
import { wafRuleText, watchTotals } from '@/lib/waf-watch';
import { uriPath } from '@/lib/ban-path-preview';
import { banCandidate, pathHit } from '@/lib/ban-path-suggest';
import { BanPathHit, BanPathHits, BanPathsMany } from '@/components/BanPathHit';
import { ExcludeHit, type ExcludeSite } from '@/components/ExcludeHit';

export const dynamic = 'force-dynamic';

export default async function Firewall({ searchParams }: { searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const me = await pageUser();
  if (!me) return null; // every page checks the session itself – client navigation skips the layout
  const { t, f } = await getT();
  const n = f.n;
  const sp = firstParams(await searchParams);
  const r = getRange(sp.r);
  const rule = sp.rule && /^\d{1,10}$/.test(sp.rule) ? sp.rule : undefined;
  const ip = sp.ip;
  const k = kpis(r);
  const rq = typeof sp.rq === 'string' ? sp.rq.slice(0, 60) : undefined;
  const rules = topRules(r, 1000, rq);
  const { rows: ruleRows, page: rulePage } = pageSlice(rules, parsePaging(sp, 'u'));
  const keep = pagingSuffix(sp, 'u'); // choosing a rule keeps the page of the rule list
  const hitPage = paginate(wafCount(r, { rule, ip }), parsePaging(sp));
  const hits = wafList(r, { rule, ip, limit: hitPage.per, offset: hitPage.offset }).map((x) => ({ ...x, path: banCandidate(uriPath(x.uri)) }));
  const canRules = me.perms.has('ban_rules');
  const internal = internalWafHits(r);
  const ips = topWafIps(r, 6);
  const rMax = Math.max(1, ...rules.map((x) => x.n));
  const sel = rule ? rules.find((x) => x.rule_id === rule) : undefined;
  const engine = await wafEngine(agent); // the engine nginx really runs with (agent GET /stack, cached 60 s); null = unknown
  // "Exclude" on a hit: only with the permission "sites", and only for sites whose WAF runs (the route checks again)
  const siteList = me.perms.has('sites') ? await call<SitesReport>(agent, 'GET', AGENT.sites, undefined, t) : null;
  const wafSites = siteList?.ok ? siteList.data.sites.filter((s) => s.enabled && s.waf !== 'off') : [];
  const pick: ExcludeSite[] = wafSites.map((s) => ({ id: s.id, label: `${s.id} · ${s.domains[0]}` }));
  const addr = (c: number) => t(c === 1 ? 'fw.addressOne' : 'fw.addressMany', { n: n(c) });
  // ?tab=watch: what only the watch level noticed – kept apart from the hits, nothing there was blocked
  const tab = pickTab(sp.tab, ['hits', 'watch']);
  const tabs = (
    <PageTabs label={t('fw.tabs')} items={[
      { key: 'hits', label: t('fw.tabHits'), href: tabHref(sp, 'hits', 'hits', ['r']), current: tab === 'hits' },
      { key: 'watch', label: t('fw.tabWatch'), count: n(watchTotals(db(), r.from, r.to).requests), href: tabHref(sp, 'watch', 'hits', ['r']), current: tab === 'watch' },
    ]} />
  );
  return (
    <>
      <div className="page-head">
        <div><h1>{t('fw.title')}</h1><p className="lead">{engine ? t('fw.leadEngine', { engine }) : t('fw.leadUnknown')}</p></div>
        <RangeSwitch current={r.key} params={sp} />
      </div>
      {tabs}
      {tab === 'watch' ? <WatchLevel r={r} sp={sp} rule={rule} ip={ip} /> : <>

      <section className="kpis" aria-label={t('bview.keyFigures')}>
        <div className="kpi"><span className="label">{t('fw.blocked')}</span><span className="value c-bad">{n(k.wafBlocked)}</span><span className="sub">{t('fw.blockedSub')}</span></div>
        <div className="kpi"><span className="label">{t('fw.matched')}</span><span className="value">{n(k.wafDetected)}</span><span className="sub">{t('fw.matchedSub', { n: n(k.wafDropped) })}</span></div>
        <div className="kpi"><span className="label">{t('fw.rules')}</span><span className="value">{n(k.wafRules)}</span><span className="sub">{t('fw.rulesSub')}</span></div>
        <div className="kpi"><span className="label">{t('bview.addresses')}</span><span className="value">{n(k.wafIps)}</span><span className="sub">{t('fw.clientsSub')}</span></div>
      </section>

      {internal.length ? (
        <section className="card callout">
          <div className="card-head"><h2>{t('fw.fpTitle')}</h2><span className="small">{t('fw.fpCount', { n: n(internal.reduce((s, x) => s + x.n, 0)) })}</span></div>
          <p style={{ lineHeight: 1.5 }}>{t('fw.fpText')}</p>
          <div className="list">
            {internal.map((x) => (
              <Link key={x.rule_id} href={`?r=${r.key}&rule=${encodeURIComponent(x.rule_id)}`} className="li" style={{ color: 'inherit' }}>
                <span style={{ color: 'var(--rej-text)', width: 72 }}>{x.rule_id}</span>
                <span className="ellipsis" style={{ flex: '1 1 auto' }}>{wafRuleText(x.rule_id, x.msg, t)}</span>
                <span className="nowrap">{n(x.n)} ×</span>
              </Link>
            ))}
          </div>
        </section>
      ) : (
        <section className="card calm"><p>{t('fw.fpNone')}</p></section>
      )}

      <div className="row h640">
        <section className="card" style={{ flex: '1 1 380px' }}>
          <div className="card-head">
            <h2>{t('fw.rules')}</h2>
            <form method="get" style={{ display: 'flex', gap: 6, alignItems: 'center' }}>
              <input type="hidden" name="r" value={r.key} />
              {rule ? <input type="hidden" name="rule" value={rule} /> : null}
              <input name="rq" className="input sm" placeholder={t('fw.ruleSearchPlaceholder')} defaultValue={rq ?? ''} style={{ width: 150 }} aria-label={t('fw.ruleSearch')} />
              {rq ? <Link className="small faint" href={`?r=${r.key}`}>{t('fw.clear')}</Link> : <span className="small faint">{t('fw.shown', { n: n(rules.length) })}</span>}
            </form>
          </div>
          <div className="card-body">
            {rules.length === 0 ? <p className="empty">{t('fw.noHitsPeriod')}</p> : ruleRows.map((x) => (
              <Link key={x.rule_id} className="rule" aria-current={rule === x.rule_id ? 'true' : undefined}
                href={`?r=${r.key}${rule === x.rule_id ? '' : `&rule=${encodeURIComponent(x.rule_id)}`}${rq ? `&rq=${encodeURIComponent(rq)}` : ''}${keep}`}>
                <span className="line"><span className="c-accent">{x.rule_id}</span><span className="ellipsis" style={{ flex: '1 1 auto' }} title={wafRuleText(x.rule_id, x.msg, t)}>{wafRuleText(x.rule_id, x.msg, t)}</span><span className="muted nowrap">{n(x.n)}</span></span>
                <span className="meter"><span style={{ width: `${pct(x.n, rMax)}%`, background: 'var(--warn)' }} /></span>
                <span className="small faint">{addr(x.ips)}</span>
              </Link>
            ))}
            <Pager page={rulePage} sp={sp} k="u" label={t('fw.rules')} />
            {ips.length ? (
              <>
                <h2 style={{ fontSize: 15, margin: '20px 0 6px' }}>{t('fw.topIps')}</h2>
                <div className="list">
                  {ips.map((x) => (
                    <div key={x.ip} className="li" style={{ minHeight: 40 }}>
                      <span style={{ flex: '1 1 auto' }}><Ip ip={x.ip} cc={x.cc} /></span>
                      <span className="muted nowrap">{t('fw.ipLine', { n: n(x.n), blocked: n(x.blocked) })}</span>
                      <Link href={`?r=${r.key}&ip=${encodeURIComponent(x.ip)}`} className="small">{t('fw.show')}</Link>
                    </div>
                  ))}
                </div>
              </>
            ) : null}
          </div>
          <p className="card-foot">{t('fw.selectRule')}</p>
        </section>

        <BanPathHits paths={canRules ? hits.flatMap((x) => x.path ?? []) : []}><section className="card" style={{ flex: '2 1 560px' }}>
          <div className="card-head"><h2>{rule ? (ip ? t('fw.titleRuleFrom', { rule, ip }) : t('fw.titleRule', { rule })) : (ip ? t('fw.titleLatestFrom', { ip }) : t('fw.titleLatest'))}</h2><span className="ip-tools">{canRules ? <BanPathsMany paths={hits.flatMap((x) => (x.path && pathHit(x.data) ? x.path : []))} note="WAF" /> : null}{rule || ip ? <Link href={`?r=${r.key}`}>{t('fw.showAll')}</Link> : <span className="small faint">{t('fw.newest')}</span>}</span></div>
          {sel ? <p className="muted" style={{ marginTop: -6 }}>{t('fw.ruleSummary', { msg: wafRuleText(sel.rule_id, sel.msg, t), n: n(sel.n), addresses: addr(sel.ips) })}</p> : null}
          <div className="card-body">
            {hits.length === 0 ? <p className="empty">{t('fw.noHits')}</p> : (
              <table className="t stack">
                <thead><tr><th>{t('bview.time')}</th><th>{t('bview.ipAddress')}</th><th>{t('fw.requestMatch')}</th><th>{t('fw.result')}</th></tr></thead>
                <tbody>
                  {hits.map((x) => (
                    <tr key={x.id}>
                      <td className="faint nowrap">{f.when(x.ts)}</td>
                      <td><Ip ip={x.ip} cc={x.cc} /></td>
                      <td className="uri full">
                        <span><span className="faint">{x.method}</span> {x.uri}</span>
                        <span className="sub">{rule ? '' : <><Link href={`?r=${r.key}&rule=${encodeURIComponent(x.rule_id)}`}>{x.rule_id}</Link> · </>}{wafRuleText(x.rule_id, x.msg, t)}{x.data ? `: ${x.data.slice(0, 160)}` : ''}</span>
                      </td>
                      <td className="act"><span className="act-stack"><Outcome code={x.http_code} edge={x.cordon_status} t={t} /><span className="fw-acts"><Exclude hit={x} sites={wafSites} pick={pick} t={t} />{canRules ? <BanPathHit path={x.path} note={`WAF ${x.rule_id}, ${x.ip}`} /> : null}</span></span></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
          <Pager page={hitPage} sp={sp} label={t('fw.titleLatest')} />
        </section></BanPathHits>
      </div>
      </>}
    </>
  );
}

/** final result of a hit: ModSecurity's decision plus what nginx did with the request (access log) */
function Outcome({ code, edge, t }: { code: number | null; edge: number | null; t: T['t'] }) {
  const o = wafOutcome(code, edge);
  const cls = o === 'blocked' ? 'badge waf' : o === 'passed' ? 'badge warn' : o === 'logged' ? 'badge neutral' : 'badge info';
  return <span className={cls} title={wafOutcomeHint(o, t)}>{wafOutcomeLabel(o, t)}</span>;
}

/** the "Exclude" button of a hit, "excluded" when an exception of its site already covers it, nothing when the rule
 *  cannot be excluded or nobody here may change sites */
function Exclude({ hit, sites, pick, t }: {
  hit: { rule_id: string; msg: string | null; method: string | null; uri: string | null; data: string | null; matched: string | null; host: string | null };
  sites: SitesReport['sites']; pick: ExcludeSite[]; t: T['t'];
}) {
  if (!sites.length || !excludable(hit.rule_id)) return null;
  const site = siteForHost(sites, hit.host);
  const target = hitTarget(hit.data, hit.matched);
  if (site && covered(site.wafExceptions ?? [], hit.rule_id, hit.uri, target)) return <span className="badge neutral" title={t('fw.excludedHint')}>{t('fw.excluded')}</span>;
  return <ExcludeHit rule={hit.rule_id} msg={hit.msg} request={`${hit.method ?? ''} ${(hit.uri ?? '').slice(0, 200)}`.trim()} path={suggestPath(hit.uri)} target={target} sites={pick} site={site?.id ?? null} />;
}
