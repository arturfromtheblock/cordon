import Link from 'next/link';
import { getRange, rangeLabel, RANGE_KEYS } from '@/lib/range';
import { monitorSettings } from '@/lib/settings-store';
import { readGeoPolicy } from '@/lib/geo-policy-store';
import { decoyPaths } from '@/lib/detect-file';
import { buckets, certInfo, change, kpis, liveEvents, mapTraffic, recentErrors, reqReason } from '@/lib/queries';
import { activeBans } from '@/lib/bans';
import { db, setting } from '@/lib/db';
import { recentRequests } from '@/lib/recent';
import { getT } from '@/lib/i18n/server';
import { explainError } from '@/lib/explain';
import { RequestStatus, codeClass } from '@/components/RequestStatus';
import { LayerRangeSwitch } from '@/components/MapLayer';
import { ViewGear } from '@/components/ViewGear';
import { readAppearance } from '@/lib/appearance-store';
import { ERR_GROUPS, errLevels, type Widget } from '@/lib/appearance';
import { niceScale } from '@/lib/chart-scale';
import { TopSources } from '@/components/TopSources';
import { Ip } from '@/components/Ip';
import { countryName, flagEmoji } from '@/lib/country';
import { WorldMap } from '@/components/WorldMap';
import { LatestRows } from '@/components/LatestRows';
import { eventKind, homeCountry } from '@/lib/worldmap';
import { pageUser } from '@/lib/auth';
import { firstParams } from '@/lib/range';
import { openSetupSteps, stepsFor, type StartStep } from '@/lib/sites-view';
import { wafEngine } from '@/lib/waf-engine';
import { readConfig } from '@/lib/notify/config';
import { agent } from '@/lib/control';
import { redirect } from 'next/navigation';
import { isDemo } from '@/lib/demo-flag';
import { readSetup } from '@/lib/setup-state';
import { setupHref } from '@/lib/setup-steps';

export const dynamic = 'force-dynamic';

/** where each open setup step is done */
const START_HREF: Record<StartStep, string> = {
  site: '/sites', cert: '/control', siteCert: '/sites', waf: '/settings?tab=system', wafUnknown: '/settings?tab=system', countries: '/settings?tab=countries',
  notify: '/settings?tab=notifications',
};

const LEVEL_TONE: Record<string, string> = { emerg: 'bad', alert: 'bad', crit: 'bad', error: 'bad', warn: 'rej' };


export default async function Overview({ searchParams }: { searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const me = await pageUser();
  if (!me) return null; // every page checks the session itself – client navigation skips the layout
  // a new installation: the setup assistant comes first, until it is finished or put aside (lib/setup-state.ts)
  const setup = me.perms.has('admin') ? readSetup(db()) : null;
  if (setup?.state === 'open' && !isDemo()) redirect('/setup');
  const { t, f, locale } = await getT();
  const n = f.n;
  const look = readAppearance(me.id);
  // parts switched off in the gear above the map; the others take the room (rows and columns follow the visible ones)
  const show = (w: Widget) => !look.hide.includes(w);
  const sp = firstParams(await searchParams);
  const r = getRange(sp.r);
  const rl = rangeLabel(r.key, t);
  const k = kpis(r);
  const bs = buckets(r);
  const events = liveEvents(20, undefined, undefined, t);
  const feed = events.filter((e) => e.kind !== 'Unban' && e.tone !== 'neutral').slice(0, 7); // "Live blocked": what the edge stopped, newest first
  const bans = activeBans();
  const latest = show('latest') ? recentRequests(db(), look.latest) : []; // 10, 25, 50 or 100 (LatestRows); the table keeps its height and scrolls
  const temp = bans.filter((b) => b.kind === 'temporary');
  const errors = show('errors') ? recentErrors(8, 0, undefined, errLevels(look.errs)) : []; // the full-width card shows eight (two columns)
  const cert = certInfo();
  const world = mapTraffic(r);
  const geoPolicy = readGeoPolicy();
  const home = homeCountry(world, monitorSettings().homeCountry, geoPolicy);
  const edgeCc = home;
  // only the steps this person can do (lib/sites-view.ts START_NEED); the engine is read from the agent (cached) only
  // for those who may change it – without it the step says "unknown", never "On"
  // "no notification channel switched on" is checked only for admins (the only ones who can set one up)
  // set up with the assistant: certificates count per site, and notifications are one of the features it offers – nothing
  // that was left off on purpose is called open; before the assistant existed everything stays as it was
  const assisted = readSetup(db()).state !== null;
  const steps = stepsFor(openSetupSteps(me.perms.has('admin') ? await wafEngine(agent) : null,
    me.perms.has('admin') && !assisted ? readConfig(setting).channels.some((c) => c.enabled) : undefined, assisted), me.perms);
  const resume = setup && (setup.state === 'open' || setup.state === 'later') ? setup.step : null;
  const startHref = (x: StartStep) => (resume && (x === 'site' || x === 'siteCert') ? setupHref('sites') : START_HREF[x]);
  const certDays = cert ? Math.floor((cert.notAfter - Date.now()) / 86400000) : null;

  const axisFmt = r.bucketMs >= 86400000 / 4 ? f.day : f.hm;
  const delta = change(k.total, k.prevTotal);

  const decoys = decoyPaths();
  const why = [
    { label: t('overview.why.noAnswer'), n: k.r444 - k.rUa, c: 'var(--rej)' },
    // closed by a user-agent rule (also 444): its own line once there is one
    ...(k.rUa > 0 ? [{ label: t('overview.why.userAgent'), n: k.rUa, c: 'var(--ban)' }] : []),
    { label: t('overview.why.rate'), n: k.r429, c: 'var(--rate)' },
    { label: t('overview.why.waf'), n: k.wafBlocked, c: 'var(--waf)' },
    { label: t('overview.why.tls'), n: k.r400, c: 'var(--faint)' },
  ];
  why.sort((p, q) => q.n - p.n); // the template lists the reasons largest first
  const chips = [
    { l: t('overview.kpi.requests'), v: n(k.total), s: delta !== null ? t('overview.kpi.vsBefore', { delta: `${delta >= 0 ? '+' : ''}${delta}` }) : t('overview.kpi.before', { n: n(k.prevTotal) }), dot: false },
    { l: t('overview.kpi.rejected'), v: n(k.rejected), s: t('overview.kpi.rateLimited', { n: n(k.r429) }), dot: false },
    { l: t('overview.kpi.waf'), v: n(k.wafBlocked), s: `${t('overview.kpi.rules', { n: n(k.wafRules) })}, ${t(k.wafIps === 1 ? 'fw.addressOne' : 'fw.addressMany', { n: n(k.wafIps) })}`, dot: k.wafBlocked > 0 },
    { l: t('overview.kpi.bans'), v: n(bans.length), s: t('overview.kpi.temporary', { n: n(temp.length) }), dot: false },
    { l: t('overview.kpi.errors'), v: n(k.s5xx), s: k.s5xx ? `502 × ${n(k.s502)}, 504 × ${n(k.s504)}` : t('overview.kpi.answered'), dot: k.s5xx > 0 },
    { l: t('overview.kpi.cert'), v: certDays === null ? '–' : `${certDays} d`, s: cert ? t('overview.kpi.renews') : t('overview.kpi.notReadable'), dot: certDays !== null && certDays < 14 },
  ];

  // live events: to the right of the map inside its card, or a card of its own when the map is switched off. Two lines
  // per event like the template: the address, then the reason and the path; the status code left, the country right
  const liveList = look.feed ? <aside className="live-list" aria-labelledby="live-h">
    <div className="live-head">
      <h2 id="live-h"><span className="live-dot" aria-hidden="true" />{t('overview.liveEvents')}</h2><Link href="/requests?only=rejected">{t('overview.allShort')}</Link>
    </div>
    {feed.length === 0 ? <p className="empty">{t('overview.quiet')}</p> : <div className="ev-list">{feed.map((e) => {
      const code = /^\d{3}$/.test(e.kind) ? Number(e.kind) : null;
      return (
        <div className={`ev t-${e.tone}`} key={e.key} data-ev-cc={e.cc && /^[A-Z]{2}$/.test(e.cc) ? e.cc : undefined}>
          <span className={`code-b ${code !== null ? codeClass(code) : e.kind === 'Ban' ? 's444' : e.kind === 'WAF' ? 's4' : 's2'}`}>{code !== null ? code : eventKind(t, e.kind)}</span>
          <div className="w" title={`${e.ip}${e.allow ? ` (${t('overview.allowlisted')})` : ''} ${e.msg}`}>
            <div className="ip-line"><Ip ip={e.ip} />{e.allow ? <> <span className="pill2">{t('overview.allowlisted')}</span></> : null}</div>
            <div className="why">{e.msg || f.hm(e.ts)}</div>
          </div>
          {e.cc && /^[A-Z]{2}$/.test(e.cc)
            ? <span className="cc-tag" title={countryName(e.cc, locale)}><span className="fl" role="img" aria-label={countryName(e.cc, locale)}>{flagEmoji(e.cc)}</span>{e.cc}</span>
            : <span className="faint small">{f.hm(e.ts)}</span>}
        </div>
      );
    })}</div>}
  </aside> : null;

  // the traffic chart (template): the newest 24 intervals of the range as bars – passed light, rejected ink at the foot,
  // a ring above the bar where the WAF struck; gridlines at 0, half and the round top value
  const tb = bs.slice(-24);
  const tScale = niceScale(Math.max(1, ...tb.map((b) => b.passed + b.rejected)));
  const CW = 960, CH = 220, PL = 40, PB = 24, PT = 8;
  const cy = (v: number) => CH - PB - (v / tScale.top) * (CH - PB - PT);
  const bw = (CW - PL) / Math.max(1, tb.length);
  const tAxis = tb.length ? [0, Math.floor((tb.length - 1) / 2), tb.length - 1].map((i, j) => ({ x: PL + i * bw + bw / 2, a: j === 0 ? 'start' as const : j === 2 ? 'end' as const : 'middle' as const, l: j === 2 ? t('overview.now') : axisFmt(tb[i].start) })) : [];
  const whyMax = Math.max(1, ...why.map((x) => x.n));
  return (
    <>
      <div className="page-head">
        <div><span className="eyebrow">{t('overview.eyebrow', { range: rl })}</span><h1>{t('nav.overview')}</h1></div>
        <div className="ov-tools">
          <LayerRangeSwitch label={t('range.label')} current={r.key} items={RANGE_KEYS.map((k) => ({ key: k, label: rangeLabel(k, t) }))} />
          <ViewGear kind="overview" title={t('overview.layout.title')} rows={[
            { id: 'feed', label: t('overview.liveEvents'), note: t('overview.layout.feedNote'), on: look.feed },
            { id: 'kpis', label: t('bview.keyFigures'), note: t('overview.layout.kpisNote'), on: look.kpis },
            ...([
              ['map', t('overview.layout.map')], ['chart', t('overview.traffic')], ['latest', t('overview.latest')], ['why', t('overview.whyTitle')],
              ['sources', t('overview.topCountries')], ['errors', t('overview.nginxErrors')],
            ] as [Widget, string][]).map(([id, label]) => ({ id, label, on: show(id), widget: true })),
          ]} />
        </div>
      </div>

      {steps.length || resume ? (
        <section className="card start-card" aria-labelledby="start-h">
          <div className="card-head"><h2 id="start-h">{t('start.title')}</h2>{steps.length ? <span className="faint small">{t('start.count', { n: steps.length })}</span> : null}</div>
          {resume ? <div className="start-resume"><p className="muted">{t('setup.start.text', { step: t(`setup.step.${resume}`) })}</p><Link href="/setup" className="btn primary">{t('setup.hint')}</Link></div> : null}
          <ol className="start-steps">
            {steps.map((x) => (
              <li key={x}><Link href={startHref(x)}><b>{t(`start.${x}.title`)}</b><span>{t(`start.${x}.text`)}</span></Link></li>
            ))}
          </ol>
          <p className="card-foot">{t('start.foot')}</p>
        </section>
      ) : null}

      {/* key figures: one row of six above the map (three per row on medium widths, two on phones); a dot only where
          something needs a look (WAF blocks, server errors), like the template */}
      {look.kpis ? <section className="figrow" aria-label={t('bview.keyFigures')}>
        {chips.map((x) => (
          <div key={x.l} className="fig">
            <span className="l">{x.dot ? <i className="sdot bad" aria-hidden="true" /> : null}{x.l}</span>
            <span className="v"><span className="tick" key={x.v}>{x.v}</span></span>
            <span className="s">{x.s}</span>
          </div>
        ))}
      </section> : null}

      {show('map')
        ? <WorldMap data={world} rangeKey={r.key} edgeCc={edgeCc} view={look.map} canBlock={me.perms.has('countries')} blockMode={geoPolicy?.mode === 'block'} geo={geoPolicy ? { mode: geoPolicy.mode, countries: [...geoPolicy.countries] } : null}
          events={events.map((e) => ({ key: e.key, cc: e.cc, tone: e.tone, kind: e.kind, ip: e.ip, msg: e.msg, ts: e.ts }))} aside={liveList} />
        : look.feed ? <section className="card live-card">{liveList}</section> : null}

      {show('chart') ? <section className="card t-chart" aria-labelledby="traffic-h">
        <div className="card-h">
          <h2 id="traffic-h">{t('overview.traffic')}</h2>
          <span className="spacer" />
          <div className="legend">
            <span><i className="sw" style={{ background: 'var(--line)' }} />{t('cty.passed')}</span>
            <span><i className="sw" style={{ background: 'var(--text)' }} />{t('overview.rejectedLegend')}</span>
            <span><i className="sw ring" />{t('overview.wafHit')}</span>
          </div>
        </div>
        <svg viewBox={`0 0 ${CW} ${CH}`} role="img" aria-label={t('overview.chartLabel', { range: rl, total: n(tb.reduce((a2, b2) => a2 + b2.passed + b2.rejected + b2.waf, 0)),
          rejected: n(tb.reduce((a2, b2) => a2 + b2.rejected, 0)), waf: n(tb.reduce((a2, b2) => a2 + b2.waf, 0)) })}>
          {[0, tScale.top / 2, tScale.top].map((v) => (
            <g key={v}><line className="gl" x1={PL} x2={CW} y1={cy(v)} y2={cy(v)} /><text className="yl" x={PL - 8} y={cy(v) + 4} textAnchor="end">{n(Math.round(v))}</text></g>
          ))}
          {tb.map((b2, i) => {
            const x = PL + i * bw + 3, w = Math.max(1, bw - 6), tot = b2.passed + b2.rejected;
            return (
              <g key={b2.start}>
                <title>{t('overview.barTitle', { time: axisFmt(b2.start), passed: n(b2.passed), rejected: n(b2.rejected), waf: n(b2.waf) })}</title>
                <rect className="b-pass" x={x} y={cy(tot)} width={w} height={Math.max(0, cy(b2.rejected) - cy(tot))} rx={2} />
                <rect className="b-rej" x={x} y={cy(b2.rejected)} width={w} height={Math.max(0, CH - PB - cy(b2.rejected))} />
                {b2.waf ? <circle className="b-waf" cx={x + w / 2} cy={cy(tot) - 8} r={3} /> : null}
              </g>
            );
          })}
          {tAxis.map((a2) => <text key={a2.l + a2.x} className="xl" x={a2.x} y={CH - 6} textAnchor={a2.a}>{a2.l}</text>)}
        </svg>
      </section> : null}

      {show('latest') || show('why') || show('sources') ? <div className={`ov-grid${show('latest') && (show('why') || show('sources')) ? ' g-2-1' : ''}`}>
        {show('latest') ? <section className="card flush ov-latest" aria-labelledby="latest-h">
          <div className="card-h"><h2 id="latest-h">{t('overview.latest')}</h2><span className="spacer" /><Link className="dim small" href={`/requests?r=${r.key}`}>{t('overview.allRequests')}</Link></div>
          {latest.length === 0 ? <p className="empty" style={{ padding: '0 24px 20px' }}>{t('overview.noRequests')}</p> : (
            <div className="tw">
              <table className="lt">
                <thead><tr><th>{t('bview.time')}</th><th>{t('overview.address')}</th><th>{t('rq.request')}</th><th className="r">{t('bview.status')}</th></tr></thead>
                <tbody>
                  {latest.map((x) => {
                    const why2 = reqReason(x, t, decoys);
                    return (
                      <tr key={x.id}>
                        <td className="dim nowrap">{f.time(x.ts)}</td>
                        <td className="nowrap">{x.cc && /^[A-Z]{2}$/.test(x.cc) ? <span className="cc-tag" title={countryName(x.cc, locale)}><span className="fl" aria-hidden="true">{flagEmoji(x.cc)}</span>{x.cc}</span> : null}<Ip ip={x.ip} /></td>
                        <td className="path">{x.uri ? <><span className="faint">{x.method}</span> {x.uri}</> : <span className="faint">{t('rq.noSni')}</span>}
                          {why2 || x.allow || x.host ? <div className="small dim">{[why2, x.allow ? t('overview.allowlisted') : '', x.host ?? ''].filter(Boolean).join(' · ')}</div> : null}</td>
                        <td className="r nowrap"><RequestStatus status={x.status} allow={null} uar={x.uar} bot={x.bot} t={t} /></td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
          <div className="lt-foot">
            <span className="small faint">{t('overview.latestFoot', { n: n(k.total), range: rl })}</span>
            <LatestRows current={look.latest} />
          </div>
        </section> : null}
        {show('why') || show('sources') ? <div className="ov-stack">
          {show('why') ? <section className="card" aria-labelledby="why-h">
            <div className="card-h"><h2 id="why-h">{t('overview.whyTitle')}</h2></div>
            <div className="rows">
              {why.map((x) => (
                <div key={x.label} className="why-row">
                  <div className="why-top"><span className="ellipsis" title={x.label}>{x.label}</span><span className="tnum">{n(x.n)}</span></div>
                  <div className="meter2"><i style={{ width: `${(x.n / whyMax) * 100}%` }} /></div>
                </div>
              ))}
            </div>
          </section> : null}
          {show('sources') ? <TopSources world={world} rangeKey={r.key} /> : null}
        </div> : null}
      </div> : null}

      {/* nginx errors over the full width (v0.21.3: the WAF rules, ban rules and site cards left the overview) */}
      {show('errors') ? <section className="card ov-errors" aria-labelledby="err-h">
        <div className="card-h">
          <h2 id="err-h">{t('overview.nginxErrors')}</h2>
          <span className="spacer" />
          <Link href="/errors">{t('nav.errors')}</Link>
          <ViewGear kind="errors" small title={t('overview.errLevels.title')} rows={ERR_GROUPS.map((g) => ({
            id: g, label: t(`overview.errLevels.${g}`), note: t(`overview.errLevels.${g}Note`), on: look.errs.includes(g),
          }))} />
        </div>
        {errors.length === 0 ? <p className="empty">{t(look.errs.length === ERR_GROUPS.length ? 'overview.noErrors' : 'overview.errLevels.none')}</p> : (
          // two columns of four on wide screens, one column on phones
          <div className="err-grid">
            {errors.slice(0, 8).map((x) => {
              const ex = explainError(x.msg, t);
              return (
                <div key={x.id} className="err-item">
                  <span className="err-top"><span className={`badge ${LEVEL_TONE[x.level] ?? 'neutral'}`}>{x.level}</span><span className="faint">{f.time(x.ts)}</span></span>
                  <span className="err-t">{ex.title}</span>
                  <span className="raw clamp2" title={x.msg}>{x.msg}</span>
                </div>
              );
            })}
          </div>
        )}
        <p className="card-foot">{t('overview.errorsFoot')}</p>
      </section> : null}
    </>
  );
}
