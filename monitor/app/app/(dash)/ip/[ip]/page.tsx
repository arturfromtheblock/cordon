import net from 'node:net';
import Link from 'next/link';
import { notFound } from 'next/navigation';
import { ipStatuses, ipSummary, liveEvents, type LiveEvent } from '@/lib/queries';
import { db } from '@/lib/db';
import { ipBanCount, ipBans, ipPathPage, ipUaPage, ipWaf, ipWafCount } from '@/lib/ip-report';
import { paginate, parsePaging } from '@/lib/paging';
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
import { banLevelLabel } from '@/lib/policy';
import { isCrossSiteJail, jailHint } from '@/lib/jail-xs';
import { wafRuleText } from '@/lib/waf-watch';
import { getT } from '@/lib/i18n/server';
import type { T } from '@/lib/i18n';

export const dynamic = 'force-dynamic';

// a timeline line longer than this gets its full text as a tooltip (it may be cut after three lines)
const LONG = 120;
const DOT: Record<string, string> = { ban: 'var(--ban)', waf: 'var(--waf)', rej: 'var(--rej)', rate: 'var(--rate)', ok: 'var(--ok)', neutral: 'var(--faint)' };
function story(e: LiveEvent, t: T['t']): { title: string; detail: string } {
  if (e.kind === 'Ban') return { title: t('ip.storyBan'), detail: isCrossSiteJail(e.msg) ? t('jail.xsStory', { jail: e.msg }) : t('ip.storyBanDetail', { jail: e.msg || t('ip.storyUnknownJail') }) };
  if (e.kind === 'Unban') return { title: t('ip.storyUnban'), detail: t('ip.storyUnbanDetail') };
  if (e.kind.startsWith('WAF')) return { title: e.kind === 'WAF' ? t('ip.storyWafBlocked') : t('ip.storyWafMatched'), detail: e.msg };
  const [head, ...rest] = e.msg.split(' · ');
  return { title: `${head} (${e.kind})`, detail: rest.join(' · ') || '' };
}

export default async function IpPage({ params, searchParams }: { params: Promise<{ ip: string }>; searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const me = await pageUser();
  if (!me) return null; // every page checks the session itself – client navigation skips the layout
  const { t, f, locale } = await getT();
  const n = f.n;
  const canBan = me.perms.has('bans');
  // Next.js hands over the segment decoded already; a second decode only matters for older links and must not throw
  // on a literal "%" (/ip/%25 → URIError → 500)
  const raw = (await params).ip;
  let ip = raw;
  try { ip = decodeURIComponent(raw); } catch { notFound(); }
  if (!net.isIP(ip)) notFound();
  const s = ipSummary(ip);
  const ban = activeBans().find((b) => b.ip === ip);
  const cc = s.cc ?? country(ip);
  const events = liveEvents(40, Date.now() - 90 * 86400000, ip, t);
  // one page of rows per table: p paths, u user agents, w WAF hits, b bans (?ppage=2 …)
  const sp = firstParams(await searchParams), d = db();
  const { rows: paths, page: pathPage } = ipPathPage(d, ip, parsePaging(sp, 'p'));
  const { rows: uas, page: uaPage } = ipUaPage(d, ip, parsePaging(sp, 'u'));
  const wafPage = paginate(ipWafCount(d, ip), parsePaging(sp, 'w')), waf = ipWaf(d, ip, { limit: wafPage.per, offset: wafPage.offset });
  const banPage = paginate(ipBanCount(d, ip), parsePaging(sp, 'b')), hist = ipBans(d, ip, { limit: banPage.per, offset: banPage.offset });
  const statuses = ipStatuses(ip);
  // newest first in `events`; shown oldest → newest. FitList keeps the newest ones that fit (rank = age), at least 10 rows
  const timeline = events.slice(0, 40).map((e, rank) => ({ e, rank })).reverse();
  const firstShown = timeline[0]?.e.ts;
  // network owner (hosting provider / ISP) and its abuse address via RDAP – cached for a day, never blocks the page long
  const owner = isPrivate(ip) ? null : await abuseContactQuick(ip, isPrivate);
  return (
    <>
      <Link href="/bans" className="small">{t('ip.back')}</Link>
      <div className="page-head">
        <div>
          <h1 style={{ fontSize: 40 }}>{ip}</h1>
          <p className="lead">{flagEmoji(cc) ? <span aria-hidden="true" style={{ marginRight: 6 }}>{flagEmoji(cc)}</span> : null}{countryName(cc, locale)}{s.first ? t('ip.firstLast', { first: f.when(s.first), last: f.when(s.last!) }) : t('ip.noStored')}</p>
          {owner && (owner.org || owner.network) ? (
            <p className="small muted" style={{ marginTop: 4 }}>
              {t('ip.network', { name: owner.org ?? owner.network ?? '' })}{owner.org && owner.network ? <span className="faint"> · {owner.network}</span> : null}
              {owner.emails.length ? <>{t('ip.abuseContact')} <code>{owner.emails[0]}</code></> : null}
            </p>
          ) : null}
        </div>
        <div style={{ display: 'flex', gap: 10, alignItems: 'center', flexWrap: 'wrap' }}>
          {ban ? <span className="badge warn" style={{ height: 32, padding: '0 12px', fontSize: 14 }}>{ban.kind !== 'temporary' ? t('ip.banPermanent') : ban.bantime === null ? t('ip.banNow') : ban.until ? t('ip.banForEnds', { level: banLevelLabel(ban.bantime, ban.kind, t), until: f.until(ban.until) }) : t('ip.banFor', { level: banLevelLabel(ban.bantime, ban.kind, t) })}</span> : <span className="badge ok" style={{ height: 32, padding: '0 12px', fontSize: 14 }}>{t('ip.notBanned')}</span>}
          {ban && canBan ? (
            <ConfirmAction label={t('ip.unban')} title={t('bans.unbanTitle', { ip })} description={t('bans.unbanDesc')} payload={{ action: 'unban', ip }} confirmLabel={t('bans.unban')} noPassword askReason />
          ) : null}
          <Link href={`/ip/${encodeURIComponent(ip)}/report`} className="btn">{t('ip.report')}</Link>
          {me.perms.has('abuse') && !isPrivate(ip) && (s.total || wafPage.total || s.bans) ? <AbuseReport ip={ip} /> : null}
          {me.perms.has('allowlist') && isAllowable(ip) ? <Link href={`/allowlist?ip=${encodeURIComponent(ip)}`} className="btn">{t('ip.addAllowlist')}</Link> : null}
          {canBan && (!ban || ban.kind === 'temporary') ? (
            <ConfirmAction label={t('ip.banButton')} buttonClass="btn danger" variant="danger" title={t('banForm.title', { ip })}
              description={t('ip.banDesc')} payload={{ action: 'ban', ip }} confirmLabel={t('banForm.confirm')} noPassword askReason />
          ) : null}
        </div>
      </div>

      <section className="kpis sm" aria-label={t('bview.keyFigures')}>
        <div className="kpi"><span className="value">{n(s.total)}</span><span className="label">{t('ip.kpiRequests')}</span></div>
        <div className="kpi"><span className="value c-warn">{n(s.rejected ?? 0)}</span><span className="label">{t('ip.kpiRejected')}</span></div>
        <div className="kpi"><span className="value">{n(s.ok ?? 0)}</span><span className="label">{t('ip.kpiValid')}</span></div>
        <div className="kpi"><span className="value">{n(wafPage.total)}</span><span className="label">{t('ip.kpiWaf')}</span></div>
        <div className="kpi"><span className={`value${s.bans ? ' c-bad' : ''}`}>{n(s.bans)}</span><span className="label">{t('ip.kpiBans')}</span></div>
      </section>

      <div className="row">
        <section className="card" style={{ flex: '3 1 560px' }}>
          <div className="card-head"><h2>{t('ip.happened')}</h2><Link href={`/requests?r=30d&ip=${encodeURIComponent(ip)}`}>{t('ip.allRequests')}</Link></div>
          {timeline.length === 0 ? <p className="empty">{t('ip.nothing')}</p> : (
            <FitList min={10} sig={timeline.map((x) => x.e.key).join(',')}><ol className="tl">
              {s.first && firstShown && s.first < firstShown - 60000 ? (
                <li data-fit={0}><span className="when">{f.when(s.first)}</span><span className="rail"><i style={{ background: 'var(--passed)' }} /><b /></span>
                  <span className="what"><span>{t('ip.firstContact')}</span><span className="d">{t('ip.firstContactDetail')}</span></span></li>
              ) : null}
              {timeline.map(({ e, rank }) => {
                const st = story(e, t);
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
            <h2>{t('rq.client')}</h2>
            {uas.length === 0 ? <p className="empty">{t('ip.noUa')}</p> : (
              <table className="t ip-t">
                <thead><tr><th>{t('ip.colUa')}</th><th className="right">{t('ip.colCount')}</th></tr></thead>
                <tbody>{uas.map((u) => <tr key={u.ua}><td className="any">{u.ua}</td><td className="right nowrap">{n(u.n)}</td></tr>)}</tbody>
              </table>
            )}
            <Pager page={uaPage} sp={sp} k="u" label={t('rq.client')} />
            {statuses.length ? (
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8 }} role="group" aria-label={t('ip.answers')}>
                {statuses.map((x) => <span key={x.status} className={`badge ${statusTone(x.status)}`}>{x.status} × {n(x.n)}</span>)}
              </div>
            ) : null}
          </section>
          <section className="card">
            <h2>{t('ip.bansTitle')}</h2>
            {hist.length === 0 ? <p className="empty">{t('ip.noBans')}</p> : (
              <table className="t ip-t">
                <thead><tr><th>{t('bview.time')}</th><th>{t('ip.colAction')}</th><th>Jail</th></tr></thead>
                <tbody>{hist.map((h) => (
                  <tr key={h.id}>
                    <td className="faint nowrap">{f.when(h.ts)}</td>
                    <td><span className={`badge ${h.action === 'unban' ? 'ok' : 'ban'}`}>{t(h.action === 'unban' ? 'bans.histUnban' : h.action === 'restore' ? 'bans.histRestore' : 'bans.histBan')}</span></td>
                    <td className="muted any">{h.jail}{jailHint(h.jail) ? <span className="sub">{t(jailHint(h.jail)!)}</span> : null}</td>
                  </tr>))}
                </tbody>
              </table>
            )}
            <Pager page={banPage} sp={sp} k="b" label={t('ip.bansTitle')} />
          </section>
        </div>
      </div>

      <section className="card">
        <h2>{t('ip.paths')}</h2>
        {paths.length === 0 ? <p className="empty">{t('ip.noPaths')}</p> : (
          <table className="t stack rep-t">
            <thead><tr><th>{t('ip.colPath')}</th><th>{t('ip.colAnswer')}</th><th className="right">{t('ip.colCount')}</th><th>{t('ip.colLast')}</th></tr></thead>
            <tbody>
              {paths.map((p) => (
                <tr key={`${p.status} ${p.uri}`}>
                  <td className="any full mono">{p.uri}</td>
                  <td><span className={`badge ${statusTone(p.status)}`}>{p.status}</span></td>
                  <td className="right nowrap">{n(p.n)}<span className="only-phone faint"> ×</span></td>
                  <td className="faint nowrap">{f.when(p.last)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        <Pager page={pathPage} sp={sp} k="p" label={t('ip.paths')} />
      </section>

      <section className="card">
        <div className="card-head"><h2>{t('ip.wafTitle')}</h2>{waf.length ? <Link href={`/firewall?r=30d&ip=${encodeURIComponent(ip)}`}>{t('fw.title')}</Link> : null}</div>
        {waf.length === 0 ? <p className="empty">{t('ip.noWaf')}</p> : (
          <table className="t stack rep-t">
            <thead><tr><th>{t('bview.time')}</th><th>{t('fw.requestMatch')}</th><th>{t('ip.colAnswer')}</th></tr></thead>
            <tbody>
              {waf.map((w) => (
                <tr key={w.id}>
                  <td className="faint nowrap">{f.when(w.ts)}</td>
                  <td className="any full"><span><span className="faint">{w.method}</span> {w.uri}</span>
                    <span className="sub">{w.rule_id} · {wafRuleText(w.rule_id, w.msg, t)}{w.data ? `: ${w.data.slice(0, 160)}` : ''}</span></td>
                  <td>{w.http_code === null ? '–' : <span className={`badge ${statusTone(w.http_code)}`}>{w.http_code}</span>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        <Pager page={wafPage} sp={sp} k="w" label={t('ip.wafTitle')} />
      </section>
    </>
  );
}
