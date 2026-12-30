// Report of an IP address: everything Cordon has stored about it on one page, for a chosen period; printing it (or saving
// it as PDF) shows every row. Reads only; the action log is part of it only for people who may read the action log.
import net from 'node:net';
import Link from 'next/link';
import { notFound } from 'next/navigation';
import type { ReactNode } from 'react';
import { db } from '@/lib/db';
import { activeBans } from '@/lib/bans';
import { country, isPrivate } from '@/lib/geo';
import { countryName } from '@/lib/country';
import { parseNet, overlaps } from '@/lib/cidr';
import { isExpired } from '@/lib/allowlist';
import { readAllowlist } from '@/lib/allowlist-store';
import { threatListsWith } from '@/lib/threat';
import { abuseContactQuick } from '@/lib/rdap';
import { reverseDns } from '@/lib/abuse';
import { byDay, ipReport, parsePeriod, periodStart, REPORT_MAX, REPORT_PERIODS, type ReportPeriod } from '@/lib/ip-report';
import { banLevelLabel } from '@/lib/policy';
import { jailHint } from '@/lib/jail-xs';
import { statusTone } from '@/lib/explain';
import { wafRuleText } from '@/lib/waf-watch';
import { firstParams } from '@/lib/range';
import { pageUser } from '@/lib/auth';
import { getT } from '@/lib/i18n/server';
import { Seg } from '@/components/Seg';
import { AllowFlags } from '@/components/AllowFlags';
import { PagedTable, type Col } from '@/components/ListPager';
import { PrintButton } from '@/components/PrintButton';

export const dynamic = 'force-dynamic';

const EXPORT = { day: '24h', week: '7d', month: '30d', all: '30d' } as const;

export default async function IpReportPage({ params, searchParams }: { params: Promise<{ ip: string }>; searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const me = await pageUser();
  if (!me) return null; // every page checks the session itself – client navigation skips the layout
  const { t, f, locale } = await getT();
  const n = f.n;
  const raw = (await params).ip;
  let ip = raw;
  try { ip = decodeURIComponent(raw); } catch { notFound(); }
  if (!net.isIP(ip)) notFound();
  const period = parsePeriod(firstParams(await searchParams).p);
  const now = Date.now();
  const r = ipReport(db(), ip, periodStart(period, now), { actions: me.perms.has('action_log') });
  const [owner, rdns, allow] = await Promise.all([isPrivate(ip) ? null : abuseContactQuick(ip, isPrivate), reverseDns(ip), readAllowlist()]);
  const ban = activeBans().find((b) => b.ip === ip);
  const cc = country(ip);
  const self = parseNet(ip);
  const entry = allow === 'unavailable' ? null : allow.entries.find((e) => { const x = parseNet(e.cidr); return !!x && !!self && overlaps(x, self) && !isExpired(e, new Date(now)); });
  const lists = threatListsWith(ip);
  const days = byDay(r.hours, (ms) => f.date(ms));
  const most = Math.max(1, ...days.map((d) => d.n));
  const label = (p: ReportPeriod) => (p === 'all' ? t('rep.all') : t(`range.${p}`));
  const path = `/ip/${encodeURIComponent(ip)}`;
  const code = (s: number | null) => (s === null ? '–' : <span className={`badge ${statusTone(s)}`}>{s}</span>);
  const times = (x: number) => <>{n(x)}<span className="only-phone faint"> ×</span></>; // no column heads on a phone
  const more = (key: 'rep.newest' | 'rep.most', shown: number, total: number) => (total > shown ? <p className="card-foot">{t(key, { n: n(shown), total: n(total) })}</p> : null);
  const banText = !ban ? t('ip.notBanned') : ban.kind !== 'temporary' ? t('ip.banPermanent') : ban.bantime === null ? t('ip.banNow')
    : ban.until ? t('ip.banForEnds', { level: banLevelLabel(ban.bantime, ban.kind, t), until: f.until(ban.until) }) : t('ip.banFor', { level: banLevelLabel(ban.bantime, ban.kind, t) });
  const facts: [string, ReactNode][] = [
    [t('rep.country'), countryName(cc, locale)],
    [t('rep.owner'), [owner?.org, owner?.network].filter(Boolean).join(' · ') || t('rep.unknown')],
    [t('rep.contact'), owner?.emails.length ? owner.emails.join(', ') : t('rep.unknown')],
    [t('rep.rdns'), rdns === undefined ? t('rep.unknown') : rdns ?? t('rep.none')],
    [t('rep.ban'), banText],
    [t('rep.allow'), allow === 'unavailable' ? t('rep.unknown') : entry ? <>{entry.cidr}{entry.note ? ` · ${entry.note}` : ''} <AllowFlags e={entry} t={t} /></> : t('rep.allowNo')],
    [t('rep.lists'), lists.length ? lists.join(', ') : t('rep.listsNo')],
  ];
  const groups: [string, ReactNode][] = [
    [t('rep.first'), r.first ? f.full(r.first) : '–'],
    [t('rep.last'), r.last ? f.full(r.last) : '–'],
    [t('rep.bytes'), f.bytes(r.bytes)],
    [t('rep.hosts'), r.hosts.map((x) => `${x.host} (${n(x.n)})`).join(', ') || '–'],
    [t('rep.methods'), r.methods.map((x) => `${x.method} (${n(x.n)})`).join(', ') || '–'],
    [t('ip.answers'), r.statuses.length ? <span className="rep-codes">{r.statuses.map((x) => <span key={x.status} className={`badge ${statusTone(x.status)}`}>{x.status} × {n(x.n)}</span>)}</span> : '–'],
  ];
  const Facts = ({ rows }: { rows: [string, ReactNode][] }) => <dl className="setup-facts rep-facts">{rows.map(([k, v]) => <div key={k}><dt className="muted">{k}</dt><dd>{v}</dd></div>)}</dl>;
  const num: Pick<Col, 'cls'> = { cls: 'right nowrap' }, wide: Pick<Col, 'cls'> = { cls: 'any full' }, when: Pick<Col, 'cls'> = { cls: 'faint nowrap' };
  return (
    <div className="rep">
      <Link href={path} className="small no-print">{t('rep.back', { ip })}</Link>
      <div className="page-head">
        <div>
          <h1>{t('rep.title', { ip })}</h1>
          <p className="lead">{t('rep.period')}: {label(period)} · {t('rep.made', { when: f.full(now) })}</p>
        </div>
        <div className="rep-acts no-print">
          <Seg label={t('rep.period')} items={REPORT_PERIODS.map((p) => ({ key: p, label: label(p), current: p === period, href: p === 'all' ? `${path}/report` : `?p=${p}` }))} />
          <a className="btn" href={`/api/requests/export?ip=${encodeURIComponent(ip)}&r=${EXPORT[period]}`} download>{t('rep.csv', { range: label(period === 'all' ? 'month' : period) })}</a>
          <PrintButton label={t('rep.print')} />
        </div>
      </div>

      <section className="kpis sm" aria-label={t('bview.keyFigures')}>
        <div className="kpi"><span className="value">{n(r.total)}</span><span className="label">{t('ip.kpiRequests')}</span></div>
        <div className="kpi"><span className="value c-warn">{n(r.rejected + r.blocked)}</span><span className="label">{t('rep.kpiStopped')}</span></div>
        <div className="kpi"><span className="value">{n(r.passed)}</span><span className="label">{t('rep.kpiPassed')}</span></div>
        <div className="kpi"><span className="value">{n(r.errors)}</span><span className="label">{t('rep.kpiErrors')}</span></div>
        <div className="kpi"><span className="value">{n(r.wafTotal)}</span><span className="label">{t('ip.kpiWaf')}</span></div>
        <div className="kpi"><span className="value">{n(r.banned)}</span><span className="label">{t('ip.kpiBans')}</span></div>
      </section>

      <div className="row rep-pair">
        <section className="card"><h2>{t('rep.address')}</h2><Facts rows={facts} /></section>
        <section className="card"><h2>{t('rep.targets')}</h2><Facts rows={groups} /></section>
      </div>
      {!r.total && !r.wafTotal && !r.banTotal ? <section className="card"><p className="empty">{t('rep.empty')}</p></section> : null}

      {days.length ? (
        <section className="card">
          <h2>{t('rep.days')}</h2>
          <PagedTable label={t('rep.days')} cols={[{ label: t('rep.colDay'), cls: 'nowrap' }, { label: '', cls: 'rep-bar' }, { label: t('ip.colCount'), ...num }, { label: t('rep.colStopped'), cls: 'right nowrap m-hide' }]}
            rows={days.map((d) => ({ key: d.day, cells: [d.day, <span key="b" className="meter" aria-hidden="true"><span style={{ width: `${Math.max(1, Math.round((d.n / most) * 100))}%` }} /></span>, n(d.n), n(d.stopped)] }))} />
        </section>
      ) : null}
      {r.paths.length ? (
        <section className="card">
          <h2>{t('rep.paths')}</h2>
          <PagedTable label={t('rep.paths')} cols={[{ label: t('ip.colPath'), cls: 'any full mono' }, { label: t('ip.colAnswer') }, { label: t('ip.colCount'), ...num }, { label: t('ip.colFirst'), cls: 'faint nowrap m-hide' }, { label: t('ip.colLast'), ...when }]}
            rows={r.paths.map((p) => ({ key: `${p.status} ${p.uri}`, cells: [p.uri, code(p.status), times(p.n), f.full(p.first), f.full(p.last)] }))} />
          {more('rep.most', r.paths.length, r.pathTotal)}
        </section>
      ) : null}
      {r.uas.length ? (
        <section className="card">
          <h2>{t('rep.uas')}</h2>
          <PagedTable label={t('rep.uas')} cols={[{ label: t('ip.colUa'), ...wide }, { label: t('ip.colCount'), ...num }, { label: t('ip.colLast'), ...when }]}
            rows={r.uas.map((u) => ({ key: u.ua, cells: [u.ua, times(u.n), f.full(u.last)] }))} />
          {more('rep.most', r.uas.length, r.uaTotal)}
        </section>
      ) : null}
      {r.rules.length ? (
        <section className="card">
          <h2>{t('rep.rules')}</h2>
          <PagedTable label={t('rep.rules')} cols={[{ label: t('rep.colRule'), cls: 'mono' }, { label: t('rep.colMeaning'), ...wide }, { label: t('rep.colHits'), ...num }, { label: t('rep.colBlocked'), cls: 'right nowrap m-hide' }, { label: t('ip.colLast'), ...when }]}
            rows={r.rules.map((x) => ({ key: x.rule_id, cells: [x.rule_id, wafRuleText(x.rule_id, x.msg, t), times(x.n), n(x.blocked), f.full(x.last)] }))} />
        </section>
      ) : null}
      {r.waf.length ? (
        <section className="card">
          <h2>{t('ip.wafTitle')}</h2>
          <PagedTable label={t('ip.wafTitle')} cols={[{ label: t('bview.time'), ...when }, { label: t('fw.requestMatch'), ...wide }, { label: t('ip.colAnswer') }]}
            rows={r.waf.map((w) => ({ key: String(w.id), cells: [f.full(w.ts), <Lines key="q" a={`${w.method ?? ''} ${w.host ?? ''}${w.uri ?? ''}`.trim()} b={`${w.rule_id} · ${wafRuleText(w.rule_id, w.msg, t)}${w.data ? `: ${w.data.slice(0, 300)}` : ''}`} />, code(w.http_code)] }))} />
          {more('rep.newest', r.waf.length, r.wafTotal)}
        </section>
      ) : null}
      {r.bans.length ? (
        <section className="card">
          <h2>{t('ip.bansTitle')}</h2>
          <PagedTable label={t('ip.bansTitle')} cols={[{ label: t('bview.time'), ...when }, { label: t('ip.colAction') }, { label: 'Jail', cls: 'any' }]}
            rows={r.bans.map((h) => ({ key: String(h.id), cells: [f.full(h.ts), t(h.action === 'unban' ? 'bans.histUnban' : h.action === 'restore' ? 'bans.histRestore' : 'bans.histBan'), `${h.jail}${jailHint(h.jail) ? ` · ${t(jailHint(h.jail)!)}` : ''}`] }))} />
          {more('rep.newest', r.bans.length, r.banTotal)}
        </section>
      ) : null}
      {r.actions.length ? (
        <section className="card">
          <h2>{t('rep.actions')}</h2>
          <PagedTable label={t('rep.actions')} cols={[{ label: t('bview.time'), ...when }, { label: t('pg.control.colWho'), cls: 'any' }, { label: t('pg.control.colWhat'), ...wide }]}
            rows={r.actions.map((a) => ({ key: String(a.id), cells: [f.full(a.ts), a.actor, <Lines key="a" a={`${a.ok ? '' : `${t('pg.control.failed')}: `}${a.action} ${a.target ?? ''}`} b={a.reason} />] }))} />
          {r.actions.length === REPORT_MAX.actions ? <p className="card-foot">{t('fw.newest')}</p> : null}
        </section>
      ) : null}
      {r.requests.length ? (
        <section className="card">
          <h2>{t('rep.requests')}</h2>
          <PagedTable label={t('rep.requests')} cols={[{ label: t('bview.time'), ...when }, { label: t('rep.colRequest'), ...wide }, { label: t('ip.colAnswer') }]}
            rows={r.requests.map((q) => ({ key: String(q.id), cells: [f.full(q.ts), <Lines key="q" a={`${q.method ?? ''} ${q.host ?? ''}${q.uri ?? ''}`.trim() || t('rq.noSni')} b={q.ua} />, code(q.status)] }))} />
          {more('rep.newest', r.requests.length, r.total)}
        </section>
      ) : null}
      <p className="small faint">{t('rep.foot')}</p>
    </div>
  );
}

/** a line and a quieter one below it */
function Lines({ a, b }: { a: string; b: string | null }) {
  return <><span>{a}</span>{b ? <span className="sub">{b}</span> : null}</>;
}
