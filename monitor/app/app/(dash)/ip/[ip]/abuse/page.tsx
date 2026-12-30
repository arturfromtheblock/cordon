// Abuse report as a document with charts, to print or save as PDF and attach to the e-mail. Same data and same rules as the
// text of lib/abuse-text.ts: always English and in UTC, secrets in paths masked, only for people with the permission `abuse`.
import net from 'node:net';
import Link from 'next/link';
import type { Metadata } from 'next';
import { notFound } from 'next/navigation';
import { Fragment, type ReactNode } from 'react';
import { abuseData, abuseEmpty } from '@/lib/abuse';
import { attackKinds, clean, groupWaf, line, utc } from '@/lib/abuse-text';
import { ABUSE_LINES, REPORT_PERIODS, type AbuseLines, type ReportPeriod } from '@/lib/report-periods';
import { parsePeriod } from '@/lib/ip-report';
import { byHourOfDay, chartSeries } from '@/lib/report-series';
import { isPrivate } from '@/lib/geo';
import { firstParams } from '@/lib/range';
import { pageUser } from '@/lib/auth';
import { getT } from '@/lib/i18n/server';
import { Seg } from '@/components/Seg';
import { PagedTable } from '@/components/ListPager';
import { PrintButton } from '@/components/PrintButton';
import { BarList, ColumnChart, ReportHead } from '@/components/ReportParts';

export const dynamic = 'force-dynamic';
type Params = Promise<{ ip: string }>;

const address = (raw: string) => { try { const ip = decodeURIComponent(raw); return net.isIP(ip) ? ip : null; } catch { return null; } };
/** the browser takes the title as the name of the PDF file */
export async function generateMetadata({ params }: { params: Params }): Promise<Metadata> {
  const ip = address((await params).ip);
  return ip ? { title: `Abuse report ${ip}` } : {};
}

const n = (v: number) => v.toLocaleString('en-GB');
const iso = (ms: number) => new Date(ms).toISOString();
const DAY = new Intl.DateTimeFormat('en-GB', { timeZone: 'UTC', day: '2-digit', month: 'short' });
const upper = (s: string) => s.charAt(0).toUpperCase() + s.slice(1);

export default async function AbusePage({ params, searchParams }: { params: Params; searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const me = await pageUser();
  if (!me) return null; // every page checks the session itself – client navigation skips the layout
  const ip = address((await params).ip);
  if (!ip || isPrivate(ip) || !me.perms.has('abuse')) notFound();
  const { t } = await getT();
  const q = firstParams(await searchParams);
  const period = parsePeriod(q.p);
  const lines: AbuseLines = ABUSE_LINES.find((x) => String(x) === q.l) ?? 100;
  const d = await abuseData(ip, { period, lines });
  const made = d.created ?? Date.now();
  const path = `/ip/${encodeURIComponent(ip)}`;
  const chart = chartSeries(d.hours ?? [], { date: (ms) => iso(ms).slice(0, 10), day: (ms) => DAY.format(ms), hm: (ms) => iso(ms).slice(11, 16) });
  const clock = byHourOfDay(d.hours ?? [], (ms) => new Date(ms).getUTCHours());
  const kinds = attackKinds(d.rules ?? []);
  const waf = groupWaf(d.waf);
  const wafShown = waf.slice(0, lines);
  const stopped = d.stopped ?? d.rejected;
  const label = (p: ReportPeriod) => (p === 'all' ? t('rep.all') : t(`range.${p}`));
  const facts: [string, ReactNode][] = ([
    ['Source IP', ip],
    ['Reverse DNS', d.rdns ? clean(d.rdns, 253) : ''],
    ['Country', d.country],
    ['Network', [d.contact?.network, d.contact?.org].filter(Boolean).join(' – ')],
    ['Abuse contact', d.contact?.emails.join(', ')],
    ['Target', d.hosts.map((h) => clean(h, 253)).join(', ')],
    ['Service', 'Web server (HTTP/HTTPS over TCP)'],
    ['First and last seen', d.first && d.last ? `${utc(d.first)} – ${utc(d.last)}` : ''],
    ['HTTP methods', (d.methods ?? []).map((m) => `${clean(m.method, 20)} (${n(m.n)})`).join(', ')],
    ['HTTP responses', d.statuses.map((s) => `${s.status} (${n(s.n)})`).join(', ')],
    ['Public block lists', (d.lists ?? []).map((x) => clean(x, 80)).join(', ')],
    ['Status on our side', d.manualBan ? 'Blocked permanently' : d.bans.length ? `Blocked automatically (${n(d.bans.length)} ×)` : ''],
  ] as [string, ReactNode][]).filter(([, v]) => v);
  return (
    <div className="rep">
      <Link href={path} className="small no-print">{t('rep.back', { ip })}</Link>
      <div className="rep-acts no-print">
        <Seg label={t('abuse.period')} items={REPORT_PERIODS.map((p) => ({ key: p, label: label(p), current: p === period, href: `${path}/abuse?p=${p}&l=${lines}` }))} />
        <Seg label={t('abuse.lines')} items={ABUSE_LINES.map((l) => ({ key: String(l), label: String(l), current: l === lines, href: `${path}/abuse?p=${period}&l=${l}` }))} />
        <PrintButton label={t('rep.print')} />
        <span className="small faint">{t('abuse.pageNote')}</span>
      </div>
      <div className="rep-doc" lang="en">
        <ReportHead kind="Abuse report" date={`${utc(made)} UTC`} />
        <div>
          <h1>Malicious traffic from {ip}</h1>
          <p className="rep-sum">We are reporting malicious traffic from an IP address in your network to our server. Please investigate the source, for example a compromised host or a customer running automated scans, and take appropriate action.</p>
        </div>
        {abuseEmpty(d) ? <section className="card"><p className="empty">Nothing is stored about this address in this period.</p></section> : (
          <>
            <section className="kpis sm" aria-label="Key figures">
              <div className="kpi"><span className="value">{n(d.total)}</span><span className="label">requests</span></div>
              <div className="kpi"><span className="value">{n(stopped)}</span><span className="label">rejected or blocked</span></div>
              <div className="kpi"><span className="value">{n(d.wafTotal)}</span><span className="label">firewall detections</span></div>
              <div className="kpi"><span className="value">{n(d.bans.length)}</span><span className="label">automatic bans</span></div>
            </section>
            {d.total ? <section className="card rep-fig"><h2>Activity <span className="faint">per {chart.unit}, UTC</span></h2><ColumnChart bars={chart.bars} label="Activity" stopped="rejected or blocked" rest="other" n={n} /></section> : null}
            <div className="row rep-pair">
              {kinds.length ? <section className="card"><h2>Types of attack</h2><BarList n={n} rows={kinds.slice(0, 8).map((k) => ({ key: k.kind, label: upper(k.kind), n: k.n }))} /></section> : null}
              {d.total ? <section className="card"><h2>Time of day <span className="faint">UTC</span></h2><ColumnChart bars={clock} every={4} label="Time of day" stopped="rejected or blocked" rest="other" n={n} /></section> : null}
            </div>
            <section className="card rep-fig"><h2>Details</h2><dl className="setup-facts rep-facts">{facts.map(([k, v]) => <div key={k}><dt className="muted">{k}</dt><dd>{v}</dd></div>)}</dl></section>
            {d.paths.length ? <section className="card rep-fig"><h2>Most requested paths</h2><BarList n={n} rows={d.paths.slice(0, 10).map((p, i) => ({ key: String(i), label: line(p.uri, 160), n: p.n }))} /></section> : null}
            {d.uas.length ? <section className="card rep-fig"><h2>User agents</h2><ul className="rep-list">{d.uas.map((u) => <li key={u}>{clean(u, 200)}</li>)}</ul></section> : null}
            {wafShown.length ? (
              <section className="card">
                <h2>Firewall detections <span className="faint">UTC, OWASP Core Rule Set</span></h2>
                <PagedTable label="Firewall detections" cols={[{ label: 'Time', cls: 'faint nowrap' }, { label: 'Request and match', cls: 'any full' }, { label: 'Answer' }]}
                  rows={wafShown.map((r, i) => ({ key: String(i), cells: [utc(r.ts), <Fragment key="q"><span>{clean(r.method, 10)} {line(r.uri, 160)}</span>{r.hits.map((h) => <span key={h.rule_id} className="sub">{clean(h.rule_id, 12)} · {clean(h.msg, 140)}{h.data || h.matched ? `: ${line(h.data, 220) || line(h.matched, 220)}` : ''}</span>)}</Fragment>, r.code ?? '–'] }))} />
                {wafShown.length < waf.length ? <p className="card-foot">Newest {n(wafShown.length)} of {n(waf.length)} requests.</p> : null}
              </section>
            ) : null}
            {d.requests.length ? (
              <section className="card">
                <h2>Log excerpt <span className="faint">UTC</span></h2>
                <PagedTable label="Log excerpt" cols={[{ label: 'Time', cls: 'faint nowrap' }, { label: 'Request', cls: 'any full' }, { label: 'Answer' }]}
                  rows={d.requests.map((r, i) => ({ key: String(i), cells: [utc(r.ts), <Fragment key="q"><span>{clean(r.method, 10)} {r.host ? clean(r.host, 253) : ''}{line(r.uri, 160) || '–'}</span>{r.ua ? <span className="sub">{clean(r.ua, 160)}</span> : null}</Fragment>, r.status] }))} />
                {d.requests.length < d.total ? <p className="card-foot">Newest {n(d.requests.length)} of {n(d.total)} requests.</p> : null}
              </section>
            ) : null}
          </>
        )}
        <p className="small faint">All times in UTC. Values that look like passwords, keys or tokens are masked with ***. Answer 444: connection closed without a reply.</p>
      </div>
    </div>
  );
}
