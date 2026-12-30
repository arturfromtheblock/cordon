// Firewall › Watch level: requests only the stricter rule level noticed (lib/waf-watch.ts). Nothing here was blocked, and
// the page says so first. Same layout as the hits next to it.
import Link from 'next/link';
import { Ip } from './Ip';
import { Pager } from './Pager';
import { getT } from '@/lib/i18n/server';
import { agent } from '@/lib/control';
import { db } from '@/lib/db';
import { pct } from '@/lib/format';
import { pageSlice, paginate, pagingSuffix, parsePaging } from '@/lib/paging';
import { statusTone } from '@/lib/explain';
import type { Range } from '@/lib/range';
import { readDetect } from '@/lib/detect-run';
import { DETECT_TAB } from '@/lib/detect-limits';
import { wafRuleText, watchCount, watchIps, watchList, watchRules, watchTotals } from '@/lib/waf-watch';

export async function WatchLevel({ r, sp, rule, ip }: { r: Range; sp: Record<string, string | undefined>; rule?: string; ip?: string }) {
  const { t, f } = await getT();
  const n = f.n;
  const d = db();
  const total = watchTotals(d, r.from, r.to);
  const rules = watchRules(d, r.from, r.to, 1000);
  const { rows: ruleRows, page: rulePage } = pageSlice(rules, parsePaging(sp, 'u'));
  const keep = pagingSuffix(sp, 'u');
  const ips = watchIps(d, r.from, r.to);
  const page = paginate(watchCount(d, r.from, r.to, { rule, ip }), parsePaging(sp));
  const hits = watchList(d, r.from, r.to, { rule, ip, limit: page.per, offset: page.offset });
  const set = await readDetect(agent);
  const max = Math.max(1, ...rules.map((x) => x.n));
  const sel = rule ? rules.find((x) => x.rule_id === rule) : undefined;
  const addr = (c: number) => t(c === 1 ? 'fw.addressOne' : 'fw.addressMany', { n: n(c) });
  const to = (q: string) => `?tab=watch&r=${r.key}${q}`;
  const byRule = (id: string) => to(`&rule=${encodeURIComponent(id)}`);
  return (
    <>
      <section className="card calm">
        <h2 style={{ fontSize: 16 }}>{t('fww.nothingBlocked')}</h2>
        <p className="muted" style={{ lineHeight: 1.5 }}>{t('fww.explain')}</p>
        <p className="card-foot">{typeof set !== 'string' && !set.set.watch ? <span className="c-warn">{t('fww.off')} </span> : null}<Link href={`/bans?tab=${DETECT_TAB}`}>{t('fww.change')}</Link></p>
      </section>

      <section className="kpis" aria-label={t('bview.keyFigures')}>
        <div className="kpi"><span className="label">{t('fww.requests')}</span><span className="value">{n(total.requests)}</span><span className="sub">{t('fww.requestsSub')}</span></div>
        <div className="kpi"><span className="label">{t('fw.rules')}</span><span className="value">{n(total.rules)}</span><span className="sub">{t('fww.rulesSub')}</span></div>
        <div className="kpi"><span className="label">{t('bview.addresses')}</span><span className="value">{n(total.ips)}</span><span className="sub">{t('fw.clientsSub')}</span></div>
      </section>

      <div className="row h640">
        <section className="card" style={{ flex: '1 1 380px' }}>
          <div className="card-head"><h2>{t('fw.rules')}</h2><span className="small faint">{t('fw.shown', { n: n(rules.length) })}</span></div>
          <div className="card-body">
            {rules.length === 0 ? <p className="empty">{t('fww.empty')}</p> : ruleRows.map((x) => (
              <Link key={x.rule_id} className="rule" aria-current={rule === x.rule_id ? 'true' : undefined} href={(rule === x.rule_id ? to('') : byRule(x.rule_id)) + keep}>
                <span className="line"><span className="c-accent">{x.rule_id}</span><span className="ellipsis" style={{ flex: '1 1 auto' }} title={wafRuleText(x.rule_id, x.msg, t)}>{wafRuleText(x.rule_id, x.msg, t)}</span><span className="muted nowrap">{n(x.n)}</span></span>
                <span className="meter"><span style={{ width: `${pct(x.n, max)}%`, background: 'var(--faint)' }} /></span>
                <span className="small faint">{addr(x.ips)}</span>
              </Link>
            ))}
            <Pager page={rulePage} sp={sp} k="u" label={t('fw.rules')} />
            {ips.length ? (
              <>
                <h2 style={{ fontSize: 15, margin: '20px 0 6px' }}>{t('fww.topIps')}</h2>
                <div className="list">
                  {ips.map((x) => (
                    <div key={x.ip} className="li" style={{ minHeight: 40 }}>
                      <span style={{ flex: '1 1 auto' }}><Ip ip={x.ip} cc={x.cc} /></span>
                      <span className="muted nowrap">{t('fww.ipLine', { n: n(x.n) })}</span>
                      <Link href={to(`&ip=${encodeURIComponent(x.ip)}`)} className="small">{t('fw.show')}</Link>
                    </div>
                  ))}
                </div>
              </>
            ) : null}
          </div>
          <p className="card-foot">{t('fw.selectRule')}</p>
        </section>

        <section className="card" style={{ flex: '2 1 560px' }}>
          <div className="card-head"><h2>{rule ? (ip ? t('fw.titleRuleFrom', { rule, ip }) : t('fw.titleRule', { rule })) : (ip ? t('fw.titleLatestFrom', { ip }) : t('fw.titleLatest'))}</h2>{rule || ip ? <Link href={to('')}>{t('fw.showAll')}</Link> : <span className="small faint">{t('fw.newest')}</span>}</div>
          {sel ? <p className="muted" style={{ marginTop: -6 }}>{t('fw.ruleSummary', { msg: wafRuleText(sel.rule_id, sel.msg, t), n: n(sel.n), addresses: addr(sel.ips) })}</p> : null}
          <div className="card-body">
            {hits.length === 0 ? <p className="empty">{t('fww.empty')}</p> : (
              <table className="t stack">
                <thead><tr><th>{t('bview.time')}</th><th>{t('bview.ipAddress')}</th><th>{t('fw.requestMatch')}</th><th>{t('fww.answer')}</th></tr></thead>
                <tbody>
                  {hits.map((x) => (
                    <tr key={x.id}>
                      <td className="faint nowrap">{f.when(x.ts)}</td>
                      <td><Ip ip={x.ip} cc={x.cc} /></td>
                      <td className="uri full">
                        <span><span className="faint">{x.method}</span> {x.uri}</span>
                        <span className="sub">{rule ? '' : <><Link href={byRule(x.rule_id)}>{x.rule_id}</Link> · </>}{wafRuleText(x.rule_id, x.msg, t)}{x.data ? `: ${x.data.slice(0, 160)}` : ''}</span>
                      </td>
                      <td className="act">{x.http_code === null ? '–' : <span className={`badge ${statusTone(x.http_code)}`}>{x.http_code}</span>}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
          <Pager page={page} sp={sp} label={t('fw.titleLatest')} />
        </section>
      </div>
    </>
  );
}
