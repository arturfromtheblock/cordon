import { paginate, parsePaging } from '@/lib/paging';
import { Pager } from '@/components/Pager';
import Link from 'next/link';
import { getRange, rangeLabel } from '@/lib/range';
import { errorCount, errorLevels, kpis, recentErrors, serverErrorCount, serverErrors } from '@/lib/queries';
import { pct } from '@/lib/format';
import { explainError, likelyCause } from '@/lib/explain';
import { RangeSwitch } from '@/components/RangeSwitch';
import { Ip } from '@/components/Ip';
import { Seg } from '@/components/Seg';
import { pageUser } from '@/lib/auth';
import { firstParams } from '@/lib/range';
import { PageTabs } from '@/components/PageTabs';
import { pickTab, tabHref } from '@/lib/tabs';
import { getT } from '@/lib/i18n/server';

export const dynamic = 'force-dynamic';
const TABS = ['5xx', 'log'] as const;
const TONE: Record<string, string> = { emerg: 'bad', alert: 'bad', crit: 'bad', error: 'bad', warn: 'rej' };

export default async function Errors({ searchParams }: { searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  if (!(await pageUser())) return null; // every page checks the session itself – client navigation skips the layout
  const { t, f } = await getT();
  const n = f.n;
  const sp = firstParams(await searchParams);
  const r = getRange(sp.r);
  const level = sp.level && /^[a-z]+$/.test(sp.level) ? sp.level : undefined;
  // server errors and the nginx log share one card with two tabs (?tab=log); a level filter opens the log
  const tab = pickTab(sp.tab ?? (level ? 'log' : undefined), TABS);
  const levels = errorLevels(r);
  const errPage = paginate(errorCount(r.from, level), parsePaging(sp));
  const errs = recentErrors(errPage.per, r.from, level, undefined, errPage.offset);
  const all = recentErrors(500, r.from); // newest entries of every level – for the likely cause
  const s5Page = paginate(serverErrorCount(r), parsePaging(sp, 's'));
  const s5 = serverErrors(r, s5Page.per, s5Page.offset);
  const k = kpis(r);
  const cause = likelyCause(all.filter((x) => ['error', 'crit', 'alert', 'emerg'].includes(x.level)).map((x) => x.msg), t);
  const range = rangeLabel(r.key, t);
  const lMax = Math.max(1, ...levels.map((l) => l.n));
  return (
    <>
      <div className="page-head">
        <div><h1>{t('err.title')}</h1><p className="lead">{t('err.lead')}</p></div>
        <RangeSwitch current={r.key} params={sp} />
      </div>

      <div className="row">
        <section className={`card${cause?.e.app ? ' callout' : ''}`} style={{ flex: '3 1 480px' }}>
          <h2>{t('err.cause')}</h2>
          {cause ? (
            <>
              <p style={{ fontSize: 22, fontWeight: 600, lineHeight: 1.3, color: undefined }}>{cause.e.title}</p>
              <p style={{ lineHeight: 1.5 }} className={cause.e.app ? undefined : 'muted'}>{cause.e.hint}</p>
              <p className="card-foot" style={{ color: undefined }}>{t('err.basedOn', { n: n(cause.n), total: n(all.length), s5: n(k.s5xx), range })}</p>
            </>
          ) : (
            <>
              <p style={{ fontSize: 22, fontWeight: 600 }}>{t('err.nothing')}</p>
              <p className="muted">{t('err.nothingText', { range })} {k.s5xx ? t('err.nothingServer', { n: n(k.s5xx) }) : t('err.nothingApp')}</p>
              <p className="card-foot">{t('err.warnFoot')}</p>
            </>
          )}
        </section>
        <section className="card" style={{ flex: '2 1 320px' }}>
          <h2>{t('err.byLevel')}</h2>
          {levels.length === 0 ? <p className="empty">{t('err.logEmpty')}</p> : (
            <div className="list" style={{ gap: 4 }}>
              {levels.map((l) => (
                <Link key={l.level} className="barrow" style={{ gridTemplateColumns: '90px minmax(0, 1fr) 64px' }} href={`?r=${r.key}&level=${encodeURIComponent(l.level)}&tab=log`}>
                  <span><span className={`badge ${TONE[l.level] ?? 'neutral'}`}>{l.level}</span></span>
                  <span className="meter"><span style={{ width: `${pct(l.n, lMax)}%`, background: TONE[l.level] === 'ban' ? 'var(--bad)' : 'var(--warn)' }} /></span>
                  <span className="right muted">{n(l.n)}</span>
                </Link>
              ))}
            </div>
          )}
          <p className="card-foot">{t('err.footAnswers', { a: n(k.s502), b: n(k.s503), c: n(k.s504) })}</p>
        </section>
      </div>

      <section className="card">
        <div className="tab-head">
          <PageTabs label={t('err.tabs')} items={[
            { key: '5xx', label: t('err.serverTitle'), count: n(s5Page.total), href: tabHref(sp, '5xx', '5xx', ['r']), current: tab === '5xx' },
            { key: 'log', label: t('err.logTitle'), count: n(errorCount(r.from)), href: tabHref(sp, 'log', '5xx', ['r']), current: tab === 'log' },
          ]} />
          <div className="tools">
            {tab === '5xx'
              ? <Link href={`/requests?r=${r.key}&status=5xx`}>{t('err.allServer', { n: n(k.s5xx) })}</Link>
              : <Seg label={t('err.level')} items={[{ key: '', label: t('err.all'), href: `?r=${r.key}&tab=log`, current: !level },
                ...levels.map((l) => ({ key: l.level, label: `${l.level} ${n(l.n)}`, href: `?r=${r.key}&level=${encodeURIComponent(l.level)}&tab=log`, current: level === l.level }))]} />}
          </div>
        </div>
        {tab === '5xx' ? (
          <>
            {s5.length === 0 ? <p className="empty">{t('err.noServer')}</p> : (
              <div className="scroll-x">
                <table className="t stack" style={{ minWidth: 620 }}>
                  <thead><tr><th>{t('bview.time')}</th><th>{t('bview.status')}</th><th>{t('bview.ipAddress')}</th><th>{t('rq.request')}</th><th className="right">{t('rq.duration')}</th></tr></thead>
                  <tbody>{s5.map((x) => (
                    <tr key={x.id}>
                      <td className="faint nowrap">{f.when(x.ts)}</td>
                      <td><span className="badge ban">{x.status}</span></td>
                      <td><Ip ip={x.ip} cc={x.cc} /></td>
                      <td className="uri full"><span className="faint">{x.method}</span> {x.uri}</td>
                      <td className="muted right m-hide">{x.rt !== null ? `${Math.round(x.rt * 1000)} ms` : ''}</td>
                    </tr>))}
                  </tbody></table>
              </div>
            )}
            <Pager page={s5Page} sp={sp} k="s" label={t('err.serverTitle')} />
          </>
        ) : (
          <>
            {errs.length === 0 ? <p className="empty">{t('err.noEntries')}</p> : (
              <div className="list">
                {errs.map((x) => {
                  const ex = explainError(x.msg, t);
                  return (
                    <div key={x.id} className="li err">
                      <span className="faint nowrap err-time">{f.when(x.ts)}</span>
                      <span className="err-level"><span className={`badge ${TONE[x.level] ?? 'neutral'}`}>{x.level}</span></span>
                      <span className="err-text">
                        <span>{ex.title}{x.client ? <span className="faint"> · <Ip ip={x.client} /></span> : null}</span>
                        <span className="raw">{x.msg}</span>
                      </span>
                    </div>
                  );
                })}
              </div>
            )}
            <Pager page={errPage} sp={sp} label={t('err.logTitle')} />
          </>
        )}
      </section>
    </>
  );
}
