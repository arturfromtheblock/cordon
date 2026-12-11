// Bar under a table: "11–20 of 312", rows per page (10 / 25 / 50 / 100 / 200) and numbered pages with previous / next.
// Plain links (works without JavaScript); the address keeps every other filter (lib/paging.ts). Shown only when the
// table has more rows than the smallest page size.
import Link from 'next/link';
import { getT } from '@/lib/i18n/server';
import { pageList, pagingHref, PER_OPTIONS, type Page } from '@/lib/paging';
import { Seg } from './Seg';

export async function Pager({ page, sp, k = '', label }: { page: Page; sp: Record<string, string | undefined>; k?: string; label: string }) {
  if (page.total <= PER_OPTIONS[0]) return null;
  const { t, f } = await getT();
  const href = (p: number) => pagingHref(sp, k, { page: p });
  return (
    <nav className="pager" aria-label={t('pager.nav', { what: label })}>
      <span className="pager-info small faint">{t('pager.range', { first: f.n(page.first), last: f.n(page.last), total: f.n(page.total) })}</span>
      <span className="pager-per">
        <span className="small faint" aria-hidden="true">{t('pager.rows')}</span>
        <Seg size="sm" label={t('pager.perLabel')} items={PER_OPTIONS.map((o) => ({ key: String(o), label: String(o), href: pagingHref(sp, k, { per: o }), current: o === page.per }))} />
      </span>
      {page.pages > 1 ? (
        <span className="pager-pages">
          {page.page > 1
            ? <Link className="pager-btn" href={href(page.page - 1)} scroll={false} aria-label={t('pager.prev')} title={t('pager.prev')}>‹</Link>
            : <span className="pager-btn" aria-hidden="true" data-off="true">‹</span>}
          {pageList(page.page, page.pages).map((p, i) => p === 'gap'
            ? <span key={`g${i}`} className="pager-gap" aria-hidden="true">…</span>
            : <Link key={p} className="pager-btn" href={href(p)} scroll={false} aria-current={p === page.page ? 'page' : undefined} aria-label={t('pager.page', { n: p })}>{f.n(p)}</Link>)}
          {page.page < page.pages
            ? <Link className="pager-btn" href={href(page.page + 1)} scroll={false} aria-label={t('pager.next')} title={t('pager.next')}>›</Link>
            : <span className="pager-btn" aria-hidden="true" data-off="true">›</span>}
        </span>
      ) : null}
    </nav>
  );
}
