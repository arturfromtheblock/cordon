'use client';
// Rows per page and page numbers for a list that is already in the browser (sessions, decoy names, people …): the same bar
// as components/Pager.tsx, but with buttons and without a place in the address. Shown only above ten rows.
import { useState, type ReactNode } from 'react';
import { useT } from '@/lib/i18n/client';
import { DEFAULT_PER, pageList, pageSlice, PER_OPTIONS, type Page, type Paging } from '@/lib/paging';
import { Seg } from './Seg';

/** the rows of the page shown, the bar for below them and the page itself */
export function usePaged<T>(all: readonly T[], label: string): { rows: T[]; bar: ReactNode; page: Page } {
  const [p, setP] = useState<Paging>({ page: 1, per: DEFAULT_PER });
  const { rows, page } = pageSlice(all, p); // a shorter list after a removal: the last page there is
  return { rows, page, bar: page.total > PER_OPTIONS[0] ? <Bar page={page} label={label} set={setP} /> : null };
}

function Bar({ page, label, set }: { page: Page; label: string; set: (p: Paging) => void }) {
  const { t, f } = useT();
  const go = (n: number) => set({ page: n, per: page.per });
  return (
    <nav className="pager" aria-label={t('pager.nav', { what: label })}>
      <span className="pager-info small faint" role="status">{t('pager.range', { first: f.n(page.first), last: f.n(page.last), total: f.n(page.total) })}</span>
      <span className="pager-per">
        <span className="small faint" aria-hidden="true">{t('pager.rows')}</span>
        <Seg size="sm" label={t('pager.perLabel')} items={PER_OPTIONS.map((o) => ({ key: String(o), label: String(o), current: o === page.per, onClick: () => set({ page: 1, per: o }) }))} />
      </span>
      {page.pages > 1 ? (
        <span className="pager-pages">
          <button type="button" className="pager-btn" disabled={page.page <= 1} onClick={() => go(page.page - 1)} aria-label={t('pager.prev')} title={t('pager.prev')}>‹</button>
          {pageList(page.page, page.pages).map((p, i) => p === 'gap'
            ? <span key={`g${i}`} className="pager-gap" aria-hidden="true">…</span>
            : <button key={p} type="button" className="pager-btn" onClick={() => go(p)} aria-current={p === page.page ? 'page' : undefined} aria-label={t('pager.page', { n: p })}>{f.n(p)}</button>)}
          <button type="button" className="pager-btn" disabled={page.page >= page.pages} onClick={() => go(page.page + 1)} aria-label={t('pager.next')} title={t('pager.next')}>›</button>
        </span>
      ) : null}
    </nav>
  );
}

export interface Col { label: string; cls?: string }
/** a table made on the server and paged in the browser; printing it shows every row (report of an IP address) */
export function PagedTable({ cols, rows, label }: { cols: Col[]; rows: { key: string; cells: ReactNode[] }[]; label: string }) {
  const { page, bar } = usePaged(rows, label);
  return (
    <>
      <table className="t stack rep-t">
        <thead><tr>{cols.map((c) => <th key={c.label} className={c.cls}>{c.label}</th>)}</tr></thead>
        <tbody>
          {rows.map((r, i) => (
            <tr key={r.key} className={i < page.offset || i >= page.offset + page.per ? 'off' : undefined}>{r.cells.map((c, j) => <td key={cols[j].label} className={cols[j].cls}>{c}</td>)}</tr>
          ))}
        </tbody>
      </table>
      {bar}
    </>
  );
}
