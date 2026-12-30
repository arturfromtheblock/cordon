// Paging of the tables (requests, WAF hits, bans, ban history, server errors, error log, countries, actions, allowlist,
// threat lists, ban paths, user agents, WAF rules, the tables of an address): 10 rows per page unless the person picks 25, 50, 100 or 200; numbered pages. Kept in the address
// (?page=…&per=…, a prefix per table when a page has more than one), so a link or reload shows the same page.
// Pure – tested in test/paging.test.ts; the bar itself is components/Pager.tsx.

export const PER_OPTIONS = [10, 25, 50, 100, 200] as const;
export type Per = (typeof PER_OPTIONS)[number];
export const DEFAULT_PER: Per = 10;
/** highest page number accepted from the address (anything above is clamped to the last page anyway) */
const MAX_PAGE = 100000;

export interface Paging { page: number; per: Per }
export interface Page extends Paging { pages: number; total: number; offset: number; first: number; last: number }

/** address keys of one table: '' → page/per, 'h' → hpage/hper */
export const pagingKeys = (key = '') => ({ page: `${key}page`, per: `${key}per` });

/** page (from 1) and rows per page from the address; anything unexpected → page 1, 10 rows */
export function parsePaging(sp: Record<string, string | undefined>, key = ''): Paging {
  const k = pagingKeys(key);
  const rawPage = sp[k.page] ?? '';
  const page = /^\d{1,6}$/.test(rawPage) ? Math.min(MAX_PAGE, Math.max(1, Number(rawPage))) : 1;
  const rawPer = Number(sp[k.per]);
  const per = (PER_OPTIONS as readonly number[]).includes(rawPer) ? (rawPer as Per) : DEFAULT_PER;
  return { page, per };
}

/** the page actually shown for `total` rows: clamped to the last page; offset for SQL / slice; first..last (from 1, 0 when empty) */
export function paginate(total: number, p: Paging): Page {
  const t = Number.isFinite(total) && total > 0 ? Math.floor(total) : 0;
  const pages = Math.max(1, Math.ceil(t / p.per));
  const page = Math.min(Math.max(1, Math.floor(p.page)), pages);
  const offset = (page - 1) * p.per;
  return { page, per: p.per, pages, total: t, offset, first: t ? offset + 1 : 0, last: Math.min(t, offset + p.per) };
}

/** rows of the current page from a list that is already in memory */
export function pageSlice<T>(rows: readonly T[], p: Paging): { rows: T[]; page: Page } {
  const page = paginate(rows.length, p);
  return { rows: rows.slice(page.offset, page.offset + page.per), page };
}

/** page numbers for the bar: first, last and two on each side of the current one; 'gap' for the left-out runs */
export function pageList(page: number, pages: number): (number | 'gap')[] {
  const want = new Set([1, pages]);
  for (let i = page - 2; i <= page + 2; i++) if (i >= 1 && i <= pages) want.add(i);
  const nums = [...want].sort((a, b) => a - b);
  const out: (number | 'gap')[] = [];
  nums.forEach((v, i) => {
    if (i > 0 && v - nums[i - 1] === 2) out.push(v - 1); // a gap of one page shows the page itself
    else if (i > 0 && v - nums[i - 1] > 2) out.push('gap');
    out.push(v);
  });
  return out;
}

/** address of another page or size of one table; all other parameters stay; page 1 and 10 rows are left out */
export function pagingHref(sp: Record<string, string | undefined>, key: string, change: { page?: number; per?: Per }): string {
  const k = pagingKeys(key);
  const u = new URLSearchParams();
  for (const [name, v] of Object.entries(sp)) if (v !== undefined && v !== '' && name !== k.page && name !== k.per) u.set(name, v);
  const cur = parsePaging(sp, key);
  const per = change.per ?? cur.per;
  const page = change.per !== undefined ? 1 : change.page ?? cur.page;
  if (per !== DEFAULT_PER) u.set(k.per, String(per));
  if (page > 1) u.set(k.page, String(page));
  const s = u.toString();
  return s ? `?${s}` : '?';
}

/** page and size of one table as '&…' for a link that changes something else; '' on page 1 with 10 rows */
export function pagingSuffix(sp: Record<string, string | undefined>, key: string): string {
  const k = pagingKeys(key);
  const q = pagingHref({ [k.page]: sp[k.page], [k.per]: sp[k.per] }, key, {}).slice(1);
  return q ? `&${q}` : '';
}
