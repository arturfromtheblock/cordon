import { test } from 'node:test';
import assert from 'node:assert/strict';
import { DEFAULT_PER, pageList, pageSlice, paginate, pagingHref, pagingSuffix, parsePaging } from '../lib/paging.ts';

test('parsePaging: 10 rows on page 1 unless the address asks for a known size and a page number', () => {
  assert.deepEqual(parsePaging({}), { page: 1, per: DEFAULT_PER });
  assert.equal(DEFAULT_PER, 10);
  assert.deepEqual(parsePaging({ per: '25' }), { page: 1, per: 25 });
  assert.deepEqual(parsePaging({ page: '3', per: '100' }), { page: 3, per: 100 });
  assert.deepEqual(parsePaging({ hpage: '2', hper: '50', page: '9' }, 'h'), { page: 2, per: 50 });
  for (const page of ['0', '-1', '1.5', 'abc', '1e3', '', '9999999']) assert.equal(parsePaging({ page }).page, 1, page);
  for (const per of ['5', '1000', '20', 'all', '-25', '']) assert.equal(parsePaging({ per }).per, 10, per);
});

test('paginate clamps to the last page and gives the slice and the "first–last of total" numbers', () => {
  assert.deepEqual(paginate(0, { page: 1, per: 25 }), { page: 1, per: 25, pages: 1, total: 0, offset: 0, first: 0, last: 0 });
  assert.deepEqual(paginate(60, { page: 2, per: 25 }), { page: 2, per: 25, pages: 3, total: 60, offset: 25, first: 26, last: 50 });
  assert.deepEqual(paginate(60, { page: 9, per: 25 }), { page: 3, per: 25, pages: 3, total: 60, offset: 50, first: 51, last: 60 });
  assert.equal(paginate(25, { page: 1, per: 25 }).pages, 1);
  assert.equal(paginate(26, { page: 1, per: 25 }).pages, 2);
  assert.equal(paginate(NaN, { page: 1, per: 25 }).total, 0);
});

test('pageSlice returns the rows of the current page', () => {
  const rows = Array.from({ length: 53 }, (_, i) => i + 1);
  assert.deepEqual(pageSlice(rows, { page: 3, per: 25 }).rows, [51, 52, 53]);
  assert.equal(pageSlice(rows, { page: 1, per: 50 }).rows.length, 50);
  assert.deepEqual(pageSlice([], { page: 4, per: 25 }).rows, []);
});

test('pageList: first, last, two around the current page, gaps for longer runs', () => {
  assert.deepEqual(pageList(1, 1), [1]);
  assert.deepEqual(pageList(1, 5), [1, 2, 3, 4, 5]);
  assert.deepEqual(pageList(1, 10), [1, 2, 3, 'gap', 10]);
  assert.deepEqual(pageList(6, 20), [1, 'gap', 4, 5, 6, 7, 8, 'gap', 20]);
  assert.deepEqual(pageList(4, 20), [1, 2, 3, 4, 5, 6, 'gap', 20]);
  assert.deepEqual(pageList(20, 20), [1, 'gap', 18, 19, 20]);
});

test('pagingHref keeps the other parameters, resets the page when the size changes, leaves defaults out', () => {
  const sp = { r: '24h', ip: '203.0.113.9', page: '3', per: '50', hpage: '2' };
  assert.equal(pagingHref(sp, '', { page: 4 }), '?r=24h&ip=203.0.113.9&hpage=2&per=50&page=4');
  assert.equal(pagingHref(sp, '', { per: 100 }), '?r=24h&ip=203.0.113.9&hpage=2&per=100');
  assert.equal(pagingHref(sp, '', { per: 10 }), '?r=24h&ip=203.0.113.9&hpage=2');
  assert.equal(pagingHref(sp, '', { per: 25 }), '?r=24h&ip=203.0.113.9&hpage=2&per=25');
  assert.equal(pagingHref(sp, 'h', { page: 1 }), '?r=24h&ip=203.0.113.9&page=3&per=50');
  assert.equal(pagingHref({}, '', { page: 1 }), '?');
});

test('pagingSuffix keeps one table\'s place in a link that changes something else', () => {
  assert.equal(pagingSuffix({ upage: '3', uper: '25', page: '9', rule: '1' }, 'u'), '&uper=25&upage=3');
  assert.equal(pagingSuffix({ page: '9' }, 'u'), '');
});
