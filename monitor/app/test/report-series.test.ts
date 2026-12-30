import { test } from 'node:test';
import assert from 'node:assert/strict';
import { axisTicks, byHourOfDay, chartSeries, shareText } from '../lib/report-series.ts';

const H = 3600000, T0 = Date.UTC(2026, 11, 1, 10);
const iso = (ms: number) => new Date(ms).toISOString();
const f = { date: (ms: number) => iso(ms).slice(0, 10), day: (ms: number) => iso(ms).slice(5, 10), hm: (ms: number) => iso(ms).slice(11, 16) };
const sum = (b: { n: number }[]) => b.reduce((a, x) => a + x.n, 0);

test('a short time is shown per hour, with the empty hours', () => {
  const s = chartSeries([{ ts: T0, n: 2, stopped: 1 }, { ts: T0 + 3 * H, n: 5, stopped: 5 }], f);
  assert.equal(s.unit, 'hour');
  assert.deepEqual(s.bars.map((b) => [b.label, b.n, b.stopped]), [['10:00', 2, 1], ['11:00', 0, 0], ['12:00', 0, 0], ['13:00', 5, 5]]);
});

test('days without requests are part of the chart, days of different years stay apart', () => {
  const s = chartSeries([{ ts: T0, n: 1, stopped: 0 }, { ts: T0 + H, n: 1, stopped: 1 }, { ts: T0 + 72 * H, n: 4, stopped: 2 }], f);
  assert.equal(s.unit, 'day');
  assert.deepEqual(s.bars.map((b) => [b.label, b.n, b.stopped]), [['12-01', 2, 1], ['12-02', 0, 0], ['12-03', 0, 0], ['12-04', 4, 2]]);
  const year = chartSeries([{ ts: T0, n: 1, stopped: 0 }, { ts: T0 + 365 * 24 * H, n: 2, stopped: 0 }], f);
  assert.equal(year.unit, 'week');
  assert.equal(year.bars.length, Math.ceil(366 / 7));
  assert.deepEqual([year.bars[0].n, year.bars.at(-1)!.n, sum(year.bars)], [1, 2, 3]);
});

test('nothing stored, hour of the day, round axis', () => {
  assert.deepEqual(chartSeries([], f).bars, []);
  const h = byHourOfDay([{ ts: T0, n: 1, stopped: 1 }, { ts: T0 + 24 * H, n: 2, stopped: 0 }], (ms) => new Date(ms).getUTCHours());
  assert.deepEqual([h.length, h[10].n, h[10].stopped, sum(h)], [24, 3, 1, 3]);
  assert.deepEqual(axisTicks(0), [0, 1]);
  assert.deepEqual(axisTicks(3), [0, 1, 2, 3]);
  assert.deepEqual(axisTicks(105), [0, 50, 100, 150]);
  for (const m of [1, 4, 5, 9, 11, 41, 99, 101, 999, 237444]) { const t = axisTicks(m); assert.ok(t.at(-1)! >= m && t.length <= 5 && t.every(Number.isInteger), String(m)); }
});

test('share in a sentence: never "0 %" for something, never "100 %" for less than all', () => {
  assert.deepEqual([[0, 5], [0, 0], [12, 237500], [1, 100], [1, 3], [999, 1000], [5, 5]].map(([a, b]) => shareText(a, b)), ['0', '0', '< 1', '1', '33', '99', '100']);
});
