// Numbers for the charts of the reports: time without requests is part of the picture, so gaps are filled with zeros.
// Pure functions – tested in test/report-series.test.ts.

export interface HourRow { ts: number; n: number; stopped: number }
export interface ChartBar { key: string; label: string; n: number; stopped: number }
export type ChartUnit = 'hour' | 'day' | 'week';

const HOUR = 3600000;
/** upper bound for the hours walked through (about two years) */
const MAX_HOURS = 18000;

/** requests over time: per hour up to two days, per day up to three months, above that per week. `date` names a day
 *  including its year, `day` and `hm` are the short labels of the axis (all in the time zone of the report) */
export function chartSeries(hours: readonly HourRow[], f: { date: (ms: number) => string; day: (ms: number) => string; hm: (ms: number) => string }): { unit: ChartUnit; bars: ChartBar[] } {
  if (!hours.length) return { unit: 'day', bars: [] };
  const last = hours[hours.length - 1].ts, first = Math.max(hours[0].ts, last - MAX_HOURS * HOUR);
  const by = new Map(hours.map((h) => [h.ts, h]));
  const byHour = last - first < 48 * HOUR;
  const days = new Map<string, ChartBar>();
  for (let ts = first; ts <= last; ts += HOUR) {
    const h = by.get(ts), key = byHour ? String(ts) : f.date(ts);
    const b = days.get(key) ?? { key, label: byHour ? f.hm(ts) : f.day(ts), n: 0, stopped: 0 };
    if (h) { b.n += h.n; b.stopped += h.stopped; }
    days.set(key, b);
  }
  const bars = [...days.values()];
  if (byHour || bars.length <= 92) return { unit: byHour ? 'hour' : 'day', bars };
  const weeks: ChartBar[] = [];
  // counted from the end, so the newest week is a whole one
  for (let end = bars.length; end > 0; end -= 7) {
    const part = bars.slice(Math.max(0, end - 7), end);
    weeks.unshift({ ...part[0], n: part.reduce((a, b) => a + b.n, 0), stopped: part.reduce((a, b) => a + b.stopped, 0) });
  }
  return { unit: 'week', bars: weeks };
}

/** requests by hour of the day (0–23), all days together */
export function byHourOfDay(hours: readonly HourRow[], hourOf: (ms: number) => number): ChartBar[] {
  const out: ChartBar[] = Array.from({ length: 24 }, (_, i) => ({ key: String(i), label: String(i).padStart(2, '0'), n: 0, stopped: 0 }));
  for (const h of hours) { const b = out[hourOf(h.ts) % 24]; b.n += h.n; b.stopped += h.stopped; }
  return out;
}

/** `part` of `total` in whole percent for a sentence: 100 only when it is all of them, "< 1" instead of a rounded 0 */
export function shareText(part: number, total: number): string {
  if (!part || !total) return '0';
  if (part >= total) return '100';
  const p = (part / total) * 100;
  return p < 1 ? '< 1' : String(Math.min(99, Math.round(p)));
}

/** round values for the axis: 0 up to at least `max`, whole numbers, at most five lines */
export function axisTicks(max: number): number[] {
  let step = 1;
  for (let p = 1; max / step > 4; p *= 10) for (const m of [1, 2, 5]) { step = m * p; if (max / step <= 4) break; }
  const top = Math.max(1, Math.ceil(max / step));
  return Array.from({ length: top + 1 }, (_, i) => i * step);
}
