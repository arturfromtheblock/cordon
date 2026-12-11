// Value axis of the bar charts: a "nice" top value (1, 2, 2.5 or 5 × 10^k steps) and the tick values from top to 0,
// so the numbers on the left of a chart are round and the bars are drawn against the same top. Pure – tested in
// test/chart-scale.test.ts.

const NICE = [1, 2, 2.5, 5, 10];

/** step of about max/steps, rounded up to 1, 2, 2.5 or 5 × 10^k; never below 1 (counts are whole numbers) */
export function niceStep(max: number, steps = 4): number {
  const raw = (Number.isFinite(max) && max > 0 ? max : 1) / Math.max(1, Math.trunc(steps));
  if (raw <= 1) return 1;
  const p = 10 ** Math.floor(Math.log10(raw));
  const step = NICE.map((m) => m * p).find((s) => s >= raw - 1e-9) ?? 10 * p;
  // 2.5 × 1 is not a whole number – go to 5 then
  return Number.isInteger(step) ? step : NICE.map((m) => m * p).find((s) => s >= raw && Number.isInteger(s)) ?? 10 * p;
}

/** top of the axis (≥ max) and the ticks from top down to 0 */
export function niceScale(max: number, steps = 4): { top: number; ticks: number[] } {
  const m = Number.isFinite(max) && max > 0 ? max : 1;
  const step = niceStep(m, steps);
  const top = Math.max(step, Math.ceil(m / step - 1e-9) * step);
  const ticks: number[] = [];
  for (let v = top; v > 0; v -= step) ticks.push(v);
  ticks.push(0);
  return { top, ticks };
}
