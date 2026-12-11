import { test } from 'node:test';
import assert from 'node:assert/strict';
import { niceScale, niceStep } from '../lib/chart-scale.ts';

test('niceStep rounds up to 1, 2, 2.5 or 5 × 10^k and never goes below 1', () => {
  assert.equal(niceStep(1), 1);
  assert.equal(niceStep(3), 1);
  assert.equal(niceStep(7), 2);
  assert.equal(niceStep(10), 5); // 2.5 is not a whole number
  assert.equal(niceStep(37), 10);
  assert.equal(niceStep(100), 25);
  assert.equal(niceStep(731), 200);
  assert.equal(niceStep(1234), 500);
  assert.equal(niceStep(30408), 10000);
  for (const bad of [0, -5, NaN, Infinity]) assert.equal(niceStep(bad), 1, String(bad));
});

test('niceScale: top covers the maximum, ticks run from top to 0 in equal steps', () => {
  assert.deepEqual(niceScale(1), { top: 1, ticks: [1, 0] });
  assert.deepEqual(niceScale(0), { top: 1, ticks: [1, 0] });
  assert.deepEqual(niceScale(4), { top: 4, ticks: [4, 3, 2, 1, 0] });
  assert.deepEqual(niceScale(731), { top: 800, ticks: [800, 600, 400, 200, 0] });
  assert.deepEqual(niceScale(100), { top: 100, ticks: [100, 75, 50, 25, 0] });
  assert.deepEqual(niceScale(101), { top: 150, ticks: [150, 100, 50, 0] });
  for (const max of [1, 2, 3, 9, 17, 99, 250, 999, 1001, 4321, 98765]) {
    const { top, ticks } = niceScale(max);
    assert.ok(top >= max, `${max}: top ${top}`);
    assert.ok(ticks.length >= 2 && ticks.length <= 6, `${max}: ${ticks.length} ticks`);
    assert.equal(ticks.at(-1), 0);
    assert.ok(ticks.every((v) => Number.isInteger(v)), `${max}: ${ticks}`);
  }
});
