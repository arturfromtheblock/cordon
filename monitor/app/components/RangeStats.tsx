'use client';
// The range in the address (?r=, 24 h without one – as on every page) and the menu's figures for it. The layout is not
// rendered again when only ?r= changes, so it hands the figures of every range to the browser (lib/range-figures.ts).
import { useSearchParams } from 'next/navigation';
import { RANGE_KEYS, rangeLabel, type RangeKey } from '@/lib/range';
import type { RangeFigures } from '@/lib/range-figures';
import { useT } from '@/lib/i18n/client';

export function useRangeKey(): RangeKey {
  const r = useSearchParams().get('r');
  return (RANGE_KEYS as readonly string[]).includes(r ?? '') ? (r as RangeKey) : '24h';
}

/** the figures of the current range merged into the navigation's stats, with the range's label for the texts */
export function useRangeStats<S extends RangeFigures & { byRange: Record<RangeKey, RangeFigures> }>(stats: S): S & { range: string } {
  const key = useRangeKey();
  const { t } = useT();
  return { ...stats, ...stats.byRange[key], range: rangeLabel(key, t) };
}
