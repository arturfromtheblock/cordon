// Time ranges of the views (?r=1h|24h|7d|30d)
import type { T } from './i18n/index.ts';
export type RangeKey = '1h' | '24h' | '7d' | '30d';
export interface Range { key: RangeKey; ms: number; bucketMs: number; buckets: number; from: number; to: number }

const DEF: Record<RangeKey, { ms: number; buckets: number }> = {
  '1h': { ms: 3600000, buckets: 30 },
  '24h': { ms: 86400000, buckets: 24 },
  '7d': { ms: 7 * 86400000, buckets: 28 },
  '30d': { ms: 30 * 86400000, buckets: 30 },
};
/** i18n key suffix of a range (keys have no digits: range.day) */
export const RANGE_ID = { '1h': 'hour', '24h': 'day', '7d': 'week', '30d': 'month' } as const;
export const RANGE_KEYS = Object.keys(DEF) as RangeKey[];
/** the label of a range in the person's language ('24 h' / '24 Std.') */
export const rangeLabel = (k: RangeKey, t: T['t']) => t(`range.${RANGE_ID[k]}`);

export function getRange(raw: string | string[] | undefined): Range {
  const key = (typeof raw === 'string' && Object.hasOwn(DEF, raw) ? raw : '24h') as RangeKey;
  const d = DEF[key];
  const bucketMs = d.ms / d.buckets;
  // align to the bucket size so bars do not "wander" on refresh
  const to = Math.ceil(Date.now() / bucketMs) * bucketMs;
  return { key, ms: d.ms, bucketMs, buckets: d.buckets, from: to - d.ms, to };
}

/** Search parameters as plain strings: a repeated parameter (?ip=a&ip=b) arrives as an array – use the first value */
export function firstParams(sp: Record<string, string | string[] | undefined>): Record<string, string | undefined> {
  const out: Record<string, string | undefined> = {};
  for (const [k, v] of Object.entries(sp)) out[k] = Array.isArray(v) ? v[0] : v;
  return out;
}
