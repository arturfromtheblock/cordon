import { RANGE_KEYS, rangeLabel, type RangeKey } from '@/lib/range';
import { getT } from '@/lib/i18n/server';
import { Seg } from '@/components/Seg';

/** Time range switch; other filters are kept */
export async function RangeSwitch({ current, params = {} }: { current: RangeKey; params?: Record<string, string | undefined> }) {
  const { t } = await getT();
  return (
    <Seg label={t('range.label')} items={RANGE_KEYS.map((k) => {
      const q = new URLSearchParams();
      for (const [key, v] of Object.entries(params)) if (v && key !== 'r' && key !== 'page') q.set(key, v);
      q.set('r', k);
      return { key: k, label: rangeLabel(k, t), href: `?${q.toString()}`, current: k === current };
    })} />
  );
}
