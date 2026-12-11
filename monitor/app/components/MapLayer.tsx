'use client';
// The map layer (rejected, rate limit, WAF, bans, all) is switched in the browser: every layer's numbers are already on
// the page (mapTraffic returns them all), so a switch only rewrites ?map= with history.replaceState – no server round
// trip. Next.js keeps useSearchParams and router.refresh() in step with that URL, so the auto refresh renders the same
// layer. Used by the world map, the "Top sources" card and the range switch (which keeps the layer).
import { useCallback } from 'react';
import { useSearchParams } from 'next/navigation';
import { parseMapLayer, type MapLayer } from '@/lib/worldmap';
import { Seg } from './Seg';

export function useMapLayer(): [MapLayer, (l: MapLayer) => void] {
  const sp = useSearchParams();
  const layer = parseMapLayer(sp.get('map') ?? undefined);
  const set = useCallback((l: MapLayer) => {
    const q = new URLSearchParams(window.location.search);
    if (l === 'rejected') q.delete('map'); else q.set('map', l);
    const s = q.toString();
    window.history.replaceState(null, '', `${window.location.pathname}${s ? `?${s}` : ''}`);
  }, []);
  return [layer, set];
}

/** the overview's range switch: the links keep the layer chosen in the browser */
export function LayerRangeSwitch({ label, current, items }: { label: string; current: string; items: { key: string; label: string }[] }) {
  const [layer] = useMapLayer();
  return (
    <Seg label={label} items={items.map((i) => ({
      key: i.key, label: i.label, current: i.key === current,
      href: `?r=${encodeURIComponent(i.key)}${layer === 'rejected' ? '' : `&map=${layer}`}`,
    }))} />
  );
}
