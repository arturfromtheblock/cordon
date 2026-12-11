'use client';
// "Top countries" on the overview (template): five rows – country tag, name, figure. Follows the map layer chosen in the
// browser (components/MapLayer.tsx), from the per-country numbers already on the page.
import Link from 'next/link';
import { useT } from '@/lib/i18n/client';
import { countryName, flagEmoji } from '@/lib/country';
import { layerUnit, layerValue, topSources, type CountryTraffic } from '@/lib/worldmap';
import { useMapLayer } from './MapLayer';

export function TopSources({ world, rangeKey }: { world: CountryTraffic[]; rangeKey: string }) {
  const { t, f, locale } = useT();
  const n = f.n;
  const [layer] = useMapLayer();
  const sources = topSources(world, layer, 5);
  return (
    <section className="card" aria-labelledby="top-cc-h">
      <div className="card-h"><h2 id="top-cc-h">{t('overview.topCountries')}</h2><span className="spacer" /><Link className="dim small" href={`/countries?r=${rangeKey}`}>{t('overview.allShort')}</Link></div>
      {sources.length === 0 ? <p className="empty">{t('overview.noSources', { unit: layerUnit(t, layer) })}</p> : (
        <div className="rows">
          {sources.map((x) => (
            <Link key={`${x.cc}-${layer}`} className="top-row" href={`/requests?r=${rangeKey}&cc=${x.cc}`}>
              <span className="cc-tag"><span className="fl" aria-hidden="true">{flagEmoji(x.cc)}</span>{x.cc}</span>
              <span className="ellipsis" style={{ flex: '1 1 auto' }}>{countryName(x.cc, locale)}</span>
              <span className="tnum dim">{n(layerValue(x, layer))}</span>
            </Link>
          ))}
        </div>
      )}
    </section>
  );
}
