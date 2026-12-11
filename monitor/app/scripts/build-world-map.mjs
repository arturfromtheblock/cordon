// Generates lib/world-map.json – country outlines as ready SVG paths, keyed by ISO 3166-1 alpha-2.
// Run after changing projection or source data:  node scripts/build-world-map.mjs
// Source: Natural Earth 1:110m via world-atlas (public domain / ISC). The output is committed, so neither the
// Docker build nor the running dashboard needs these packages or any network access.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { geoEqualEarth, geoPath } from 'd3-geo';
import { feature } from 'topojson-client';
import { countries, nameDe, nameEn } from './country-names.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const topo = JSON.parse(fs.readFileSync(path.join(here, '../node_modules/world-atlas/countries-110m.json'), 'utf8'));
const fc = feature(topo, topo.objects.countries);
fc.features = fc.features.filter((f) => f.properties?.name !== 'Antarctica');

// a few shapes have no ISO number in Natural Earth – the codes the IP database uses for them
const BY_NAME = { Kosovo: 'XK', 'N. Cyprus': 'CY', Somaliland: 'SO' };

const W = 960, H = 470;
const projection = geoEqualEarth().fitExtent([[4, 4], [W - 4, H - 4]], fc);
const toPath = geoPath(projection).digits(1);
const area = (g) => geoPath(projection).area(g);

// names are stored here (not looked up in the browser): browsers and Node can name regions differently,
// which would make server and client render different text; `de` is the German name (scripts/country-names.mjs)
const out = [];
for (const f of fc.features) {
  const cc = (f.id && countries.numericToAlpha2(String(f.id).padStart(3, '0'))) || BY_NAME[f.properties?.name] || null;
  const d = toPath(f);
  if (!cc || !d) { console.warn(`skipped: ${f.properties?.name ?? f.id}`); continue; }
  // anchor for the live pulse: centre of the largest polygon (France without French Guiana, USA without Alaska);
  // the first shape of a code wins (Cyprus before N. Cyprus)
  const g = f.geometry.type === 'MultiPolygon'
    ? { type: 'Polygon', coordinates: f.geometry.coordinates.reduce((a, b) => (area({ type: 'Polygon', coordinates: b }) > area({ type: 'Polygon', coordinates: a }) ? b : a)) }
    : f.geometry;
  const [x, y] = toPath.centroid(g).map((v) => Math.round(v * 10) / 10);
  out.push({ cc, name: nameEn(cc), de: nameDe(cc), x, y, d });
}
out.sort((a, b) => a.cc.localeCompare(b.cc));
const file = path.join(here, '../lib/world-map.json');
fs.writeFileSync(file, JSON.stringify({ width: W, height: H, countries: out }) + '\n');
console.log(`${out.length} countries, ${Math.round(fs.statSync(file).size / 1024)} KB → lib/world-map.json`);
