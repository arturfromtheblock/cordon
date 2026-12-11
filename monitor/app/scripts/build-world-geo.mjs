// Generates lib/world-geo.json – the same countries as lib/world-map.json, but as longitude/latitude, for the map views
// the browser projects itself (globe, radar around the edge). Run after changing the source data or the dot grid:
//   node scripts/build-world-geo.mjs
// Source: Natural Earth 1:110m via world-atlas (public domain / ISC). The output is committed, so neither the Docker
// build nor the running dashboard needs these packages or any network access.
// Per country: cc, anchor (lon, lat – centre of the largest polygon, like world-map.json), rings (outlines, flat
// [lon, lat, …] in tenths of a degree, long edges split so they bend with the projection) and dots (land points of an
// even grid, same encoding) for the dotted globe.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { geoArea, geoBounds, geoCentroid, geoContains } from 'd3-geo';
import { feature } from 'topojson-client';
import { countries } from './country-names.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const topo = JSON.parse(fs.readFileSync(path.join(here, '../node_modules/world-atlas/countries-110m.json'), 'utf8'));
const fc = feature(topo, topo.objects.countries);
fc.features = fc.features.filter((f) => f.properties?.name !== 'Antarctica');
const BY_NAME = { Kosovo: 'XK', 'N. Cyprus': 'CY', Somaliland: 'SO' };
const ccOf = (f) => (f.id && countries.numericToAlpha2(String(f.id).padStart(3, '0'))) || BY_NAME[f.properties?.name] || null;

const MAX_EDGE = 2.5;   // degrees – longer edges are split
const DOT_STEP = 1.55;  // degrees between dots (rows are staggered, columns widen towards the poles)
const t10 = (v) => Math.round(v * 10);

function ring(coords) {
  const out = [];
  for (let i = 0; i < coords.length - 1; i++) {
    const [x0, y0] = coords[i], [x1, y1] = coords[i + 1];
    const n = Math.abs(x1 - x0) > 180 ? 1 : Math.max(1, Math.ceil(Math.max(Math.abs(x1 - x0), Math.abs(y1 - y0)) / MAX_EDGE));
    for (let k = 0; k < n; k++) out.push(t10(x0 + ((x1 - x0) * k) / n), t10(y0 + ((y1 - y0) * k) / n));
  }
  return out;
}

const by = new Map();
const feats = [];
for (const f of fc.features) {
  const cc = ccOf(f);
  if (!cc) { console.warn(`skipped: ${f.properties?.name ?? f.id}`); continue; }
  const polys = f.geometry.type === 'MultiPolygon' ? f.geometry.coordinates : [f.geometry.coordinates];
  let e = by.get(cc);
  if (!e) {
    const big = polys.reduce((a, b) => (geoArea({ type: 'Polygon', coordinates: b }) > geoArea({ type: 'Polygon', coordinates: a }) ? b : a));
    const [lon, lat] = geoCentroid({ type: 'Polygon', coordinates: big });
    e = { cc, lon: Math.round(lon * 10) / 10, lat: Math.round(lat * 10) / 10, rings: [], dots: [] };
    by.set(cc, e);
  }
  // outer rings only: the few holes (Lesotho in South Africa) are countries of their own and are drawn on top
  for (const p of polys) e.rings.push(ring(p[0]));
  feats.push({ f, e, b: geoBounds(f) });
}

let row = 0, dots = 0;
for (let lat = -56; lat <= 84; lat += DOT_STEP, row++) {
  const step = DOT_STEP / Math.cos((lat * Math.PI) / 180);
  for (let lon = -180 + (row % 2 ? step / 2 : 0); lon < 180; lon += step) {
    const hit = feats.find(({ f, b }) => (b[0][0] <= b[1][0] ? lon >= b[0][0] && lon <= b[1][0] : lon >= b[0][0] || lon <= b[1][0]) && lat >= b[0][1] && lat <= b[1][1] && geoContains(f, [lon, lat]));
    if (hit) { hit.e.dots.push(t10(lon), t10(lat)); dots++; }
  }
}
// a country too small for the grid still gets one dot, at its anchor
for (const e of by.values()) if (!e.dots.length) { e.dots.push(t10(e.lon), t10(e.lat)); dots++; }

const out = [...by.values()].sort((a, b) => a.cc.localeCompare(b.cc));
const file = path.join(here, '../lib/world-geo.json');
fs.writeFileSync(file, JSON.stringify({ countries: out }) + '\n');
console.log(`${out.length} countries, ${dots} dots, ${Math.round(fs.statSync(file).size / 1024)} KB → lib/world-geo.json`);
