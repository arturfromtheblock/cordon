// Map views projected in the browser (lib/mapview.ts): dotted globe and radar around the edge.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { along, angle, arcPath, clampCentre, discIn, distanceKm, followCentre, globeHome, globeModel, nearestCountry, radarModel, RADAR_KM, type GeoCountry, type LonLat } from '../lib/mapview.ts';

const geo = (JSON.parse(fs.readFileSync(new URL('../lib/world-geo.json', import.meta.url), 'utf8')) as { countries: GeoCountry[] }).countries;
const flat = JSON.parse(fs.readFileSync(new URL('../lib/world-map.json', import.meta.url), 'utf8')) as { countries: { cc: string }[] };
const ll = (cc: string): LonLat => { const g = geo.find((c) => c.cc === cc)!; return [g.lon, g.lat]; };
const numbers = (d: string) => (d.match(/-?\d+(\.\d+)?/g) ?? []).map(Number);

test('world-geo.json: the same countries as the flat map, every one with outline, dots and anchor', () => {
  assert.deepEqual(geo.map((c) => c.cc), [...new Set(flat.countries.map((c) => c.cc))].sort());
  for (const c of geo) {
    assert.ok(c.rings.length > 0 && c.rings.every((r) => r.length >= 6 && r.length % 2 === 0), c.cc);
    assert.ok(c.dots.length >= 2 && c.dots.length % 2 === 0, c.cc);
    assert.ok(Math.abs(c.lon) <= 180 && Math.abs(c.lat) <= 90, c.cc);
    for (const r of [...c.rings, c.dots]) for (let i = 0; i < r.length; i += 2) assert.ok(Number.isInteger(r[i]) && Math.abs(r[i]) <= 1800 && Math.abs(r[i + 1]) <= 900, c.cc);
  }
});

test('distance and great circle', () => {
  assert.ok(Math.abs(distanceKm([0, 0], [90, 0]) - 10007.5) < 1);
  assert.ok(Math.abs(distanceKm(ll('DE'), ll('US')) - 7800) < 500);
  assert.equal(angle([10, 50], [10, 50]), 0);
  const mid = along([0, 0], [90, 0], 0.5);
  assert.ok(Math.abs(mid[0] - 45) < 1e-6 && Math.abs(mid[1]) < 1e-6);
  assert.deepEqual(along([10, 50], [10, 50], 0.3), [10, 50]);
});

test('globe: the side facing the viewer has dots and anchors, the far side is hidden', () => {
  const m = globeModel(geo, globeHome(ll('DE')), 960, 470), disc = discIn(960, 470);
  assert.deepEqual(m.disc, disc);
  for (const cc of ['DE', 'FR', 'US', 'EG']) assert.ok(m.pos.has(cc) && !m.hidden.has(cc), cc);
  for (const cc of ['AU', 'NZ', 'JP']) assert.ok(m.hidden.has(cc) && !m.pos.has(cc), cc);
  // every country is either placed or hidden, never both
  for (const c of geo) assert.notEqual(m.pos.has(c.cc), m.hidden.has(c.cc), c.cc);
  // all dots and anchors lie on the disc
  for (const c of m.countries) {
    assert.match(c.d, /^(M-?[\d.]+,-?[\d.]+h\.01)+$/, c.cc);
    const v = numbers(c.d.replaceAll('h.01', ' '));
    for (let i = 0; i < v.length; i += 2) assert.ok(Math.hypot(v[i] - disc.cx, v[i + 1] - disc.cy) <= disc.r + 0.1, c.cc);
  }
  for (const p of m.pos.values()) assert.ok(Math.hypot(p.x - disc.cx, p.y - disc.cy) <= disc.r);
  // the centre of the view lands in the middle of the disc
  const c = globeModel([{ cc: 'XX', lon: 20, lat: 10, rings: [], dots: [200, 100] }], [20, 10], 470, 470);
  assert.deepEqual(c.pos.get('XX'), { x: 235, y: 235 });
  // turned round, Australia comes into view and Germany leaves
  const back = globeModel(geo, [140, -20], 960, 470);
  assert.ok(back.pos.has('AU') && back.hidden.has('DE'));
});

test('globe: home, clamping and following a source', () => {
  assert.deepEqual(globeHome(null), [0, 20]);
  assert.deepEqual(globeHome([10, 52]), [10, 39]);
  assert.deepEqual(clampCentre([190, 89]), [-170, 75]);
  assert.deepEqual(clampCentre([-540, -89]), [-180, -75]);
  const edge = ll('DE');
  for (const cc of ['AU', 'JP', 'AR', 'US', 'NZ']) {
    const c = followCentre(edge, ll(cc));
    const m = globeModel(geo, c, 960, 470);
    assert.ok(m.pos.has(cc), `${cc} in view after following`);
    assert.ok(Math.abs(c[1]) <= 75);
  }
  // a near source keeps the edge in view as well
  assert.ok(globeModel(geo, followCentre(edge, ll('US')), 960, 470).pos.has('DE'));
  assert.deepEqual(followCentre(null, [200, 10]), [-160, 10]);
});

test('radar: the edge in the middle, true distances, far countries on the rim', () => {
  const edge = ll('DE'), m = radarModel(geo, edge, 960, 470), disc = discIn(960, 470);
  const at = m.pos.get('DE')!;
  assert.ok(Math.abs(at.x - disc.cx) < 1e-6 && Math.abs(at.y - disc.cy) < 1e-6);
  // distance on screen is proportional to the distance on the globe
  for (const cc of ['US', 'CN', 'FR', 'BR', 'ZA']) {
    const p = m.pos.get(cc)!, km = distanceKm(edge, ll(cc));
    assert.ok(Math.abs(Math.hypot(p.x - disc.cx, p.y - disc.cy) - (km / RADAR_KM) * disc.r) < 0.01, cc);
    assert.ok(!m.hidden.has(cc), cc);
  }
  // north is up, east is right
  assert.ok(m.pos.get('NO')!.y < disc.cy && m.pos.get('ZA')!.y > disc.cy);
  assert.ok(m.pos.get('CN')!.x > disc.cx && m.pos.get('US')!.x < disc.cx);
  // beyond the rim: still placed (on the rim), marked hidden
  const nz = m.pos.get('NZ')!;
  assert.ok(m.hidden.has('NZ'));
  assert.ok(Math.abs(Math.hypot(nz.x - disc.cx, nz.y - disc.cy) - disc.r) < 0.01);
  assert.ok(!m.countries.some((c) => c.cc === 'NZ'));
  assert.deepEqual(m.rings.map((r) => r.km), [2500, 5000, 7500, 10000, 12500, 15000]);
  assert.ok(Math.abs(m.rings[5].r - disc.r) < 1e-6);
  // no outline point lies further out than the circle just outside the rim (the drawing is clipped to the disc)
  for (const c of m.countries) {
    assert.match(c.d, /^(M[-\d.,L]+Z)+$/, c.cc);
    const v = numbers(c.d);
    for (let i = 0; i < v.length; i += 2) assert.ok(Math.hypot(v[i] - disc.cx, v[i + 1] - disc.cy) <= disc.r * 1.08 + 0.2, c.cc);
  }
});

test('radar: no edge of an outline cuts across the disc, wherever the edge stands', () => {
  // an outline that leaves the disc must come back along the outside: between two points beyond the rim the line may
  // not pass through the inner 90 % of the disc
  for (const centre of [ll('DE'), ll('US'), ll('AU'), ll('CL'), ll('ES'), ll('JP'), ll('ZA'), [0, 0] as LonLat]) {
    const m = radarModel(geo, centre, 960, 470), disc = m.disc!;
    for (const c of m.countries) {
      for (const ring of c.d.split('Z').filter(Boolean)) {
        const v = numbers(ring);
        for (let i = 0; i + 3 < v.length; i += 2) {
          const ax = v[i] - disc.cx, ay = v[i + 1] - disc.cy, bx = v[i + 2] - disc.cx, by = v[i + 3] - disc.cy;
          if (Math.hypot(ax, ay) < disc.r * 1.07 || Math.hypot(bx, by) < disc.r * 1.07) continue;
          const len = Math.hypot(bx - ax, by - ay) || 1, t = Math.max(0, Math.min(1, -(ax * (bx - ax) + ay * (by - ay)) / (len * len)));
          const near = Math.hypot(ax + (bx - ax) * t, ay + (by - ay) * t);
          assert.ok(near > disc.r * 0.9, `${c.cc} from ${centre}: ${near.toFixed(1)} < ${disc.r}`);
        }
      }
    }
  }
});

test('arcs: lifted on the flat map, off the surface on the globe, straight on the radar', () => {
  const disc = discIn(960, 470), a = { x: 300, y: 300 }, e = { x: 500, y: 200 };
  const flat = arcPath('flat', a, e, null);
  assert.ok(flat.my < 250 && flat.mx === 400);
  assert.match(flat.d, /^M300,300 Q400,[\d.]+ 500,200$/);
  const radar = arcPath('radar', a, e, disc);
  assert.deepEqual([radar.mx, radar.my], [400, 250]);
  assert.ok(Math.abs(radar.len - Math.hypot(200, 100)) < 1e-6);
  const globe = arcPath('globe', a, e, disc);
  // the control point is further from the middle of the disc than the chord's midpoint
  assert.ok(Math.hypot(globe.mx - disc.cx, globe.my - disc.cy) > Math.hypot(400 - disc.cx, 250 - disc.cy));
  assert.ok(globe.len > radar.len);
});

test('globe: the pointer finds the country of the nearest dot – also in the gaps between dots', () => {
  for (const [w, h] of [[960, 470], [470, 470]]) {
    const m = globeModel(geo, [10, 45], w, h), hits = m.hits!;
    assert.equal(hits.cc.length * 2, hits.xy.length);
    assert.ok(hits.cc.length > 800);
    // on a dot: its own country
    for (let i = 0; i < hits.cc.length; i += 7) assert.equal(nearestCountry(m, hits.xy[2 * i], hits.xy[2 * i + 1]), hits.cc[i]);
    // between two neighbouring dots of the same country (a gap the pointer used to fall through): that country
    for (const cc of ['DE', 'FR', 'RU', 'DZ', 'SA', 'BR']) {
      const own = hits.cc.map((c, i) => (c === cc ? i : -1)).filter((i) => i >= 0);
      assert.ok(own.length > 3, cc);
      let gaps = 0;
      for (let k = 1; k < own.length; k++) {
        const a = own[k - 1], b = own[k];
        const x = (hits.xy[2 * a] + hits.xy[2 * b]) / 2, y = (hits.xy[2 * a + 1] + hits.xy[2 * b + 1]) / 2;
        if (Math.hypot(hits.xy[2 * a] - hits.xy[2 * b], hits.xy[2 * a + 1] - hits.xy[2 * b + 1]) > m.disc!.r * 0.06) continue; // next row
        gaps++;
        assert.ok(nearestCountry(m, x, y) !== null, `${cc}: gap between two dots`);
      }
      assert.ok(gaps > 0, cc);
    }
    // the middle of Germany (between its dots): Germany
    const de = m.pos.get('DE')!;
    assert.equal(nearestCountry(m, de.x, de.y), 'DE');
    // open sea, outside the globe
    const sea = globeModel(geo, [-35, 30], w, h);
    assert.equal(nearestCountry(sea, sea.disc!.cx, sea.disc!.cy), null, 'mid-Atlantic');
    assert.equal(nearestCountry(m, m.disc!.cx + m.disc!.r + 5, m.disc!.cy), null);
    assert.equal(nearestCountry(m, 2, 2), null);
  }
  // only the globe is made of dots
  const radar = radarModel(geo, ll('DE'), 960, 470);
  assert.equal(nearestCountry(radar, radar.disc!.cx, radar.disc!.cy), null);
});
