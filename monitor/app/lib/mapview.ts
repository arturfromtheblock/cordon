// Map views the browser projects itself: a dotted globe and a radar around the edge. The flat map keeps its ready-made
// outlines (lib/world-map.json); these two are built from longitude/latitude (lib/world-geo.json) into the same shape –
// one SVG path and one anchor per country in a fixed box – so layers, live animations, tags and the country card work
// on every view. Pure – tested in test/mapview.test.ts.

export type LonLat = [number, number];
/** lib/world-geo.json: rings and dots are flat [lon, lat, …] in tenths of a degree */
export interface GeoCountry { cc: string; lon: number; lat: number; rings: number[][]; dots: number[] }
export interface Pt { x: number; y: number }
export interface Disc { cx: number; cy: number; r: number }
export interface ViewModel {
  w: number; h: number;
  /** one path per country; on the globe a path is a row of dots (drawn with a round stroke) */
  countries: { cc: string; d: string }[];
  pos: Map<string, Pt>;
  /** countries that cannot be seen: behind the globe, or (radar) beyond the rim – those keep an anchor on the rim */
  hidden: Set<string>;
  disc: Disc | null;
  /** radar: distance rings */
  rings: { km: number; r: number }[];
  /** globe: every visible dot (x, y, …) and the country it belongs to – countries are rows of dots with gaps between
   *  them, so the pointer is matched to the nearest dot (nearestCountry) */
  hits?: { xy: number[]; cc: string[] };
}

const RAD = Math.PI / 180;
export const EARTH_KM = 6371;
/** radar: how far the disc reaches. Everything further away sits on the rim at its true bearing. */
export const RADAR_KM = 15000;
export const RADAR_RING_KM = 2500;
const f1 = (v: number) => (Math.round(v * 10) / 10).toString();

/** the disc of the round views in a box: centred, a little air around it */
export function discIn(w: number, h: number): Disc {
  return { cx: w / 2, cy: h / 2, r: Math.min(w, h) / 2 - 10 };
}

/** great-circle distance in radians */
export function angle(a: LonLat, b: LonLat): number {
  const p1 = a[1] * RAD, p2 = b[1] * RAD, dl = (b[0] - a[0]) * RAD;
  const c = Math.sin(p1) * Math.sin(p2) + Math.cos(p1) * Math.cos(p2) * Math.cos(dl);
  return Math.acos(Math.max(-1, Math.min(1, c)));
}
export const distanceKm = (a: LonLat, b: LonLat) => angle(a, b) * EARTH_KM;

/** the point a fraction t of the way from a to b along the great circle */
export function along(a: LonLat, b: LonLat, t: number): LonLat {
  const d = angle(a, b);
  if (d < 1e-6 || Math.abs(d - Math.PI) < 1e-6) return t < 0.5 ? a : b;
  const A = Math.sin((1 - t) * d) / Math.sin(d), B = Math.sin(t * d) / Math.sin(d);
  const p1 = a[1] * RAD, l1 = a[0] * RAD, p2 = b[1] * RAD, l2 = b[0] * RAD;
  const x = A * Math.cos(p1) * Math.cos(l1) + B * Math.cos(p2) * Math.cos(l2);
  const y = A * Math.cos(p1) * Math.sin(l1) + B * Math.cos(p2) * Math.sin(l2);
  const z = A * Math.sin(p1) + B * Math.sin(p2);
  return [Math.atan2(y, x) / RAD, Math.atan2(z, Math.hypot(x, y)) / RAD];
}

/** globe: where it rests – on the edge's longitude, tilted a little less than its latitude so the south stays in view */
export function globeHome(edge: LonLat | null): LonLat {
  return edge ? [edge[0], Math.max(-55, Math.min(55, edge[1] * 0.75))] : [0, 20];
}
/** keeps the globe upright and the poles out of the centre */
export function clampCentre(c: LonLat): LonLat {
  return [((((c[0] + 180) % 360) + 360) % 360) - 180, Math.max(-75, Math.min(75, c[1]))];
}
/**
 * Globe: the centre that brings a source into view while the edge stays visible if it can – the source ends up at most
 * `keep` degrees from the centre, on the great circle from the edge.
 */
export function followCentre(edge: LonLat | null, src: LonLat, keep = 62): LonLat {
  if (!edge) return clampCentre(src);
  const d = angle(edge, src) / RAD;
  if (d <= keep) return clampCentre(along(edge, src, 0.5));
  return clampCentre(along(edge, src, 1 - keep / d));
}

function orthographic(c: LonLat, disc: Disc) {
  const p0 = c[1] * RAD, s0 = Math.sin(p0), c0 = Math.cos(p0);
  return (lon: number, lat: number) => {
    const p = lat * RAD, dl = (lon - c[0]) * RAD, cp = Math.cos(p), sp = Math.sin(p), cd = Math.cos(dl);
    return { x: disc.cx + disc.r * cp * Math.sin(dl), y: disc.cy - disc.r * (c0 * sp - s0 * cp * cd), cos: s0 * sp + c0 * cp * cd };
  };
}

/** how close to the limb a dot or anchor may get (cosine of the angle from the centre) */
const LIMB = 0.06;

/** dotted globe turned to `centre`: each country is one path of tiny strokes, one per visible dot */
export function globeModel(geo: GeoCountry[], centre: LonLat, w: number, h: number): ViewModel {
  const disc = discIn(w, h), pr = orthographic(centre, disc);
  const countries: { cc: string; d: string }[] = [], pos = new Map<string, Pt>(), hidden = new Set<string>();
  const xy: number[] = [], cc: string[] = [];
  for (const g of geo) {
    let d = '';
    for (let i = 0; i < g.dots.length; i += 2) {
      const p = pr(g.dots[i] / 10, g.dots[i + 1] / 10);
      // a stroke of almost no length with a round cap is a dot (some browsers skip one of exactly no length)
      if (p.cos > LIMB) { d += `M${f1(p.x)},${f1(p.y)}h.01`; xy.push(p.x, p.y); cc.push(g.cc); }
    }
    if (d) countries.push({ cc: g.cc, d });
    const a = pr(g.lon, g.lat);
    if (a.cos > LIMB && d) pos.set(g.cc, { x: a.x, y: a.y }); else hidden.add(g.cc);
  }
  return { w, h, countries, pos, hidden, disc, rings: [], hits: { xy, cc } };
}

/** how far from a dot the pointer still means its country, as a share of the globe's radius: a little more than half
 *  the widest gap between two dots of the grid (about 2.4° × 1.6°) in the middle of the globe */
export const DOT_REACH = 0.032;
/**
 * Globe: the country whose dot is nearest to a point (map units), or null on open sea, outside the globe and on the
 * other views. Dots thin out towards the limb only in one direction, so the same reach works everywhere.
 */
export function nearestCountry(m: ViewModel, x: number, y: number, reach = DOT_REACH): string | null {
  if (!m.hits || !m.disc || Math.hypot(x - m.disc.cx, y - m.disc.cy) > m.disc.r) return null;
  const { xy, cc } = m.hits, max = m.disc.r * reach;
  let best = max * max, found: string | null = null;
  for (let i = 0; i < cc.length; i++) {
    const dx = xy[2 * i] - x; if (dx > max || dx < -max) continue;
    const dy = xy[2 * i + 1] - y, q = dx * dx + dy * dy;
    if (q <= best) { best = q; found = cc[i]; }
  }
  return found;
}

/**
 * Radar: azimuthal equidistant around `centre` – distance and bearing from the centre are true, so every great circle
 * through it is a straight line. Outlines are not clipped geometrically: points beyond the rim are pulled onto a circle
 * just outside it (the caller clips the drawing to the disc), and where an outline runs along that circle it follows
 * it, so no edge cuts across the disc.
 */
export function radarModel(geo: GeoCountry[], centre: LonLat, w: number, h: number, maxKm = RADAR_KM): ViewModel {
  const disc = discIn(w, h), k = disc.r / (maxKm / EARTH_KM);
  const p0 = centre[1] * RAD, s0 = Math.sin(p0), c0 = Math.cos(p0);
  // polar: distance in radians and screen bearing (0 = east, clockwise – y grows downwards)
  const polar = (lon: number, lat: number) => {
    const p = lat * RAD, dl = (lon - centre[0]) * RAD, cp = Math.cos(p), sp = Math.sin(p), cd = Math.cos(dl);
    const c = Math.acos(Math.max(-1, Math.min(1, s0 * sp + c0 * cp * cd)));
    return { c, a: Math.atan2(-(c0 * sp - s0 * cp * cd), cp * Math.sin(dl)) };
  };
  const rim = maxKm / EARTH_KM, out = rim * 1.08, STEP = 8 * RAD;
  const xy = (c: number, a: number) => `${f1(disc.cx + k * c * Math.cos(a))},${f1(disc.cy + k * c * Math.sin(a))}`;
  const countries: { cc: string; d: string }[] = [], pos = new Map<string, Pt>(), hidden = new Set<string>();
  for (const g of geo) {
    let d = '';
    for (const r of g.rings) {
      const pts: { c: number; a: number }[] = [];
      let seen = false;
      for (let i = 0; i < r.length; i += 2) { const q = polar(r[i] / 10, r[i + 1] / 10); if (q.c <= rim) seen = true; pts.push(q); }
      if (!seen) continue;
      let s = '';
      for (let i = 0; i < pts.length; i++) {
        const q = pts[i], far = q.c > out;
        if (far && i > 0 && pts[i - 1].c > out) {
          // both ends outside: walk along the outer circle the short way round
          let da = q.a - pts[i - 1].a;
          while (da > Math.PI) da -= 2 * Math.PI;
          while (da < -Math.PI) da += 2 * Math.PI;
          const n = Math.floor(Math.abs(da) / STEP);
          for (let j = 1; j <= n; j++) s += `L${xy(out, pts[i - 1].a + (da * j) / (n + 1))}`;
        }
        s += `${i ? 'L' : 'M'}${xy(far ? out : q.c, q.a)}`;
      }
      d += `${s}Z`;
    }
    if (d) countries.push({ cc: g.cc, d });
    const a = polar(g.lon, g.lat);
    if (a.c > rim || !d) hidden.add(g.cc);
    const c = Math.min(a.c, rim);
    pos.set(g.cc, { x: disc.cx + k * c * Math.cos(a.a), y: disc.cy + k * c * Math.sin(a.a) });
  }
  const rings: { km: number; r: number }[] = [];
  for (let km = RADAR_RING_KM; km <= maxKm; km += RADAR_RING_KM) rings.push({ km, r: (km / EARTH_KM) * k });
  return { w, h, countries, pos, hidden, disc, rings };
}

export type ArcStyle = 'flat' | 'globe' | 'radar';
/**
 * The line a live event travels from its country to the edge, as a quadratic curve: lifted upwards on the flat map,
 * lifted off the surface (away from the middle of the disc) on the globe, straight on the radar. `mx, my` is the
 * control point – the shield uses it for the side the shot arrives from.
 */
export function arcPath(style: ArcStyle, a: Pt, e: Pt, disc: Disc | null): { d: string; mx: number; my: number; len: number } {
  const dist = Math.hypot(e.x - a.x, e.y - a.y);
  let mx = (a.x + e.x) / 2, my = (a.y + e.y) / 2;
  if (style === 'flat' || !disc) my -= Math.min(120, dist * 0.32);
  else if (style === 'globe') {
    const lift = 1 + 0.75 * Math.min(1, dist / (2 * disc.r));
    mx = disc.cx + (mx - disc.cx) * lift;
    my = disc.cy + (my - disc.cy) * lift - dist * 0.06;
  }
  // length of the curve: mean of chord and control polygon is close enough for a quadratic Bézier
  const len = (dist + Math.hypot(mx - a.x, my - a.y) + Math.hypot(e.x - mx, e.y - my)) / 2;
  return { d: `M${f1(a.x)},${f1(a.y)} Q${f1(mx)},${f1(my)} ${f1(e.x)},${f1(e.y)}`, mx, my, len };
}
