// World map on the overview: layer choice and colour scale. Pure – tested in test/worldmap.test.ts.
import type { T } from './i18n/index.ts';

export const MAP_LAYERS = ['rejected', 'rate', 'waf', 'bans', 'all'] as const;
export type MapLayer = (typeof MAP_LAYERS)[number];

/** CSS colour of each layer – the same colours as the badges and the live events */
export const MAP_LAYER_COLOR: Record<MapLayer, string> = { rejected: 'var(--rej)', rate: 'var(--rate)', waf: 'var(--waf)', bans: 'var(--ban)', all: 'var(--accent)' };
/** text of a layer (tab) and what its numbers are called ("WAF hits"), in the person's language */
export const layerLabel = (t: T['t'], l: MapLayer) => t(`map.layer.${l}`);
export const layerUnit = (t: T['t'], l: MapLayer) => t(`map.unit.${l}`);
/** badge text of a live event: kinds made in lib/queries.ts ('Ban', 'Unban') are translated, 'WAF' and status codes stay */
export function eventKind(t: T['t'], kind: string): string {
  return kind === 'Ban' ? t('map.event.ban') : kind === 'Unban' ? t('map.event.unban') : kind;
}

/** unknown or missing values fall back to the default layer – the value comes from the URL */
export function parseMapLayer(v: string | undefined): MapLayer {
  return (MAP_LAYERS as readonly string[]).includes(v ?? '') ? (v as MapLayer) : 'rejected';
}

export interface CountryTraffic { cc: string; total: number; rejected: number; rate: number; waf: number; bans: number; allowed: boolean }

export function layerValue(x: CountryTraffic, layer: MapLayer): number {
  switch (layer) {
    case 'rejected': return x.rejected;
    case 'rate': return x.rate;
    case 'waf': return x.waf;
    case 'bans': return x.bans;
    default: return x.total;
  }
}

/** allowed countries are drawn blue with an outline on the traffic layers; WAF hits and bans matter wherever they come from */
export function showsAllowed(layer: MapLayer): boolean {
  return layer === 'rejected' || layer === 'rate' || layer === 'all';
}

/** where the live lines end: the allowed country with the most requests (the edge serves them); null = no lines */
export function edgeCountry(rows: CountryTraffic[]): string | null {
  const a = rows.filter((x) => x.allowed && isCountryCode(x.cc)).sort((x, y) => y.total - x.total || x.cc.localeCompare(y.cc));
  return a.length ? a[0].cc : null;
}

/**
 * Opacity 0.22–1 on a log scale, so one heavy source does not wash out every other country; 0 = no colour.
 * Allowed countries are drawn separately (blue with an outline) and do not set the maximum for "rejected" and "all".
 */
export function shade(value: number, max: number): number {
  if (!(value > 0) || !(max > 0)) return 0;
  const t = Math.log1p(Math.min(value, max)) / Math.log1p(max);
  return Math.round((0.22 + 0.78 * t) * 100) / 100;
}

/** grey step 1–5 of the flat map (design v7 template, log scale like `shade`); 0 for no value */
export function rampStep(value: number, max: number): number {
  if (!(value > 0) || !(max > 0)) return 0;
  return Math.min(5, 1 + Math.floor((Math.log1p(Math.min(value, max)) / Math.log1p(max)) * 4.999));
}

/**
 * Where the edge stands – the live lines run from the source to this country. Set in Settings › System › Monitor; else
 * the only country of an allow-mode country filter; else the allowed country with the most requests (in block mode
 * that can be a foreign country, hence the setting).
 */
export function homeCountry(rows: CountryTraffic[], setting: string | null, policy: { mode: string; countries: string[] } | null): string | null {
  if (setting && isCountryCode(setting)) return setting;
  if (policy?.mode === 'allow' && policy.countries.length === 1 && isCountryCode(policy.countries[0])) return policy.countries[0];
  return edgeCountry(rows);
}

/** ISO 3166-1 alpha-2 only – LAN, VPN and unknown never reach the map */
export function isCountryCode(cc: string | null | undefined): cc is string {
  return !!cc && /^[A-Z]{2}$/.test(cc);
}

/**
 * The countries for the "Top sources" list: every country with a value on this layer. Countries that pass the country
 * filter count too – in block mode (and without a filter) that is nearly every country, and their rejected requests
 * come from bans and block lists, so leaving them out emptied the list.
 */
export function topSources(rows: CountryTraffic[], layer: MapLayer, limit = 5): CountryTraffic[] {
  return rows
    .filter((x) => layerValue(x, layer) > 0)
    .sort((a, b) => layerValue(b, layer) - layerValue(a, layer) || a.cc.localeCompare(b.cc))
    .slice(0, limit);
}

// ── Live pulse ──────────────────────────────────────────────
export interface PulseEvent { key: string; cc: string | null; tone: string }
export type PulseTone = 'rej' | 'rate' | 'waf' | 'ban';
const PULSE_TONES: readonly string[] = ['rej', 'rate', 'waf', 'ban'];

/** rejected, rate-limited, WAF and ban events pulse, each in its own colour – that is what "Live events" lists as unusual */
export function pulseTone(tone: string): PulseTone | null {
  return PULSE_TONES.includes(tone) ? (tone as PulseTone) : null;
}

/**
 * Events that should pulse now: not seen before, from a country on the map. Marks every event as seen –
 * on the first call (page load) nothing pulses, so old events do not light up the map at once.
 * The set is trimmed so it cannot grow without bound during a long session.
 */
export function takeNewPulses(seen: Set<string>, events: PulseEvent[], hasCountry: (cc: string) => boolean, first: boolean, keep = 200): { key: string; cc: string; tone: PulseTone }[] {
  const out: { key: string; cc: string; tone: PulseTone }[] = [];
  for (const e of events) {
    if (seen.has(e.key)) continue;
    seen.add(e.key);
    const tone = pulseTone(e.tone);
    if (!first && tone && isCountryCode(e.cc) && hasCountry(e.cc)) out.push({ key: e.key, cc: e.cc, tone });
  }
  if (seen.size > keep) for (const k of [...seen].slice(0, seen.size - keep)) seen.delete(k);
  return out;
}

/**
 * The order a batch of new events is played in: oldest first, so the map tells the story as it happened and the
 * origin tag ends on the latest kind (a ban after the requests that caused it). At most `max` play; when a burst
 * brings more, the oldest plain events are dropped – bans are always kept, they are rare and the point of the burst.
 */
export function playOrder<T extends { key: string; tone: PulseTone }>(fresh: T[], tsOf: (key: string) => number | undefined, max = 12): T[] {
  // the events list is newest first: same or unknown time → the later index is the older event
  const sorted = fresh.map((p, i) => ({ p, i, ts: tsOf(p.key) ?? 0 }))
    .sort((a, b) => a.ts - b.ts || b.i - a.i)
    .map((x) => x.p);
  if (sorted.length <= max) return sorted;
  const bans = sorted.filter((p) => p.tone === 'ban').slice(-max);
  let room = max - bans.length;
  const keep = new Set(bans.map((p) => p.key));
  for (let i = sorted.length - 1; i >= 0 && room > 0; i--) if (!keep.has(sorted[i].key)) { keep.add(sorted[i].key); room--; }
  return sorted.filter((p) => keep.has(p.key));
}

// ── Origin tags: where live events come from right now ──────
/** a label pinned to a country while events from it keep arriving: latest kind, how many in a row */
export interface OriginTag { cc: string; tone: PulseTone; kind: string; count: number; at: number }
export const TAG_MS = 6000;   // a tag stays this long after the last event from its country
export const MAX_TAGS = 4;    // more at once would cover the map

/** adds new events to the tags (same country → count up, latest kind wins), drops old ones, keeps the newest MAX_TAGS */
export function mergeTags(tags: OriginTag[], fresh: { cc: string; tone: PulseTone; kind: string }[], now: number): OriginTag[] {
  const by = new Map(tags.filter((t) => now - t.at < TAG_MS).map((t) => [t.cc, { ...t }]));
  for (const e of fresh) {
    const t = by.get(e.cc);
    if (t) { t.count += 1; t.tone = e.tone; t.kind = e.kind; t.at = now; by.delete(e.cc); by.set(e.cc, t); }
    else by.set(e.cc, { cc: e.cc, tone: e.tone, kind: e.kind, count: 1, at: now });
  }
  return [...by.values()].slice(-MAX_TAGS);
}

/** top sources for the current layer as small fixed labels */
export function hotspots(rows: CountryTraffic[], layer: MapLayer, limit = 3): { cc: string; value: number }[] {
  return topSources(rows, layer, limit).filter((x) => isCountryCode(x.cc)).map((x) => ({ cc: x.cc, value: layerValue(x, layer) })).filter((x) => x.value > 0);
}

export interface Rect { left: number; top: number; right: number; bottom: number }
const GAP = 14; // distance between the country point and the tag
/** how far a tag may move sideways from its country: about its own width (a tag far off names the wrong place) */
const reach = (w: number) => Math.max(w, 160);

/** screen box of a hotspot label (.map-hot: centred on the country, 22 px high; width from its text) */
export function hotspotRect(x: number, y: number, text: string): Rect {
  const w = 3 + 16 + 5 + 17 + 5 + text.length * 7.5 + 7;
  return { left: x - w / 2 - 2, top: y - 13, right: x + w / 2 + 2, bottom: y + 13 };
}

/**
 * Screen positions for origin tags: above the country point by default; below it when there is no room above; one more
 * row up or down when both are taken; pushed sideways off the floating panels (figures, live events, layer bar) and the
 * hotspot labels, but never further than about the tag's width from its country, and kept inside the map. Later tags
 * step aside for earlier ones. When nothing near is free the tag stays at its country (overlapped rather than far off).
 * Pure – tested in test/worldmap.test.ts.
 */
export function placeTags(items: { cc: string; x: number; y: number; w: number; h: number }[], box: { w: number; h: number }, obstacles: Rect[]): { cc: string; x: number; y: number; below: boolean; rect: Rect }[] {
  const out: { cc: string; x: number; y: number; below: boolean; rect: Rect }[] = [];
  const hit = (r: Rect) => obstacles.some((o) => r.left < o.right && r.right > o.left && r.top < o.bottom && r.bottom > o.top)
    || out.some((p) => r.left < p.rect.right + 4 && r.right + 4 > p.rect.left && r.top < p.rect.bottom + 4 && r.bottom + 4 > p.rect.top);
  const rectAt = (x: number, top: number, w: number, h: number): Rect => ({ left: x - w / 2, top, right: x + w / 2, bottom: top + h });
  for (const it of items) {
    const clampX = (x: number) => Math.max(it.w / 2 + 4, Math.min(box.w - it.w / 2 - 4, x));
    const step = GAP + it.h;
    const fits = (t: number) => t >= 4 && t + it.h <= box.h - 4;
    // above, below, then one row further up and down
    const tops = [it.y - GAP - it.h, it.y + GAP, it.y - GAP - it.h - step, it.y + GAP + step].filter(fits);
    const xs = [clampX(it.x)];
    for (const o of obstacles) xs.push(clampX(o.left - it.w / 2 - 6), clampX(o.right + it.w / 2 + 6));
    for (const p of out) xs.push(clampX(p.rect.left - it.w / 2 - 6), clampX(p.rect.right + it.w / 2 + 6));
    const near = [...new Set(xs)].filter((x) => Math.abs(x - it.x) <= reach(it.w)).sort((a, b) => Math.abs(a - it.x) - Math.abs(b - it.x));
    let best: { x: number; top: number } | null = null;
    for (const top of tops) {
      for (const x of near) {
        if (!hit(rectAt(x, top, it.w, it.h))) { best = { x, top }; break; }
      }
      if (best) break;
    }
    // nowhere free nearby: keep it at its country (better overlapped than pointing at the wrong place)
    const b = best ?? { x: clampX(it.x), top: tops[0] ?? Math.max(4, Math.min(box.h - it.h - 4, it.y - GAP - it.h)) };
    const below = b.top > it.y;
    out.push({ cc: it.cc, x: b.x, y: below ? b.top : b.top + it.h, below, rect: rectAt(b.x, b.top, it.w, it.h) });
  }
  return out;
}
