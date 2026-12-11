'use client';
// World map of the overview: drag to move, double-click or +/− to zoom, hover for numbers, click a country for details.
// The outlines (lib/world-map.json, ~115 KB) are bundled into this client component, so they are loaded once and cached –
// the 5-second auto refresh only sends the small per-country numbers.
// Each new live event is animated in the colour of its kind (rejected, rate limit, WAF, ban – the badge colours), in the
// style the user chose (Settings → Appearance): shield (default), pulse, comet, flow, heat, radar, swarm, ripple, flare,
// beam or off. Several new events start one after another; events from the edge's own country make the edge point ring.
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import world from '@/lib/world-map.json';
import { useT } from '@/lib/i18n/client';
import {
  layerValue, rampStep, placeTags, MAP_LAYER_COLOR, layerLabel, layerUnit, eventKind, MAP_LAYERS, mergeTags, shade, playOrder, showsAllowed, TAG_MS, takeNewPulses,
  type CountryTraffic, type MapLayer, type OriginTag, type PulseTone, type Rect,
} from '@/lib/worldmap';
import { ANIMS, DEFAULT_APPEARANCE, MAP_VIEWS, isMapView, type Anim, type MapView } from '@/lib/appearance';
import { arcPath, clampCentre, followCentre, globeHome, globeModel, nearestCountry, radarModel, type GeoCountry, type LonLat, type ViewModel } from '@/lib/mapview';
import { flagEmoji } from '@/lib/country';
import { Seg } from '@/components/Seg';
import { useMapLayer } from '@/components/MapLayer';
import { StepUpDialog, send } from '@/components/StepUp';

// ANCHOR: the countries the map knows, with their names; where a country sits depends on the view (model.pos)
const ANCHOR = new Map<string, { x: number; y: number; name: string; de: string }>();
for (const c of world.countries) if (!ANCHOR.has(c.cc)) ANCHOR.set(c.cc, { x: c.x, y: c.y, name: c.name, de: c.de ?? c.name });
/** the flat map: ready-made outlines (lib/world-map.json) */
const FLAT: ViewModel = {
  w: world.width, h: world.height, countries: world.countries.map((c) => ({ cc: c.cc, d: c.d })),
  pos: new Map([...ANCHOR].map(([cc, a]) => [cc, { x: a.x, y: a.y }])), hidden: new Set(), disc: null, rings: [],
};
/** box of the round views (globe, radar): wide next to the panels, square on a phone so the disc fills the width */
const ROUND = { w: world.width, h: world.height }, ROUND_PHONE = { w: world.height, h: world.height };
const FOLLOW_MS = 700;      // the globe turns to a source behind it in this time
const FOLLOW_HOME = 12000;  // and back to the edge after this long without another one
const HAND_HOME = 45000;    // turned by hand: it stays that long, then goes back to the edge and follows events again
const LIVE_MS = 3200;   // an animation is removed after this (they take 1.4–2.8 s)
const BOUNCE_AT = 1000; // the line or comet reaches the edge after about this long
const STAGGER = 320;    // several new events start one after another, not all at once
const SWEEP_MS = 4000;  // one turn of the radar
const SHIELD_R = 13;    // radius of the shield around the edge (map units at zoom 1)
const FLOW_IDLE = 20000; // a flow line fades out after this long without a new event
/** the user's choice (Settings → Appearance), set on <html> by the layout and the appearance menu */
function currentAnim(): Anim {
  const v = typeof document === 'undefined' ? null : document.documentElement.dataset.anim;
  return (ANIMS as readonly string[]).includes(v ?? '') ? (v as Anim) : DEFAULT_APPEARANCE.anim;
}
/** shield: where an event from a curve's control point (mx, my) hits the shield, and the sparks flying off from there */
function shieldHit(edge: { x: number; y: number }, mx: number, my: number, r: number) {
  const ang = Math.atan2(my - edge.y, mx - edge.x), R = SHIELD_R / r;
  const at = (a: number) => `${(edge.x + R * Math.cos(a)).toFixed(1)},${(edge.y + R * Math.sin(a)).toFixed(1)}`;
  const sparks = Array.from({ length: 5 }, (_, i) => {
    const a = ang + (i - 2) * 0.38 + (Math.random() - 0.5) * 0.25, dist = (6 + Math.random() * 8) / r;
    return { dx: +(Math.cos(a) * dist).toFixed(2), dy: +(Math.sin(a) * dist).toFixed(2) };
  });
  return { arc: `M${at(ang - 0.9)} A${R.toFixed(1)},${R.toFixed(1)} 0 0 1 ${at(ang + 0.9)}`, hx: +(edge.x + R * Math.cos(ang)).toFixed(1), hy: +(edge.y + R * Math.sin(ang)).toFixed(1), sparks };
}
/** angle (degrees, 0 = east, clockwise on screen like CSS rotate) from the edge to a point */
const bearing = (edge: { x: number; y: number }, x: number, y: number) => ((Math.atan2(y - edge.y, x - edge.x) * 180) / Math.PI + 360) % 360;
const MAX_K = 8;

export interface MapEvent { key: string; cc: string | null; tone: string; kind: string; ip: string; msg: string; ts: number }
interface Live {
  key: string; cc: string; tone: PulseTone; x: number; y: number; d: string | null; line: string | null; anim: Anim;
  /** shield: where it hits and the stop on the curve (0–1) */
  hit?: ReturnType<typeof shieldHit> & { stop: number };
  /** radar: ms until the sweep passes the country */
  delay?: number;
}
interface Flow { cc: string; d: string; tone: PulseTone; n: number; at: number }
interface Tf { k: number; x: number; y: number }

const KINDS: PulseTone[] = ['rej', 'rate', 'waf', 'ban'];
/** styles whose events end with the edge point ringing */
const BOUNCES: readonly Anim[] = ['pulse', 'comet', 'beam', 'swarm', 'flow'];
/** styles that draw rings over the source country */
const RINGS: readonly Anim[] = ['shield', 'pulse', 'comet', 'flow', 'swarm', 'ripple', 'flare'];

function clamp(k: number, x: number, y: number, W: number, H: number): Tf {
  k = Math.max(1, Math.min(MAX_K, k));
  return { k, x: Math.min(0, Math.max(W * (1 - k), x)), y: Math.min(0, Math.max(H * (1 - k), y)) };
}
const reducedMotion = () => typeof window !== 'undefined' && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
// SVG motion starts on the document clock – started by hand so a comet added later still flies from its country
const startMotion = (el: SVGAnimateMotionElement | null) => { try { el?.beginElement(); } catch { /* not supported */ } };

/** blockMode: the country filter blocks a few countries and lets every other one pass – "allowed" then says nothing, so
 *  those countries are shaded by their values like the rest instead of being drawn as allowed */
/** geo: the country filter from Settings › Countries – the countries it blocks are drawn in red (Artur 03.11.): in block
 *  mode the listed ones, in allow mode every country that is not on the list */
/** view: the person's map view (Settings → Appearance, also switched in the gear next to the map title): flat, globe or radar */
/** aside: the live events list, shown to the right of the map inside the same card (under it on narrow screens) */
/** canBlock: the person may change the country filter – the country card then offers to block the country or let it
 *  through again (with the password, like Settings › Countries; the server checks the permission itself) */
export function WorldMap({ data, rangeKey, events, edgeCc, blockMode = false, geo = null, view: firstView = 'flat', canBlock = false, aside = null }: { data: CountryTraffic[]; rangeKey: string; events: MapEvent[]; edgeCc: string | null; blockMode?: boolean; geo?: { mode: 'allow' | 'block'; countries: string[] } | null; view?: MapView; canBlock?: boolean; aside?: ReactNode }) {
  const { t: tt, f, locale } = useT();
  const router = useRouter();
  // the layer is switched in the browser (no server round trip) – components/MapLayer.tsx
  const [layer, setLayer] = useMapLayer();
  const n = f.n;
  // country name in the person's language (world-map.json has `name` and `de`)
  const nameOf = (cc: string) => { const a = ANCHOR.get(cc); return a ? (locale === 'de' ? a.de : a.name) : cc; };
  const by = new Map(data.map((x) => [x.cc, x]));
  const geoSet = new Set(geo?.countries ?? []);
  const isBlocked = (cc: string) => !!geo && /^[A-Z]{2}$/.test(cc) && (geo.mode === 'block' ? geoSet.has(cc) : !geoSet.has(cc));
  const anyBlocked = !!geo && (geo.mode === 'block' ? geoSet.size > 0 : true);
  const allowedShown = showsAllowed(layer) && !blockMode;
  const max = Math.max(0, ...data.filter((x) => !allowedShown || !x.allowed).map((x) => layerValue(x, layer)));
  const tone = MAP_LAYER_COLOR[layer];

  const wrap = useRef<HTMLDivElement>(null);
  const [size, setSize] = useState({ w: FLAT.w, h: FLAT.h });
  // ── view: flat, globe or radar ──
  const [view, setView] = useState<MapView>(firstView);
  useEffect(() => {
    // the appearance menu and the settings page set data-map on <html>
    const read = () => { const v = document.documentElement.dataset.map; if (isMapView(v)) setView(v); };
    const mo = new MutationObserver(read);
    mo.observe(document.documentElement, { attributes: true, attributeFilter: ['data-map'] });
    return () => mo.disconnect();
  }, []);
  const [saveError, setSaveError] = useState(false);
  const pickView = (v: MapView) => {
    setView(v); setSaveError(false);
    document.documentElement.dataset.map = v;
    window.dispatchEvent(new CustomEvent('cordon-map-view', { detail: v }));
    fetch('/api/me/appearance', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ map: v }) })
      .then((r) => { if (!r.ok) setSaveError(true); }).catch(() => setSaveError(true));
  };
  // longitude/latitude of the countries (about 130 KB) is only loaded for the views that need it
  const [lonLat, setLonLat] = useState<GeoCountry[] | null>(null);
  useEffect(() => {
    if (view === 'flat' || lonLat) return;
    let gone = false;
    import('@/lib/world-geo.json').then((m) => { if (!gone) setLonLat((m.default as { countries: GeoCountry[] }).countries); }).catch(() => { /* stays on the flat map */ });
    return () => { gone = true; };
  }, [view, lonLat]);
  const shown: MapView = lonLat ? view : 'flat';
  const edgeLL = useMemo<LonLat | null>(() => { const g = edgeCc ? lonLat?.find((c) => c.cc === edgeCc) : undefined; return g ? [g.lon, g.lat] : null; }, [lonLat, edgeCc]);
  // globe: where it is turned to (null = resting on the edge)
  const [centre, setCentre] = useState<LonLat | null>(null);
  const home = useMemo(() => globeHome(edgeLL), [edgeLL]);
  const phone = size.w < 640;
  const model = useMemo<ViewModel>(() => {
    const box = phone ? ROUND_PHONE : ROUND;
    if (shown === 'globe' && lonLat) return globeModel(lonLat, centre ?? home, box.w, box.h);
    if (shown === 'radar' && lonLat) return radarModel(lonLat, edgeLL ?? [0, 30], box.w, box.h);
    return FLAT;
  }, [shown, lonLat, centre, home, edgeLL, phone]);
  const W = model.w, H = model.h;
  const modelRef = useRef(model); modelRef.current = model;
  const shownRef = useRef(shown); shownRef.current = shown;
  const edge = edgeCc ? model.pos.get(edgeCc) ?? null : null;
  const dots = shown === 'globe';
  // turning the globe: by hand (stays there until "whole world"), or by itself to a source behind it
  const centreRef = useRef<LonLat>(home); centreRef.current = centre ?? home;
  const byHand = useRef(false);
  const turn = useRef<number | null>(null);
  const homeTimer = useRef<number | null>(null);
  const turnTo = useCallback((to: LonLat | null, ms = FOLLOW_MS) => {
    if (turn.current) cancelAnimationFrame(turn.current);
    const from = centreRef.current, target = to ?? globeHome(edgeLL);
    if (reducedMotion() || ms <= 0) { setCentre(to); return; }
    let dl = target[0] - from[0];
    if (dl > 180) dl -= 360; else if (dl < -180) dl += 360;
    const t0 = performance.now();
    const step = (now: number) => {
      const t = Math.min(1, (now - t0) / ms), e = t < 0.5 ? 2 * t * t : 1 - Math.pow(-2 * t + 2, 2) / 2;
      if (t >= 1) { turn.current = null; setCentre(to); return; }
      setCentre(clampCentre([from[0] + dl * e, from[1] + (target[1] - from[1]) * e]));
      turn.current = requestAnimationFrame(step);
    };
    turn.current = requestAnimationFrame(step);
  }, [edgeLL]);
  useEffect(() => () => { if (turn.current) cancelAnimationFrame(turn.current); if (homeTimer.current) clearTimeout(homeTimer.current); }, []);
  const lonLatRef = useRef(lonLat); lonLatRef.current = lonLat;
  const selRef = useRef<string | null>(null);
  /** the person turned the globe: it stays, and goes back to following events after a while (not while a country is open) */
  const hold = useCallback(() => {
    byHand.current = true;
    if (homeTimer.current) clearTimeout(homeTimer.current);
    const back = () => {
      if (selRef.current || drag.current) { homeTimer.current = window.setTimeout(back, HAND_HOME); return; }
      byHand.current = false; turnTo(null, 900);
    };
    homeTimer.current = window.setTimeout(back, HAND_HOME);
  }, [turnTo]);
  useLayoutEffect(() => {
    const el = wrap.current; if (!el) return;
    const ro = new ResizeObserver(() => setSize({ w: el.clientWidth, h: el.clientHeight }));
    ro.observe(el);
    return () => ro.disconnect();
  }, []);
  const unit = size.w / W;
  // the zoom buttons float over the map – tags keep clear of them
  const [obstacles, setObstacles] = useState<Rect[]>([]);
  useLayoutEffect(() => {
    const el = wrap.current; if (!el) return;
    const measure = () => {
      const box = el.getBoundingClientRect();
      const rects: Rect[] = [];
      el.querySelectorAll('.ov-zoom').forEach((o) => {
        const r = o.getBoundingClientRect();
        rects.push({ left: r.left - box.left - 6, top: r.top - box.top - 6, right: r.right - box.left + 6, bottom: r.bottom - box.top + 6 });
      });
      setObstacles((cur) => JSON.stringify(cur) === JSON.stringify(rects) ? cur : rects);
    };
    measure();
    const ro = new ResizeObserver(measure);
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  const [tf, setTf] = useState<Tf>({ k: 1, x: 0, y: 0 });
  // another view or box: back to the whole picture
  useEffect(() => { setTf({ k: 1, x: 0, y: 0 }); setSel(null); setHover(null); }, [shown, W, H]);
  const [fly, setFly] = useState(false);
  const [hover, setHover] = useState<{ cc: string; px: number; py: number } | null>(null);
  const [sel, setSel] = useState<string | null>(null);
  // country filter from the country card: the dialog that is open, and the country a change was just saved for
  const [ask, setAsk] = useState<{ cc: string; block: boolean } | null>(null);
  const [saved, setSaved] = useState<string | null>(null);
  useEffect(() => { setSaved(null); }, [sel]);
  const [bubbles, setBubbles] = useState(false);
  useEffect(() => { try { setBubbles((localStorage.getItem('cordon-map-style') ?? localStorage.getItem('edge-map-style')) === 'bubbles'); /* edge-…: before Cordon 1.0 */ } catch { /* storage blocked */ } }, []);
  const pickStyle = (b: boolean) => { setBubbles(b); try { localStorage.setItem('cordon-map-style', b ? 'bubbles' : 'areas'); } catch { /* storage blocked */ } };
  // the gear next to the map title: view (flat, globe, radar) and style (areas, bubbles); closes on Escape and a click outside
  const [gear, setGear] = useState(false);
  const gearBox = useRef<HTMLDivElement>(null);
  const gearBtn = useRef<HTMLButtonElement>(null);
  useEffect(() => {
    if (!gear) return;
    const close = (e: MouseEvent | KeyboardEvent) => {
      if (e instanceof KeyboardEvent) { if (e.key === 'Escape') { setGear(false); gearBtn.current?.focus(); } return; }
      if (!gearBox.current?.contains(e.target as Node)) setGear(false);
    };
    document.addEventListener('mousedown', close);
    document.addEventListener('keydown', close);
    return () => { document.removeEventListener('mousedown', close); document.removeEventListener('keydown', close); };
  }, [gear]);

  // ── live: lines, pulses, bounces ──
  const seen = useRef<Set<string> | null>(null);
  const [live, setLive] = useState<Live[]>([]);
  const [bounces, setBounces] = useState<{ key: string; tone: PulseTone }[]>([]);
  // origin tags: a label at each country events are coming from right now (flag, name, latest kind, how many)
  const [tags, setTags] = useState<OriginTag[]>([]);
  const kindOf = useRef(new Map<string, string>());
  kindOf.current = new Map(events.map((e) => [e.key, e.kind]));
  const tsOf = useRef(new Map<string, number>());
  tsOf.current = new Map(events.map((e) => [e.key, e.ts]));
  // a row of the live events list under the pointer: its country is outlined and linked to the edge
  const [focus, setFocus] = useState<string | null>(null);
  const timers = useRef<number[]>([]);
  useEffect(() => () => { timers.current.forEach(clearTimeout); }, []);
  // flow lines (one per country, thicker with more events) and heat (per country, cools down) outlive single events
  const [flows, setFlows] = useState<Flow[]>([]);
  const [heat, setHeat] = useState<Map<string, { v: number; tone: PulseTone }>>(() => new Map());
  const zoomR = useRef(1);
  // the chosen style, for what stays on screen (radar sweep); single events read it when they start
  const [anim, setAnim] = useState<Anim>(DEFAULT_APPEARANCE.anim);
  const [sweepAt, setSweepAt] = useState<number | null>(null);
  useEffect(() => {
    const read = () => setAnim(currentAnim());
    read();
    // the sweep runs on the wall clock (angle = time mod one turn), so an event's wait can be worked out without a timer
    setSweepAt(-(Date.now() % SWEEP_MS));
    const mo = new MutationObserver(read);
    mo.observe(document.documentElement, { attributes: true, attributeFilter: ['data-anim'] });
    return () => mo.disconnect();
  }, []);
  const cooling = flows.length > 0 || heat.size > 0;
  useEffect(() => {
    if (!cooling) return;
    let last = Date.now();
    const id = window.setInterval(() => {
      const now = Date.now(), dt = now - last; last = now;
      setFlows((fl) => fl.filter((x) => now - x.at < FLOW_IDLE).map((x) => (now - x.at > 3000 ? { ...x, n: Math.max(1, x.n - 0.3) } : x)));
      setHeat((h) => {
        const next = new Map<string, { v: number; tone: PulseTone }>();
        for (const [cc, x] of h) { const v = x.v * Math.pow(0.5, dt / 6000); if (v >= 0.03) next.set(cc, { ...x, v }); }
        return next;
      });
    }, 500);
    return () => clearInterval(id);
  }, [cooling]);
  const sig = events.map((e) => e.key).join(',');
  // plays one batch of new events, staggered; the animation style is read at that moment
  const play = useCallback((fresh: { key: string; cc: string; tone: PulseTone }[]) => {
    const anim = currentAnim();
    if (!fresh.length) return;
    if (anim === 'off') { setTags((t) => mergeTags(t, fresh.map((p) => ({ cc: p.cc, tone: p.tone, kind: kindOf.current.get(p.key) ?? p.tone })), Date.now())); return; }
    // globe: a source behind it is turned into view first (unless the person turned the globe by hand)
    let wait = 0;
    if (shownRef.current === 'globe' && !byHand.current) {
      const back = [...fresh].reverse().find((p) => modelRef.current.hidden.has(p.cc));
      const g = back ? lonLatRef.current?.find((c) => c.cc === back.cc) : undefined;
      if (g) {
        turnTo(followCentre(edgeLL, [g.lon, g.lat]));
        wait = reducedMotion() ? 50 : FOLLOW_MS + 60;
        if (homeTimer.current) clearTimeout(homeTimer.current);
        homeTimer.current = window.setTimeout(() => { if (!byHand.current) turnTo(null, 900); }, FOLLOW_HOME);
      }
    }
    playOrder(fresh, (k) => tsOf.current.get(k)).forEach((p, i) => {
      timers.current.push(window.setTimeout(() => {
        // where things are right now – the view may have changed or the globe turned since the events arrived
        const m = modelRef.current, style = shownRef.current;
        const a = m.hidden.has(p.cc) && style === 'globe' ? undefined : m.pos.get(p.cc);
        const edge = edgeCc ? m.pos.get(edgeCc) ?? null : null;
        if (!a) return;
        let d: string | null = null, line: string | null = null, hit: Live['hit'], delay: number | undefined;
        if (edge && p.cc !== edgeCc) {
          const arc = arcPath(style, a, edge, m.disc);
          d = arc.d;
          line = `M${a.x.toFixed(1)},${a.y.toFixed(1)} L${edge.x.toFixed(1)},${edge.y.toFixed(1)}`;
          if (anim === 'shield') {
            const h = shieldHit(edge, arc.mx, arc.my, zoomR.current);
            hit = { ...h, stop: Math.max(0.5, Math.min(0.97, 1 - SHIELD_R / zoomR.current / Math.max(1, arc.len))) };
          }
          if (anim === 'flow') {
            const dd = d;
            setFlows((fl) => {
              const cur = fl.find((x) => x.cc === p.cc);
              const one: Flow = { cc: p.cc, d: dd, tone: p.tone, n: Math.min(12, (cur?.n ?? 0) + 1), at: Date.now() };
              return [...fl.filter((x) => x.cc !== p.cc), one].slice(-30);
            });
          }
        }
        if (anim === 'heat') {
          setHeat((h) => { const next = new Map(h); next.set(p.cc, { v: Math.min(1, (h.get(p.cc)?.v ?? 0) + 0.18), tone: p.tone }); return next; });
        }
        if (anim === 'radar' && edge) {
          const now = Date.now() % SWEEP_MS, cur = (now / SWEEP_MS) * 360;
          delay = Math.round((((bearing(edge, a.x, a.y) - cur + 360) % 360) / 360) * SWEEP_MS);
        }
        const item: Live = { key: p.key, cc: p.cc, tone: p.tone, x: a.x, y: a.y, d, line, anim, hit, delay };
        setTags((t) => mergeTags(t, [{ cc: p.cc, tone: p.tone, kind: kindOf.current.get(p.key) ?? p.tone }], Date.now()));
        timers.current.push(window.setTimeout(() => setTags((t) => mergeTags(t, [], Date.now())), TAG_MS + 50));
        setLive((cur) => [...cur.filter((x) => x.key !== p.key), item].slice(-24));
        // the edge answers: after the line arrives, or at once when the event comes from the edge's own country
        // (not for the styles without a line, and not for the shield – it answers itself)
        if (edge && BOUNCES.includes(anim)) {
          timers.current.push(window.setTimeout(() => setBounces((b) => [...b, { key: p.key, tone: p.tone }].slice(-12)), d ? BOUNCE_AT : 150));
        }
        timers.current.push(window.setTimeout(() => {
          setLive((cur) => cur.filter((x) => x.key !== p.key));
          setBounces((cur) => cur.filter((x) => x.key !== p.key));
        }, LIVE_MS + (delay ?? 0)));
      }, wait + i * STAGGER));
    });
  }, [edgeCc, edgeLL, turnTo]);
  useEffect(() => {
    const first = seen.current === null;
    if (first) seen.current = new Set();
    play(takeNewPulses(seen.current!, events, (cc) => ANCHOR.has(cc), first));
  }, [sig]); // only the event keys matter – the array itself is new on every refresh
  // preview when the animation is changed in the appearance menu or the settings
  useEffect(() => {
    const demo = () => {
      const t = Date.now();
      play(([['US', 'rej'], ['BR', 'waf'], ['CN', 'ban'], [edgeCc ?? 'DE', 'rate']] as const)
        .filter(([cc]) => ANCHOR.has(cc)).map(([cc, tone], i) => ({ key: `demo${t}-${i}`, cc, tone })));
    };
    window.addEventListener('cordon-anim-preview', demo);
    return () => window.removeEventListener('cordon-anim-preview', demo);
  }, [play, edgeCc]);

  // the live events list (outside this component) marks its rows with data-ev-cc
  useEffect(() => {
    const row = (t: EventTarget | null) => (t instanceof Element ? t.closest<HTMLElement>('[data-ev-cc]') : null);
    const over = (e: PointerEvent) => { const r = row(e.target); setFocus(r ? r.dataset.evCc ?? null : null); };
    const focusIn = (e: FocusEvent) => { const r = row(e.target); setFocus(r ? r.dataset.evCc ?? null : null); };
    document.addEventListener('pointerover', over);
    document.addEventListener('focusin', focusIn);
    return () => { document.removeEventListener('pointerover', over); document.removeEventListener('focusin', focusIn); };
  }, []);

  // ── pan and zoom ──
  const drag = useRef<{ x: number; y: number; tx: number; ty: number; moved: boolean; cc: string | null; c0: LonLat } | null>(null);
  const zoomAt = useCallback((f: number, sx: number, sy: number) => {
    setFly(true);
    setTf((t) => { const k = Math.max(1, Math.min(MAX_K, t.k * f)); return clamp(k, sx - (sx - t.x) * (k / t.k), sy - (sy - t.y) * (k / t.k), W, H); });
  }, [W, H]);
  const flyTo = (cc: string) => {
    if (shown === 'globe') {
      // the globe turns to the country instead of sliding
      const g = lonLat?.find((c) => c.cc === cc);
      if (g) { hold(); turnTo(clampCentre([g.lon, g.lat])); }
      return;
    }
    const a = model.pos.get(cc); if (!a) return;
    const big = ['RU', 'US', 'CA', 'CN', 'BR', 'AU'].includes(cc);
    setFly(true);
    setTf((t) => { const k = Math.max(t.k, big ? 1.8 : 2.8); return clamp(k, W / 2 - a.x * k, H / 2 - a.y * k, W, H); });
  };
  const pick = (cc: string | null) => {
    setHover(null);
    if (!cc || cc === sel) { setSel(null); return; }
    setSel(cc);
    flyTo(cc);
  };
  // the country under the pointer: the outline it is on; on the globe, where countries are dots with gaps between them,
  // else the country of the nearest dot
  const ccOf = (e: React.PointerEvent<HTMLDivElement>) => {
    const t = e.target;
    if (!(t instanceof Element)) return null;
    const cc = t.getAttribute('data-cc');
    if (cc || shown !== 'globe' || !t.closest('svg.worldmap')) return cc;
    const r = e.currentTarget.getBoundingClientRect();
    return nearestCountry(model, ((e.clientX - r.left) / unit - tf.x) / tf.k, ((e.clientY - r.top) / unit - tf.y) / tf.k);
  };
  const onDown = (e: React.PointerEvent<HTMLDivElement>) => {
    if (e.button !== 0 || (e.target instanceof Element && e.target.closest('button, a, .map-pop'))) return;
    drag.current = { x: e.clientX, y: e.clientY, tx: tf.x, ty: tf.y, moved: false, cc: ccOf(e), c0: centreRef.current };
    e.currentTarget.setPointerCapture(e.pointerId);
  };
  const onMove = (e: React.PointerEvent<HTMLDivElement>) => {
    const d = drag.current;
    const r = e.currentTarget.getBoundingClientRect();
    if (d) {
      const dx = e.clientX - d.x, dy = e.clientY - d.y;
      if (!d.moved && Math.abs(dx) + Math.abs(dy) > 4) d.moved = true;
      if (d.moved && shown === 'globe' && model.disc) {
        // dragging turns the globe: the surface follows the pointer
        const deg = 180 / Math.PI / (model.disc.r * unit * tf.k);
        if (turn.current) { cancelAnimationFrame(turn.current); turn.current = null; }
        hold(); setHover(null);
        setCentre(clampCentre([d.c0[0] - dx * deg, d.c0[1] + dy * deg]));
      } else if (d.moved) { setFly(false); setHover(null); setTf((t) => clamp(t.k, d.tx + dx / unit, d.ty + dy / unit, W, H)); }
      return;
    }
    if (e.pointerType !== 'mouse') return;
    const cc = ccOf(e);
    setHover(cc && cc !== sel ? { cc, px: e.clientX - r.left, py: e.clientY - r.top } : null);
  };
  const onUp = () => {
    const d = drag.current; drag.current = null;
    if (d && !d.moved) pick(d.cc);
  };
  const onDbl = (e: React.MouseEvent<HTMLDivElement>) => {
    const r = e.currentTarget.getBoundingClientRect();
    // the globe stays in the middle: it cannot be moved, only turned
    if (shown === 'globe') zoomAt(2, W / 2, H / 2); else zoomAt(2, (e.clientX - r.left) / unit, (e.clientY - r.top) / unit);
  };
  const reset = () => { setFly(true); setSel(null); setTf({ k: 1, x: 0, y: 0 }); if (shown === 'globe') { byHand.current = false; if (homeTimer.current) clearTimeout(homeTimer.current); turnTo(null); } };

  // ── tooltip and details ──
  const tipRow = hover ? by.get(hover.cc) : undefined;
  const tipName = hover ? (ANCHOR.has(hover.cc) ? nameOf(hover.cc) : hover.cc) : '';
  selRef.current = sel;
  const selRow = sel ? by.get(sel) : undefined;
  const selA = sel ? model.pos.get(sel) : undefined;
  const r = Math.sqrt(tf.k);
  zoomR.current = r;
  // globe: what the layer counts in countries that are behind it right now
  const farSide = dots ? data.reduce((sum, x) => sum + (model.hidden.has(x.cc) ? layerValue(x, layer) : 0), 0) : 0;
  const fa = focus && !(dots && model.hidden.has(focus)) ? model.pos.get(focus) : undefined;
  let focusArc: string | null = null;
  if (fa && edge && focus !== edgeCc) {
    focusArc = arcPath(shown, fa, edge, model.disc).d;
  }
  // screen position of a country's anchor
  const at = (cc: string) => { const a = dots && model.hidden.has(cc) ? undefined : model.pos.get(cc); return a ? { x: (a.x * tf.k + tf.x) * unit, y: (a.y * tf.k + tf.y) * unit, name: nameOf(cc) } : null; };
  // origin tags: above their country, below it at the top edge, never under the floating panels or on each other
  // on a phone the map is small: two tags at most, flag and kind only (the name is in the live events below)
  const compact = size.w < 640;
  const tagItems = (compact ? tags.slice(-2) : tags).map((t) => {
    const p = at(t.cc); if (!p) return null;
    const w = Math.round((compact ? 40 : 52 + Math.min(140, p.name.length * 7.4)) + eventKind(tt, t.kind).length * 7.5 + (t.count > 1 ? 26 : 0));
    return { t, name: p.name, ax: p.x, ay: p.y, w };
  }).filter(Boolean) as { t: OriginTag; name: string; ax: number; ay: number; w: number }[];
  const spots = placeTags(tagItems.map((i) => ({ cc: i.t.cc, x: i.ax, y: i.ay, w: i.w, h: compact ? 26 : 30 })), size,
    obstacles);
  const tagPos = tagItems.map((i, k) => ({ ...i, x: spots[k].x, y: spots[k].y, below: spots[k].below }));

  return (
    <section className="card mapcard" aria-labelledby="map-h">
      <div className="map-top">
        <h2 id="map-h">{tt('overview.mapTitle')}</h2>
        <div className="user-menu view-gear gear-map" ref={gearBox}>
          <button ref={gearBtn} type="button" className="btn icon ghost gear-btn sm" aria-haspopup="true" aria-expanded={gear}
            aria-label={tt('map.gear')} title={tt('map.gear')} onClick={() => setGear((o) => !o)}>
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
              <circle cx="12" cy="12" r="3" />
              <path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06A1.65 1.65 0 0 0 4.68 15a1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06A1.65 1.65 0 0 0 9 4.68a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06A1.65 1.65 0 0 0 19.4 9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z" />
            </svg>
          </button>
          {gear ? (
            <div className="menu gear-menu map-gear" role="group" aria-label={tt('map.gear')}>
              <span className="eyebrow">{tt('map.viewLabel')}</span>
              <Seg label={tt('map.viewLabel')} items={MAP_VIEWS.map((v) => ({ key: v, label: tt(`appearance.map.${v}`), current: v === view, onClick: () => pickView(v) }))} />
              {/* the globe always draws dots: no style to choose there */}
              {dots ? null : <>
                <span className="eyebrow">{tt('map.styleLabel')}</span>
                <Seg label={tt('map.styleLabel')} items={[{ key: 'areas', label: tt('map.areas'), current: !bubbles, onClick: () => pickStyle(false) }, { key: 'bubbles', label: tt('map.bubbles'), current: bubbles, onClick: () => pickStyle(true) }]} />
              </>}
            </div>
          ) : null}
        </div>
        <span className="map-spacer" />
        <Seg label={tt('map.layerLabel')} items={MAP_LAYERS.map((l) => ({ key: l, label: layerLabel(tt, l), current: l === layer, onClick: () => setLayer(l) }))} />
      </div>
      <div className={`map-body${aside ? '' : ' solo'}`}>
      <div ref={wrap} className="mapwrap" onPointerDown={onDown} onPointerMove={onMove} onPointerUp={onUp} onPointerCancel={() => { drag.current = null; }}
        onPointerLeave={() => setHover(null)} onDoubleClick={onDbl}
        // a click must not focus the country (the browser would draw its focus frame around it); Tab still does
        onMouseDown={(e) => { if (e.target instanceof Element && e.target.closest('svg.worldmap')) e.preventDefault(); }}>
        <svg viewBox={`0 0 ${W} ${H}`} className={`worldmap ${shown}${dots ? ' dots' : ''}${dots && hover ? ' over' : ''}`} role="group" aria-label={tt(`map.label.${shown}`)}>
          <defs>
            {/* hatching over countries the country filter blocks (design v7 "Audyr"), flat map only */}
            <pattern id="map-hatch" width="5" height="5" patternUnits="userSpaceOnUse" patternTransform="rotate(45)"><line className="hatch-line" x1="0" y1="0" x2="0" y2="5" /></pattern>
            <pattern id="map-hatch0" width="5" height="5" patternUnits="userSpaceOnUse" patternTransform="rotate(45)"><rect className="hatch0-bg" width="5" height="5" /><line className="hatch0-line" x1="0" y1="0" x2="0" y2="5" /></pattern>
          </defs>
          {model.disc ? (
            <defs>
              <clipPath id="map-disc"><circle cx={model.disc.cx} cy={model.disc.cy} r={model.disc.r} /></clipPath>
              <radialGradient id="map-sphere" cx="38%" cy="30%" r="80%"><stop offset="0" className="sph0" /><stop offset="1" className="sph1" /></radialGradient>
              <radialGradient id="map-limb" cx="38%" cy="30%" r="85%"><stop offset=".55" className="limb0" /><stop offset="1" className="limb1" /></radialGradient>
              <radialGradient id="map-halo"><stop offset=".9" className="halo0" /><stop offset="1" className="halo1" /></radialGradient>
            </defs>
          ) : null}
          <g className={`g${fly ? ' fly' : ''}`} style={{ transform: `translate(${tf.x}px, ${tf.y}px) scale(${tf.k})` }}>
            {model.disc ? (
              <g aria-hidden="true" style={{ pointerEvents: 'none' }}>
                {dots ? <circle cx={model.disc.cx} cy={model.disc.cy} r={model.disc.r / 0.9 * 0.985} fill="url(#map-halo)" /> : null}
                <circle className="disc" cx={model.disc.cx} cy={model.disc.cy} r={model.disc.r} fill="url(#map-sphere)" />
              </g>
            ) : null}
            <g clipPath={shown === 'radar' ? 'url(#map-disc)' : undefined}>
            {model.countries.map((c, i) => {
              const x = by.get(c.cc);
              const allowed = !!x?.allowed && allowedShown;
              const a = x && (!bubbles || dots) ? shade(layerValue(x, layer), max) : 0;
              const step = x && !bubbles ? rampStep(layerValue(x, layer), max) : 0;
              // the strongest country gets 80 % of the event colour – the map stays calm next to the panels (design v6)
              const blocked = !allowed && isBlocked(c.cc);
              // blocked by the country filter: red outline; red tint where the layer has no value for the country
              // dots sit on the dark sphere, not side by side: they need the full colour to read, and a lighter resting tone
              const fill = dots
                ? (allowed ? 'color-mix(in srgb, var(--ok) 55%, var(--dot))' : a ? `color-mix(in srgb, ${tone} ${Math.round(35 + a * 65)}%, var(--dot))` : blocked ? 'color-mix(in srgb, var(--waf) 60%, var(--dot))' : undefined)
                // flat map and radar (design v7, template): six grey steps on a log scale; a blocked country without a value is hatched
                : step ? `var(--ramp${step})` : blocked ? 'url(#map-hatch0)' : 'var(--ramp0)';
              const cls = `c${allowed ? ' allowed' : ''}${blocked ? ' blocked' : ''}${sel === c.cc ? ' sel' : ''}${hover?.cc === c.cc ? ' hov' : ''}${focus === c.cc ? ' focus' : ''}`;
              return (
                <path key={`${c.cc}${i}`} d={c.d} data-cc={c.cc} className={cls}
                  style={{ [dots ? 'stroke' : 'fill']: fill, opacity: (sel && sel !== c.cc) || (focus && focus !== c.cc) ? 0.55 : 1, cursor: x ? 'pointer' : undefined }}
                  tabIndex={x && i === model.countries.findIndex((y) => y.cc === c.cc) ? 0 : undefined}
                  role={x ? 'button' : undefined} aria-label={x ? `${nameOf(c.cc)}: ${n(layerValue(x, layer))} ${layerUnit(tt, layer)}` : undefined}
                  onKeyDown={x ? (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); pick(c.cc); } } : undefined} />
              );
            })}
            </g>
            {!model.disc ? (
              <g className="hatch" aria-hidden="true" style={{ pointerEvents: 'none' }}>
                {model.countries.filter((c) => { const x = by.get(c.cc); return isBlocked(c.cc) && !bubbles && !!x && rampStep(layerValue(x, layer), max) > 0; }).map((c, i) => <path key={`h${c.cc}${i}`} d={c.d} fill="url(#map-hatch)" />)}
              </g>
            ) : null}
            {model.disc ? (
              <g aria-hidden="true" style={{ pointerEvents: 'none' }}>
                {dots ? <circle cx={model.disc.cx} cy={model.disc.cy} r={model.disc.r} fill="url(#map-limb)" /> : null}
                {model.rings.map((g) => <circle key={g.km} className="dist-ring" cx={model.disc!.cx} cy={model.disc!.cy} r={g.r} />)}
                {/* ring labels keep their size on screen whatever the zoom; on a phone every second ring is named */}
                {model.rings.filter((g, i) => !phone || i % 2 === 1).map((g) => (
                  <text key={`t${g.km}`} className="dist-label" x={model.disc!.cx + 4 / (unit * tf.k)} y={model.disc!.cy - g.r - 3 / (unit * tf.k)} style={{ fontSize: 10.5 / (unit * tf.k) }}>{n(g.km)} km</text>
                ))}
                <circle className="disc-rim" cx={model.disc.cx} cy={model.disc.cy} r={model.disc.r} />
              </g>
            ) : null}
            {bubbles && !dots ? data.filter((x) => layerValue(x, layer) > 0 && model.pos.has(x.cc)).sort((p, q) => layerValue(q, layer) - layerValue(p, layer)).map((x) => {
              const a = model.pos.get(x.cc)!;
              const al = x.allowed && allowedShown;
              const v = layerValue(x, layer);
              const rad = (3 + 22 * Math.sqrt(v / Math.max(1, al ? Math.max(max, v) : max))) / r;
              return <circle key={`b${x.cc}`} className="bub" cx={a.x} cy={a.y} r={rad.toFixed(2)} data-cc={x.cc}
                style={{ fill: `color-mix(in srgb, ${al ? 'var(--pass)' : tone} 45%, transparent)`, stroke: al ? 'var(--ok)' : tone, strokeWidth: 1.2, opacity: sel && sel !== x.cc ? 0.4 : 1, cursor: 'pointer' }} />;
            }) : null}
            <g aria-hidden="true" style={{ pointerEvents: 'none' }}>
              {/* heat: countries glow with recent events and cool down (opacity follows the heat, CSS fades between) */}
              {[...heat].flatMap(([cc, h]) => model.countries.filter((c) => c.cc === cc).map((c, i) => (
                <path key={`h${cc}${i}`} d={c.d} className={`map-heat ${h.tone}`} style={{ fillOpacity: (0.15 + h.v * 0.7).toFixed(2) }} />
              )))}
              {/* radar: the sweep around the edge (wall-clock phase, see sweepAt) */}
              {/* radar view: the beam always turns around the middle of the disc, out to its rim, with a fading trail */}
              {shown === 'radar' && model.disc && sweepAt !== null ? (() => {
                const { cx, cy, r: R } = model.disc;
                const tail = (deg: number) => `M${cx},${cy} L${(cx + R * Math.cos((-deg * Math.PI) / 180)).toFixed(1)},${(cy + R * Math.sin((-deg * Math.PI) / 180)).toFixed(1)} A${R},${R} 0 0 1 ${cx + R},${cy} Z`;
                return (
                  <g className="radar view">
                    <g className="sweep" style={{ transformOrigin: `${cx}px ${cy}px`, animationDelay: `${sweepAt}ms` }}>
                      {[48, 30, 16, 6].map((deg) => <path key={deg} className="sweep-fan" d={tail(deg)} />)}
                      <line className="sweep-line" x1={cx} y1={cy} x2={cx + R} y2={cy} />
                    </g>
                  </g>
                );
              })() : anim === 'radar' && edge && sweepAt !== null ? (
                <g className="radar">
                  {[40, 110, 220].map((rr) => <circle key={rr} className="radar-ring" cx={edge.x} cy={edge.y} r={rr} />)}
                  <g className="sweep" style={{ transformOrigin: `${edge.x}px ${edge.y}px`, animationDelay: `${sweepAt}ms` }}>
                    <path className="sweep-fan" d={`M${edge.x},${edge.y} L${edge.x + 700},${edge.y - 90} A700,700 0 0 1 ${edge.x + 700},${edge.y} Z`} />
                    <line className="sweep-line" x1={edge.x} y1={edge.y} x2={edge.x + 700} y2={edge.y} />
                  </g>
                </g>
              ) : null}
              {live.filter((p) => p.anim === 'radar').map((p) => (
                <circle key={`r${p.key}`} className={`blip ${p.tone}`} cx={p.x} cy={p.y} r={3.2 / r} style={{ ['--d' as string]: `${p.delay ?? 0}ms`, transformOrigin: `${p.x}px ${p.y}px` }} />
              ))}
              {/* flow: one line per active country, flowing dashes, thicker with more events */}
              {flows.map((x) => {
                const idle = Math.max(0, Date.now() - x.at);
                return <path key={`fl${x.cc}`} className={`map-flow ${x.tone}`} d={x.d} style={{ strokeWidth: ((0.6 + x.n * 0.22) / r).toFixed(2), opacity: idle > 3000 ? Math.max(0.25, 0.9 - idle / 25000) : 0.9 }} />;
              })}
              {/* shield: a shot stops at the shield in front of the edge, the shield flashes, sparks fly off */}
              {live.filter((p) => p.anim === 'shield' && p.d && p.hit).map((p) => (
                <g key={`s${p.key}`} className={`shield ${p.tone}`}>
                  <path className="shield-path" d={p.d!} />
                  <circle className="shield-shot" r={2.4 / r}><animateMotion ref={startMotion} begin="indefinite" dur="0.9s" path={p.d!} fill="freeze" calcMode="spline" keyPoints={`0;${p.hit!.stop.toFixed(3)}`} keyTimes="0;1" keySplines="0.45 0 0.25 1" /></circle>
                  <path className="shield-arc" d={p.hit!.arc} style={{ strokeWidth: 1.8 / r }} />
                  {p.hit!.sparks.map((s, i) => (
                    <circle key={i} className="spark" cx={p.hit!.hx} cy={p.hit!.hy} r={1.1 / r} style={{ ['--dx' as string]: `${s.dx}px`, ['--dy' as string]: `${s.dy}px` }} />
                  ))}
                </g>
              ))}
              {/* swarm: five particles, slightly apart, one after another along the curve */}
              {live.filter((p) => p.anim === 'swarm' && p.d).map((p) => (
                <g key={`w${p.key}`} className={`swarm ${p.tone}`}>
                  {[0, 1, 2, 3, 4].map((i) => (
                    <g key={i} transform={`translate(${((i % 2 ? 1 : -1) * i * 0.5) / r},${(i * 0.3) / r})`}>
                      <circle className="mote" r={(1.5 - i * 0.18) / r} style={{ animationDelay: `${i * 70}ms` }}>
                        <animateMotion ref={(el: SVGAnimateMotionElement | null) => { if (el) window.setTimeout(() => startMotion(el), i * 70); }} begin="indefinite" dur="1.1s" path={p.d!} fill="freeze" calcMode="spline" keyPoints="0;1" keyTimes="0;1" keySplines="0.45 0 0.25 1" />
                      </circle>
                    </g>
                  ))}
                </g>
              ))}
              {/* flare: the whole country lights up */}
              {live.filter((p) => p.anim === 'flare').flatMap((p) => model.countries.filter((c) => c.cc === p.cc).map((c, i) => (
                <path key={`f${p.key}${i}`} d={c.d} className={`flare ${p.tone}`} />
              )))}
              {/* pulse: line to the edge */}
              {live.filter((p) => p.anim === 'pulse' && p.d).map((p) => (
                <g key={`a${p.key}`} style={{ stroke: `var(--${p.tone})` }}>
                  <path className="arc-trail" d={p.d!} />
                  <path className="arc" d={p.d!} pathLength={1} />
                </g>
              ))}
              {/* comet: a glowing dot flies along the curve */}
              {live.filter((p) => p.anim === 'comet' && p.d).map((p) => (
                <g key={`c${p.key}`} className={`comet ${p.tone}`}>
                  <path className="comet-path" d={p.d!} />
                  <circle className="glow" r={7 / r}><animateMotion ref={startMotion} begin="indefinite" dur="1.1s" path={p.d!} fill="freeze" calcMode="spline" keyPoints="0;1" keyTimes="0;1" keySplines="0.45 0 0.25 1" /></circle>
                  <circle className="head" r={2.6 / r}><animateMotion ref={startMotion} begin="indefinite" dur="1.1s" path={p.d!} fill="freeze" calcMode="spline" keyPoints="0;1" keyTimes="0;1" keySplines="0.45 0 0.25 1" /></circle>
                </g>
              ))}
              {/* beam: a straight line, drawn fast, with a target mark at the source */}
              {live.filter((p) => p.anim === 'beam').map((p) => (
                <g key={`b${p.key}`} className={`beam ${p.tone}`}>
                  {p.line ? <path className="ray" d={p.line} pathLength={1} /> : null}
                  <g className="target" style={{ transformOrigin: `${p.x}px ${p.y}px` }}>
                    <circle cx={p.x} cy={p.y} r={7 / r} />
                    <path d={`M${p.x - 11 / r},${p.y} h${6 / r} M${p.x + 5 / r},${p.y} h${6 / r} M${p.x},${p.y - 11 / r} v${6 / r} M${p.x},${p.y + 5 / r} v${6 / r}`} />
                  </g>
                </g>
              ))}
              {/* rings over the country: pulse, ripple (three slow waves), comet and flare (a small spark) */}
              {live.filter((p) => RINGS.includes(p.anim)).map((p) => (
                <g key={`p${p.key}`} className={`pulse ${p.tone} ${p.anim}`}>
                  <circle className="ring" cx={p.x} cy={p.y} r={7 / r} />
                  <circle className="ring2" cx={p.x} cy={p.y} r={7 / r} />
                  {p.anim === 'ripple' ? <circle className="ring3" cx={p.x} cy={p.y} r={7 / r} /> : null}
                  <circle className="core" cx={p.x} cy={p.y} r={3 / r} />
                </g>
              ))}
              {focusArc ? <path className="focus-arc" d={focusArc} /> : null}
              {edge ? bounces.map((b) => <g key={`e${b.key}`} className={`bounce ${b.tone}`}><circle cx={edge.x} cy={edge.y} r={8 / r} /><circle className="b2" cx={edge.x} cy={edge.y} r={8 / r} /></g>) : null}
              {edge ? <><circle className="cordon-ring" cx={edge.x} cy={edge.y} r={9 / r} /><rect className="cordon-sq" x={edge.x - 3.5 / r} y={edge.y - 3.5 / r} width={7 / r} height={7 / r} /></> : null}
            </g>
          </g>
        </svg>

        {tagPos.map(({ t, x, y, ax, ay, below, name }) => (
          <div key={`t${t.cc}`} className={`map-tag ${t.tone}${below ? ' below' : ''}${compact ? ' compact' : ''}`} style={{ left: x, top: y }} role="status"
            aria-label={t.count > 1 ? tt('map.tagTimes', { name, kind: eventKind(tt, t.kind), count: t.count }) : tt('map.tag', { name, kind: eventKind(tt, t.kind) })}>
            <span className="flag" aria-hidden="true">{flagEmoji(t.cc)}</span>
            {compact ? null : <span className="name">{name}</span>}
            <span className="kind">· {/^\d{3}$/.test(t.kind) ? t.kind : eventKind(tt, t.kind)}</span>
            {t.count > 1 ? <span className="cnt">×{t.count}</span> : null}
            <svg className="lead" aria-hidden="true" width="1" height="1" overflow="visible" style={{ top: below ? 0 : '100%' }}>
              <line x1="0" y1="0" x2={ax - x} y2={ay - y} /><circle cx={ax - x} cy={ay - y} r="2.5" />
            </svg>
          </div>
        ))}

        {hover ? (
          <div className="map-tip" style={{ left: Math.max(90, Math.min(size.w - 90, hover.px)), top: hover.py }}>
            <span aria-hidden="true">{/^[A-Z]{2}$/.test(hover.cc) ? flagEmoji(hover.cc) : ''}</span> <b>{tipName}</b> <span className="pol">· {isBlocked(hover.cc) ? tt('map.blocked') : tt('map.allowed')}</span><br />
            {n(tipRow ? layerValue(tipRow, layer) : 0)} {layerUnit(tt, layer)}
          </div>
        ) : null}

        <StepUpDialog area="countries" open={!!ask} onClose={() => setAsk(null)} variant={ask?.block ? 'danger' : 'normal'}
          title={ask ? tt(ask.block ? 'map.blockTitle' : 'map.unblockTitle', { name: nameOf(ask.cc) }) : ''}
          confirmLabel={tt(ask?.block ? 'map.block' : 'map.unblock')}
          description={ask ? <>
            {tt(ask.block ? 'map.blockText' : 'map.unblockText', { name: nameOf(ask.cc) })}
            {ask.block && ask.cc === edgeCc ? <><br /><span className="c-waf">{tt('map.blockHome', { name: nameOf(ask.cc) })}</span></> : null}
          </> : undefined}
          onConfirm={async (password) => {
            if (!ask) return null;
            const res = await send('/api/control', 'POST', { action: 'geo-country', country: ask.cc, block: ask.block, password, reason: ask.block ? 'blocked on the map' : 'allowed on the map' });
            if (!res.ok) return res.error;
            setSaved(ask.cc);
            router.refresh();
            return null;
          }} />

        {dots && farSide > 0 ? (
          <button type="button" className="map-far glass" onClick={() => { hold(); turnTo(clampCentre([centreRef.current[0] + 180, -centreRef.current[1]]), 900); }}>
            <span>{tt('map.farSide', { n: n(farSide), unit: layerUnit(tt, layer) })}</span><b>{tt('map.turn')}</b>
          </button>
        ) : null}
        {saveError ? <span className="map-far glass error" role="status">{tt('appearance.saveFailed')}</span> : null}

        <div className="ov-zoom">
          <button type="button" className="zb" aria-label={tt('map.zoomIn')} onClick={() => zoomAt(1.6, W / 2, H / 2)}>+</button>
          <button type="button" className="zb" aria-label={tt('map.zoomOut')} onClick={() => zoomAt(1 / 1.6, W / 2, H / 2)}>−</button>
          <button type="button" className="zb home" aria-label={tt('map.whole')} onClick={reset}>⌂</button>
          {tf.k > 1.01 ? <span className="lvl">{tf.k.toFixed(1)}×</span> : null}
        </div>
      </div>

        {aside}
      </div>

      {sel ? (
        <div key={sel} className="cc-detail" role="region" aria-label={tt('map.details', { name: selA ? nameOf(sel) : sel })}>
          <div>
            <div className="cc-detail-h">
              {/^[A-Z]{2}$/.test(sel) ? <span className="cc-tag"><span className="fl" aria-hidden="true">{flagEmoji(sel)}</span>{sel}</span> : null}
              <h2 className="ellipsis">{selA ? nameOf(sel) : sel}</h2>
              {geo ? <span className={`pill2 ${isBlocked(sel) ? 'alert' : 'ok'}`}>{isBlocked(sel) ? tt('map.blocked') : tt('map.allowed')}</span> : null}
              {sel === edgeCc ? <span className="pill2 line">{tt('map.yourEdge')}</span> : null}
            </div>
            <div className="cc-figs">
              {([[selRow?.total ?? 0, 'map.fig.requests'], [selRow?.rejected ?? 0, 'map.fig.rejected'], [selRow?.rate ?? 0, 'map.fig.rate'], [selRow?.waf ?? 0, 'map.fig.waf'], [selRow?.bans ?? 0, 'map.fig.bans']] as const).map(([v, l]) => (
                <div key={l} className="fig"><span className="v">{n(v)}</span><span className="s">{tt(l)}</span></div>
              ))}
            </div>
            {saved === sel ? <span className="small muted" role="status">{tt('map.filterSaved')}</span> : null}
          </div>
          <div className="cc-detail-b">
            {canBlock && /^[A-Z]{2}$/.test(sel) && sel !== edgeCc ? (
              <button type="button" className={`btn${isBlocked(sel) ? ' primary' : ''}`} onClick={() => setAsk({ cc: sel, block: !isBlocked(sel) })}>{tt(isBlocked(sel) ? 'map.unblockName' : 'map.blockName', { name: selA ? nameOf(sel) : sel })}</button>
            ) : sel === edgeCc ? <span className="small faint">{tt('map.edgeNoBlock')}</span> : null}
            <Link href={`/requests?r=${encodeURIComponent(rangeKey)}&cc=${encodeURIComponent(sel)}`} className="btn">{tt('map.showRequests')}</Link>
            <button type="button" className="btn" onClick={() => setSel(null)}>{tt('ui.close')}</button>
          </div>
        </div>
      ) : null}

      <div className="map-foot">
        <span>{tt('map.few')}<span className="ramp" aria-hidden="true">{[1, 2, 3, 4, 5].map((k) => <i key={k} style={{ background: `var(--ramp${k})` }} />)}</span>{tt('map.many')}</span>
        {anyBlocked ? <span><i className="sw-hatch" aria-hidden="true" />{tt('map.blockedCountryShort')}</span> : null}
        {KINDS.map((k) => <span key={k} className={`lg2 ${k}`}><i aria-hidden="true" />{tt(`map.kind.${k}`)}</span>)}
        {edgeCc ? <span className="lg2 edge"><i aria-hidden="true" />{tt('map.yourEdge')}</span> : null}
      </div>
    </section>
  );
}
