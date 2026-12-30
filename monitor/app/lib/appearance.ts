// Appearance per user: light/dark, how see-through the panels on the map are, how live events are animated and how the map is drawn. Stored in the settings
// table (key appearance:<user id>), so no schema change is needed (storage in appearance-store.ts). Values are checked
// against fixed lists and ranges – nothing from the client reaches the page unchecked. Pure – tested in test/appearance.test.ts.

export const MODES = ['dark', 'light', 'system'] as const;
export type Mode = (typeof MODES)[number];
/** how a new live event is drawn on the map */
export const ANIMS = ['shield', 'pulse', 'comet', 'flow', 'heat', 'radar', 'swarm', 'ripple', 'flare', 'beam', 'off'] as const;
export type Anim = (typeof ANIMS)[number];
/** how the overview draws the world: the flat map, a dotted globe or a radar around the edge */
export const MAP_VIEWS = ['flat', 'globe', 'radar'] as const;
export type MapView = (typeof MAP_VIEWS)[number];
/** navigation on phones and narrow windows (≤ 900 px); the desktop tabs stay the same */
export const NAVS = ['hubs', 'action', 'dock', 'classic'] as const;
export type Nav = (typeof NAVS)[number];
/** how often the dashboard reloads its figures and live events, in seconds – 2 = "Live" (the logs are read every 2 s) */
export const REFRESHES = [2, 5, 15, 30, 60] as const;
export type Refresh = (typeof REFRESHES)[number];
/** the overview's parts that can be hidden (gear above the map); the live events and key figures on the map are feed/kpis */
// v0.21.3: the WAF rules, ban rules and site cards left the overview – a stored hide list that still names them keeps
// the rest (unknown names are dropped when reading)
export const WIDGETS = ['map', 'latest', 'chart', 'why', 'sources', 'errors'] as const;
export type Widget = (typeof WIDGETS)[number];
const isWidgets = (v: unknown): v is Widget[] =>
  Array.isArray(v) && v.length <= WIDGETS.length && v.every((x) => (WIDGETS as readonly unknown[]).includes(x)) && new Set(v).size === v.length;
/** in the fixed order of WIDGETS */
const sortWidgets = (v: readonly Widget[]) => WIDGETS.filter((w) => v.includes(w));
/** how many requests the overview's "Latest requests" table holds (it keeps its height and scrolls) */
export const LATEST_OPTIONS = [10, 25, 50, 100] as const;
export type LatestN = (typeof LATEST_OPTIONS)[number];
/** glass: opacity of the panels on the map in percent – 15 = almost clear, 95 = solid */
/** Settings key of one person's appearance (also removed with the person, lib/users-admin.ts) */
export const appearanceKey = (userId: number) => `appearance:${Math.trunc(userId)}`;

/** levels of the nginx error log the overview's error card shows (gear on the card); the log is written from warn up */
export const ERR_GROUPS = ['critical', 'error', 'warn'] as const;
export type ErrGroup = (typeof ERR_GROUPS)[number];
/** nginx levels behind each group */
export const ERR_GROUP_LEVELS: Record<ErrGroup, readonly string[]> = { critical: ['emerg', 'alert', 'crit'], error: ['error'], warn: ['warn'] };
export const errLevels = (groups: readonly ErrGroup[]) => groups.flatMap((g) => ERR_GROUP_LEVELS[g]);
const isErrGroups = (v: unknown): v is ErrGroup[] =>
  Array.isArray(v) && v.length <= ERR_GROUPS.length && v.every((x) => (ERR_GROUPS as readonly unknown[]).includes(x)) && new Set(v).size === v.length;
/** in the fixed order of ERR_GROUPS */
const sortGroups = (v: readonly ErrGroup[]) => ERR_GROUPS.filter((g) => v.includes(g));

/** Sites page: one line per site, or cards */
export const SITE_VIEWS = ['list', 'cards'] as const;
export type SiteView = (typeof SITE_VIEWS)[number];
export const isSiteView = (v: unknown): v is SiteView => typeof v === 'string' && (SITE_VIEWS as readonly string[]).includes(v);

/** feed, kpis: whether the overview shows the live events next to the map and the key figures on it (gear on the overview);
 *  errs: which levels the overview's nginx error card lists (gear on the card); latest: rows of "Latest requests"; hide: parts of the overview switched off;
 *  sites: how the Sites page lists them */
export interface Appearance { mode: Mode; glass: number; anim: Anim; map: MapView; nav: Nav; refresh: Refresh; feed: boolean; kpis: boolean; errs: ErrGroup[]; latest: LatestN; hide: Widget[]; sites: SiteView }
export const GLASS_MIN = 15, GLASS_MAX = 95, GLASS_STEP = 5;

// one palette since 03.11. (the colour worlds Night/Deep sea/Aurora were dropped – a stored "theme" is ignored)
// labels and notes of modes, animations, navigations: i18n keys appearance.mode.<k>, .anim.<k>, .animNote.<k>, .map.<k>, .mapNote.<k>, .nav.<k>, .navNote.<k>
export const DEFAULT_APPEARANCE: Appearance = { mode: 'light', glass: 45, anim: 'shield', map: 'flat', nav: 'hubs', refresh: 5, feed: true, kpis: true, errs: [...ERR_GROUPS], latest: 10, hide: [], sites: 'list' };


export const isMode = (v: unknown): v is Mode => typeof v === 'string' && (MODES as readonly string[]).includes(v);
export const isAnim = (v: unknown): v is Anim => typeof v === 'string' && (ANIMS as readonly string[]).includes(v);
export const isMapView = (v: unknown): v is MapView => typeof v === 'string' && (MAP_VIEWS as readonly string[]).includes(v);
export const isNav = (v: unknown): v is Nav => typeof v === 'string' && (NAVS as readonly string[]).includes(v);
export const isRefresh = (v: unknown): v is Refresh => typeof v === 'number' && (REFRESHES as readonly number[]).includes(v);
export const isLatest = (v: unknown): v is LatestN => typeof v === 'number' && (LATEST_OPTIONS as readonly number[]).includes(v);
export const isGlass = (v: unknown): v is number =>
  typeof v === 'number' && Number.isInteger(v) && v >= GLASS_MIN && v <= GLASS_MAX && v % GLASS_STEP === 0;

/** stored value → appearance; anything unexpected falls back to the default (per field) */
export function parseAppearance(raw: string | null | undefined): Appearance {
  if (!raw) return { ...DEFAULT_APPEARANCE, errs: [...DEFAULT_APPEARANCE.errs], hide: [] };
  try {
    const v = JSON.parse(raw) as { mode?: unknown; glass?: unknown; anim?: unknown; map?: unknown; nav?: unknown; refresh?: unknown; feed?: unknown; kpis?: unknown; errs?: unknown; latest?: unknown; hide?: unknown; sites?: unknown };
    return {
      mode: isMode(v?.mode) ? v.mode : DEFAULT_APPEARANCE.mode,
      glass: isGlass(v?.glass) ? v.glass : DEFAULT_APPEARANCE.glass,
      anim: isAnim(v?.anim) ? v.anim : DEFAULT_APPEARANCE.anim,
      map: isMapView(v?.map) ? v.map : DEFAULT_APPEARANCE.map,
      nav: isNav(v?.nav) ? v.nav : DEFAULT_APPEARANCE.nav,
      refresh: isRefresh(v?.refresh) ? v.refresh : DEFAULT_APPEARANCE.refresh,
      feed: typeof v?.feed === 'boolean' ? v.feed : DEFAULT_APPEARANCE.feed,
      kpis: typeof v?.kpis === 'boolean' ? v.kpis : DEFAULT_APPEARANCE.kpis,
      errs: isErrGroups(v?.errs) ? sortGroups(v.errs) : [...DEFAULT_APPEARANCE.errs],
      latest: isLatest(v?.latest) ? v.latest : DEFAULT_APPEARANCE.latest,
      hide: Array.isArray(v?.hide) && v.hide.length <= 20 && v.hide.every((x) => typeof x === 'string') && new Set(v.hide).size === v.hide.length
        ? sortWidgets(v.hide.filter((x): x is Widget => (WIDGETS as readonly unknown[]).includes(x))) : [],
      sites: isSiteView(v?.sites) ? v.sites : DEFAULT_APPEARANCE.sites,
    };
  } catch {
    return { ...DEFAULT_APPEARANCE, errs: [...DEFAULT_APPEARANCE.errs], hide: [] };
  }
}

/** what is stored – the known fields only (round trip with parseAppearance is tested) */
export function serializeAppearance(a: Appearance): string {
  return JSON.stringify({ mode: a.mode, glass: a.glass, anim: a.anim, map: a.map, nav: a.nav, refresh: a.refresh, feed: a.feed, kpis: a.kpis, errs: sortGroups(a.errs), latest: a.latest, hide: sortWidgets(a.hide), sites: a.sites });
}

/** a change from the client: only the known fields, each optional, all checked; null = invalid */
export function mergeAppearance(cur: Appearance, body: unknown): Appearance | null {
  if (!body || typeof body !== 'object' || Array.isArray(body)) return null;
  const b = body as Record<string, unknown>;
  if (b.mode === undefined && b.glass === undefined && b.anim === undefined && b.map === undefined && b.nav === undefined && b.refresh === undefined
    && b.feed === undefined && b.kpis === undefined && b.errs === undefined && b.latest === undefined && b.hide === undefined && b.sites === undefined) return null;
  if (b.mode !== undefined && !isMode(b.mode)) return null;
  if (b.glass !== undefined && !isGlass(b.glass)) return null;
  if (b.anim !== undefined && !isAnim(b.anim)) return null;
  if (b.map !== undefined && !isMapView(b.map)) return null;
  if (b.nav !== undefined && !isNav(b.nav)) return null;
  if (b.refresh !== undefined && !isRefresh(b.refresh)) return null;
  if (b.feed !== undefined && typeof b.feed !== 'boolean') return null;
  if (b.kpis !== undefined && typeof b.kpis !== 'boolean') return null;
  if (b.errs !== undefined && !isErrGroups(b.errs)) return null;
  if (b.latest !== undefined && !isLatest(b.latest)) return null;
  if (b.hide !== undefined && !isWidgets(b.hide)) return null;
  if (b.sites !== undefined && !isSiteView(b.sites)) return null;
  return {
    mode: (b.mode as Mode | undefined) ?? cur.mode,
    glass: (b.glass as number | undefined) ?? cur.glass, anim: (b.anim as Anim | undefined) ?? cur.anim,
    map: (b.map as MapView | undefined) ?? cur.map,
    nav: (b.nav as Nav | undefined) ?? cur.nav, refresh: (b.refresh as Refresh | undefined) ?? cur.refresh,
    feed: (b.feed as boolean | undefined) ?? cur.feed, kpis: (b.kpis as boolean | undefined) ?? cur.kpis,
    errs: b.errs !== undefined ? sortGroups(b.errs as ErrGroup[]) : cur.errs,
    latest: (b.latest as LatestN | undefined) ?? cur.latest,
    hide: b.hide !== undefined ? sortWidgets(b.hide as Widget[]) : cur.hide,
    sites: (b.sites as SiteView | undefined) ?? cur.sites,
  };
}
