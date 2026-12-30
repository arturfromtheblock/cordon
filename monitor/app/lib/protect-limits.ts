// Attack protection (Bans › Attack protection): limits, types and defaults the checks (lib/protect.ts), the page and its
// client parts share. No imports, so client components can load it. The setting is data/control/protect.json, owned by the
// control agent (GET/POST /protect, POST /protect/attack – monitor/control/protect.mjs, same values there); no file = these defaults.
export const DROP_MODES = ['off', 'attack', 'always'] as const;
export type DropMode = (typeof DROP_MODES)[number];
/** requests per minute (all sites) that count as an attack */
export const RATE_MIN = 300, RATE_MAX = 600000, RATE_DEFAULT = 3000;
export const MAX_SKIP = 50;
/** choices for switching on by hand, in minutes; null = until it is switched off */
export const DURATIONS = [15, 60, 240, 1440, null] as const;
export const MINUTES_MIN = 5, MINUTES_MAX = 1440, AUTO_MIN = 15, PAUSE_MIN = 30;

export interface ProtectSet { auto: boolean; perMinute: number; skipSites: string[]; drop: DropMode }
export const PROTECT_DEFAULT: Readonly<ProtectSet> = { auto: false, perMinute: RATE_DEFAULT, skipSites: [], drop: 'off' };

/** address parameter of Bans › Attack protection (?tab=protection) */
export const PROTECT_TAB = 'protection';
