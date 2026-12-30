// Ban paths (v0.22.0): the limits and types the validation (lib/ban-paths.ts), the page and its client parts share. No
// imports, so client components can load it. Same values as the agent's monitor/control/ban-paths.mjs.

export const MAX_BAN_PATHS = 400;
/** paths of one "ban several paths" change, and of one question about the paths of a table */
export const BP_MANY_MAX = 200;
export const BP_ASK_MAX = 25;
export const BP_PATH_MIN = 2;
export const BP_PATH_MAX = 100;
export const BP_NOTE_MAX = 200;
/** letters and digits a pattern needs at least */
export const BP_LITERAL_MIN = 2;

/** one rule: a path pattern (see lib/ban-paths.ts), compared without regard to case */
export interface BanPathRule { path: string; note: string; by: string | null; at: string | null }
export interface BanPathSet { rules: BanPathRule[] }

/** address parameter of Bans › Ban paths (?tab=paths) */
export const BP_TAB = 'paths';
