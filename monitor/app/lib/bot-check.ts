// Bot check of a site (v0.14.0): the values the validation (lib/sites.ts), the site form and the request badges share.
// No imports, so client components can load it (lib/sites.ts needs node:net). Same values as the agent's
// monitor/control/sites.mjs (BOT_MODES, BOT_TTL_H, MAX_BOT_SKIP, BOT_DEFAULT).

/** off: no check · suspicious: only visitors that look automated · all: every visitor once per validity */
export const BOT_MODES = ['off', 'suspicious', 'all'] as const;
export type BotMode = (typeof BOT_MODES)[number];
/** how long a passed check holds, in hours (1 hour to 7 days) */
export const BOT_TTL_H = { min: 1, max: 168 } as const;
/** paths of a site that are never checked (webhooks, public API, feeds) */
export const MAX_BOT_SKIP = 20;
export interface SiteBotCheck { mode: BotMode; ttlH: number; skipPaths: string[] }
export const BOT_DEFAULT: Readonly<SiteBotCheck> = Object.freeze({ mode: 'off', ttlH: 24, skipPaths: [] as string[] }) as SiteBotCheck;

/** access log `bot=`: what the bot check did with a request */
export const BOT_MARKS = ['c', 'd', 'p', 'f'] as const;
export type BotMark = (typeof BOT_MARKS)[number];
