// User-agent rules (v0.14.0): the limits and types the validation (lib/ua-rules.ts), the page and its client parts
// share. No imports, so client components can load it. Same values as the agent's monitor/control/ua-rules.mjs.

export const MAX_UA_RULES = 200;
export const UA_TEXT_MIN = 2;
export const UA_TEXT_MAX = 100;
export const UA_NOTE_MAX = 200;
/** block: the connection is closed without an answer (444) · check: the visitor gets the bot check of the site */
export const UA_ACTIONS = ['block', 'check'] as const;
export type UaAction = (typeof UA_ACTIONS)[number];

/** one rule: a plain part of the User-Agent header (no regular expression), compared without regard to case */
export interface UaRule { text: string; action: UaAction; note: string; by: string | null; at: string | null }
export interface UaRuleSet { blockEmpty: boolean; rules: UaRule[] }

/** address parameters of Bans › User agents: ?tab=agents shows the tab, &ua=<User-Agent> opens "Add rule" prefilled */
export const UA_TAB = 'agents';
export const UA_PARAM = 'ua';
/** longest User-Agent taken over from the address (the request log stores at most 500 characters) */
export const UA_PARAM_MAX = 500;
