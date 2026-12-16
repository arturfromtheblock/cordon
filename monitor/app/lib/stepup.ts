// Password prompt per area (Settings › System › Password prompt). By default every sensitive change asks for the
// person's own password again; an admin can switch the prompt off for single areas. People, roles, passkeys, the own
// password, invitations with their e-mail delivery (SMTP) and this setting itself always ask – without them a stolen
// session could make itself permanent.
// Pure – tested in test/stepup.test.ts.
import { CONTROL_NEED } from './permissions.ts';
import type { TKey } from './i18n/index.ts';

export const STEPUP_AREAS = ['modes', 'services', 'ban_rules', 'countries', 'allowlist', 'sites', 'system'] as const;
export type StepUpArea = (typeof STEPUP_AREAS)[number];
export const STEPUP_KEY = 'stepup:skip';

/** what an area covers, for the settings screen */
export const STEPUP_TEXT: Record<StepUpArea, { labelKey: TKey; helpKey: TKey }> = {
  modes: { labelKey: 'permissions.modes.label', helpKey: 'stepup.help.modes' },
  services: { labelKey: 'permissions.services.label', helpKey: 'stepup.help.services' },
  ban_rules: { labelKey: 'permissions.banRules.label', helpKey: 'stepup.help.banRules' },
  countries: { labelKey: 'permissions.countries.label', helpKey: 'stepup.help.countries' },
  allowlist: { labelKey: 'permissions.allowlist.label', helpKey: 'stepup.help.allowlist' },
  sites: { labelKey: 'permissions.sites.label', helpKey: 'stepup.help.sites' },
  system: { labelKey: 'stepup.system', helpKey: 'stepup.help.system' },
};

export const isStepUpArea = (v: unknown): v is StepUpArea => typeof v === 'string' && (STEPUP_AREAS as readonly string[]).includes(v);

/** stored value → the areas that do not ask; anything unreadable means: every area asks */
export function parseStepUpSkip(json: string | null | undefined): StepUpArea[] {
  if (!json) return [];
  try {
    const v: unknown = JSON.parse(json);
    return Array.isArray(v) ? STEPUP_AREAS.filter((a) => v.includes(a)) : [];
  } catch {
    return [];
  }
}

/** input from the browser ({ area: asks? } for every area) → the list to store; null = not in the expected form */
export function stepUpSkipFrom(raw: unknown): StepUpArea[] | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const r = raw as Record<string, unknown>;
  if (Object.keys(r).some((k) => !isStepUpArea(k)) || STEPUP_AREAS.some((a) => typeof r[a] !== 'boolean')) return null;
  return STEPUP_AREAS.filter((a) => r[a] === false);
}

/** the area of an /api/control action; null = the action never asks (ban, unban, tests) or is unknown */
export function controlArea(action: string): StepUpArea | null {
  const need = Object.hasOwn(CONTROL_NEED, action) ? CONTROL_NEED[action] : null;
  if (need === 'admin') return 'system';
  return isStepUpArea(need) ? need : null;
}
