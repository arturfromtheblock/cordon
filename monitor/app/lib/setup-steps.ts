// The steps of the setup assistant (/setup) and the optional features it offers. Pure and without node modules, so the
// browser can load it. Tested in test/setup-state.test.ts.
import type { StepUpArea } from './stepup.ts';

export const SETUP_STEPS = ['language', 'basics', 'mail', 'certs', 'sites', 'features', 'finish'] as const;
export type SetupStep = (typeof SETUP_STEPS)[number];
export const isSetupStep = (v: unknown): v is SetupStep => typeof v === 'string' && (SETUP_STEPS as readonly string[]).includes(v);
export const setupHref = (s: SetupStep) => `/setup?step=${s}`;

/** features the assistant can switch on by itself; everything else needs values of its own and is only linked */
export const FEATURES = ['attack', 'secrets', 'decoy', 'watch', 'tor', 'country', 'waf', 'updates', 'vulns'] as const;
export type FeatureKey = (typeof FEATURES)[number];
export interface FeatureDef {
  recommended: boolean;
  /** where it is changed later */
  href: string;
  /** group in the assistant */
  group: 'attackers' | 'upkeep';
}
export const FEATURE: Record<FeatureKey, FeatureDef> = {
  attack: { recommended: true, group: 'attackers', href: '/bans?tab=detection' },
  secrets: { recommended: true, group: 'attackers', href: '/bans?tab=paths' },
  decoy: { recommended: true, group: 'attackers', href: '/bans?tab=detection' },
  country: { recommended: true, group: 'attackers', href: '/settings?tab=notifications' },
  watch: { recommended: false, group: 'attackers', href: '/bans?tab=detection' },
  tor: { recommended: false, group: 'attackers', href: '/threat-lists' },
  waf: { recommended: true, group: 'upkeep', href: '/settings?tab=system#firewall-update' },
  updates: { recommended: true, group: 'upkeep', href: '/settings?tab=system#checks' },
  vulns: { recommended: true, group: 'upkeep', href: '/settings?tab=system#checks' },
};
/** features with settings of their own: only a link */
export const LINKED = ['notify', 'filter', 'lists', 'applogin', 'bot', 'backup', 'failover', 'forward'] as const;
export type LinkedKey = (typeof LINKED)[number];
export const LINKED_HREF: Record<LinkedKey, string> = {
  notify: '/settings?tab=notifications', filter: '/settings?tab=countries', lists: '/threat-lists', applogin: '/settings?tab=apps',
  bot: '/sites', backup: '/settings?tab=backup', failover: '/settings?tab=system', forward: '/settings?tab=system',
};

export interface FeatureRequest { url: string; area: StepUpArea | null; body: Record<string, unknown> }
/** the requests that switch the chosen features on, for the endpoints their settings pages use. Detection is one setting
 *  (one request, parts that are not named stay); of the ban paths only the groups that are missing. */
export function featureRequests(chosen: readonly FeatureKey[], now: { groups: readonly string[]; wafHour: number; torId: number | null }): { keys: FeatureKey[]; req: FeatureRequest }[] {
  const on = (k: FeatureKey) => chosen.includes(k);
  const out: { keys: FeatureKey[]; req: FeatureRequest }[] = [];
  const detect = (['attack', 'decoy', 'watch'] as const).filter(on);
  if (detect.length) {
    out.push({ keys: [...detect], req: { url: '/api/detect', area: 'ban_rules',
      body: { op: 'set', ...(on('attack') ? { bots: { attack: true } } : {}), ...(on('decoy') ? { decoyPath: true } : {}), ...(on('watch') ? { watch: true } : {}) } } });
  }
  if (on('secrets')) for (const group of now.groups) out.push({ keys: ['secrets'], req: { url: '/api/ban-paths', area: 'ban_rules', body: { op: 'preset', group } } });
  if (on('country')) out.push({ keys: ['country'], req: { url: '/api/login-country', area: 'system', body: { enabled: true } } });
  if (on('tor') && now.torId !== null) out.push({ keys: ['tor'], req: { url: '/api/threat', area: null, body: { action: 'update', id: now.torId, enabled: true } } });
  if (on('waf')) out.push({ keys: ['waf'], req: { url: '/api/waf-auto', area: 'system', body: { enabled: true, hour: now.wafHour } } });
  for (const k of ['updates', 'vulns'] as const) if (on(k)) out.push({ keys: [k], req: { url: '/api/checks', area: 'system', body: { check: k, enabled: true } } });
  return out;
}
