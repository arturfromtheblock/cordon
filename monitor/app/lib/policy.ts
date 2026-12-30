// Ban policy: when Fail2Ban bans and for how long. Stored by the control agent in the control folder (f2b-policy.json)
// and rendered into a Fail2Ban jail file. Without that file the defaults below apply (same values as fail2ban/jail.d/cordon.local).
import fs from 'node:fs';
import path from 'node:path';
import { CORDON_CONTROL } from './paths.ts';
import { makeT, type T } from './i18n/index.ts';
import type { Translate } from './messages.ts';

export interface JailRule { enabled: boolean; maxretry: number; findtime: number /* minutes */ }
export interface BanPolicy {
  stages: [number, number, number]; // ban length in minutes: 1st, 2nd, 3rd and every further ban
  recidive: { enabled: boolean; count: number; days: number };
  jails: Record<JailKey, JailRule>;
}
export type JailKey = 'cordon-probe' | 'cordon-notfound' | 'cordon-limit' | 'cordon-auth' | 'cordon-modsec' | 'cordon-trap' | 'cordon-decoy' | 'cordon-decoy-br';
const JAIL_SHORT = { 'cordon-probe': 'probe', 'cordon-notfound': 'notfound', 'cordon-limit': 'limit', 'cordon-auth': 'auth', 'cordon-modsec': 'modsec', 'cordon-trap': 'trap', 'cordon-decoy': 'decoy', 'cordon-decoy-br': 'decoyBr' } as const;
export const JAIL_KEYS = Object.keys(JAIL_SHORT) as JailKey[];
export interface JailInfo { key: JailKey; label: string; what: string; counts: string }
/** the jails with label, explanation and counted thing in the language of `t` */
export function jailInfo(t: T['t'] = makeT('en').t): JailInfo[] {
  return JAIL_KEYS.map((key) => ({ key, label: t(`jail.${JAIL_SHORT[key]}.label`), what: t(`jail.${JAIL_SHORT[key]}.what`), counts: t(`jail.${JAIL_SHORT[key]}.counts`) }));
}

export const DEFAULT_POLICY: BanPolicy = {
  stages: [10, 60, 1440],
  recidive: { enabled: true, count: 4, days: 7 },
  jails: {
    'cordon-probe': { enabled: true, maxretry: 10, findtime: 10 },
    'cordon-notfound': { enabled: true, maxretry: 40, findtime: 5 },
    'cordon-limit': { enabled: true, maxretry: 20, findtime: 5 },
    'cordon-auth': { enabled: true, maxretry: 5, findtime: 15 },
    'cordon-modsec': { enabled: true, maxretry: 5, findtime: 10 },
    // v0.22.0 ban paths: banned on the second request (one request alone – a link or an image on a foreign page – does not ban)
    'cordon-trap': { enabled: true, maxretry: 2, findtime: 10 },
    // v1.2.0 detection: attack tools, decoy path and decoy names; -br = asked for by a real browser
    'cordon-decoy': { enabled: true, maxretry: 1, findtime: 10 },
    'cordon-decoy-br': { enabled: true, maxretry: 2, findtime: 10 },
  },
};

export const LIMITS = { stage: [1, 525600], maxretry: [1, 1000], findtime: [1, 1440], count: [2, 20], days: [1, 90] } as const;

const int = (v: unknown) => (typeof v === 'number' ? v : typeof v === 'string' && v.trim() !== '' ? Number(v) : NaN);
function inRange(v: unknown, [lo, hi]: readonly [number, number], what: string, t: Translate): number {
  const x = int(v);
  if (!Number.isInteger(x) || x < lo || x > hi) throw new PolicyError(t('err.policy.range', { what, lo, hi }));
  return x;
}

/** Error with a message for the user (already in the language of the `t` passed to validatePolicy) */
export class PolicyError extends Error {}

/** Checks and normalises a policy coming from the browser; messages in the language of `t` (default English) */
export function validatePolicy(raw: unknown, t: Translate = makeT('en').t): BanPolicy {
  const p = (raw ?? {}) as Partial<BanPolicy>;
  const s = Array.isArray(p.stages) ? p.stages : [];
  const stages = [0, 1, 2].map((i) => inRange(s[i], LIMITS.stage, t('err.policy.banLength', { n: i + 1 }), t)) as [number, number, number];
  if (stages[1] < stages[0] || stages[2] < stages[1]) throw new PolicyError(t('err.policy.order'));
  const r = (p.recidive ?? {}) as Partial<BanPolicy['recidive']>;
  const recidive = { enabled: r.enabled !== false, count: inRange(r.count, LIMITS.count, t('err.policy.count'), t), days: inRange(r.days, LIMITS.days, t('err.policy.days'), t) };
  const jails = {} as Record<JailKey, JailRule>;
  for (const j of jailInfo(t)) {
    // a policy saved before a jail existed (cordon-trap, cordon-decoy) has no entry for it – the jail keeps its default
    const x = ((p.jails ?? {}) as Record<string, Partial<JailRule>>)[j.key] ?? DEFAULT_POLICY.jails[j.key];
    jails[j.key] = { enabled: x.enabled !== false, maxretry: inRange(x.maxretry, LIMITS.maxretry, t('err.policy.attempts', { label: j.label }), t), findtime: inRange(x.findtime, LIMITS.findtime, t('err.policy.minutes', { label: j.label }), t) };
  }
  return { stages, recidive, jails };
}

export function readPolicy(): { policy: BanPolicy; custom: boolean; savedAt: string | null; by: string | null } {
  try {
    const raw = JSON.parse(fs.readFileSync(path.join(CORDON_CONTROL, 'f2b-policy.json'), 'utf8'));
    return { policy: validatePolicy(raw.policy), custom: true, savedAt: raw.savedAt ?? null, by: raw.by ?? null };
  } catch {
    return { policy: DEFAULT_POLICY, custom: false, savedAt: null, by: null };
  }
}

/** "10 min", "1 hour", "1 day", "3 days", "2 weeks" (German: "10 Min.", "1 Stunde", …) */
export function fMinutes(m: number, t: T['t'] = makeT('en').t): string {
  const u = (v: number, one: 'policy.week' | 'policy.day' | 'policy.hour') => t(v === 1 ? one : (`${one}s` as 'policy.weeks' | 'policy.days' | 'policy.hours'), { n: v });
  if (m % 10080 === 0) return u(m / 10080, 'policy.week');
  if (m % 1440 === 0) return u(m / 1440, 'policy.day');
  if (m % 60 === 0) return u(m / 60, 'policy.hour');
  if (m > 120) return t('policy.hm', { h: Math.floor(m / 60), m: m % 60 });
  return t('policy.min', { n: m });
}

/** Length of a ban for display: "permanent", "temporary" (length unknown) or the duration */
export function banLevelLabel(bantime: number | null, kind: 'temporary' | 'permanent' | 'manual', t: T['t'] = makeT('en').t): string {
  if (kind !== 'temporary' || (bantime !== null && bantime < 0)) return t('policy.levelPermanent');
  if (bantime === null) return t('policy.levelTemporary');
  return fMinutes(Math.max(1, Math.round(bantime / 60)), t);
}

/** Stage of a running ban (0, 1, 2) from its length in seconds; null when unknown */
export function stageOf(bantimeSec: number | null, p: BanPolicy): number | null {
  if (bantimeSec === null || bantimeSec < 0) return null;
  const m = bantimeSec / 60;
  let best = 0;
  p.stages.forEach((s, i) => { if (Math.abs(s - m) < Math.abs(p.stages[best] - m)) best = i; });
  return best;
}
