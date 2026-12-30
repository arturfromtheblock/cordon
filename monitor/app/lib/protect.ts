// Attack protection: checks of the setting and the decision of the automatic. The agent (monitor/control/protect.mjs) checks
// the setting again before it writes it – same rules, order and messages; shared cases in test/fixtures/protect-cases.json.
// Pure – tested in test/protect.test.ts.
import type { TKey, Vars } from './i18n/index.ts';
import { AUTO_MIN, DROP_MODES, MAX_SKIP, MINUTES_MAX, MINUTES_MIN, PROTECT_DEFAULT, RATE_MAX, RATE_MIN, type DropMode, type ProtectSet } from './protect-limits.ts';

/** a rule violation; `message` is neutral English text (protectMessage translates it) */
export class ProtectError extends Error {}
const err = (message: string) => new ProtectError(message);

const SITE_ID = /^[a-z][a-z0-9-]{0,30}$/;
const ISO_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?Z$/;
const isObj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v);
const isDrop = (v: unknown): v is DropMode => (DROP_MODES as readonly unknown[]).includes(v);

/** the whole setting → clean copy; throws ProtectError */
export function checkProtect(raw: unknown): ProtectSet {
  if (!isObj(raw)) throw err('Settings missing');
  if (typeof raw.auto !== 'boolean' || !isDrop(raw.drop)) throw err('Invalid setting');
  const n = raw.perMinute;
  if (!Number.isInteger(n) || (n as number) < RATE_MIN || (n as number) > RATE_MAX) throw err(`Requests per minute: ${RATE_MIN}–${RATE_MAX}`);
  const s = raw.skipSites;
  if (!Array.isArray(s) || s.length > MAX_SKIP || s.some((x) => typeof x !== 'string' || !SITE_ID.test(x))) throw err('Invalid list of sites');
  return { auto: raw.auto, perMinute: n as number, skipSites: [...new Set(s as string[])].sort(), drop: raw.drop };
}
export function checkMinutes(v: unknown): number | null {
  if (v === null) return null;
  if (!Number.isInteger(v) || (v as number) < MINUTES_MIN || (v as number) > MINUTES_MAX) throw err(`Duration: ${MINUTES_MIN}–${MINUTES_MAX} minutes`);
  return v as number;
}

const RULES: [RegExp, TKey, ((m: RegExpExecArray) => Vars)?][] = [
  [/^Requests per minute: (\d+)–(\d+)$/, 'prot.err.rate', (m) => ({ min: m[1], max: m[2] })],
  [/^Duration: (\d+)–(\d+) minutes$/, 'prot.err.minutes', (m) => ({ min: m[1], max: m[2] })],
  [/^(?:Settings missing|Invalid setting|Invalid list of sites)$/, 'prot.err.setting'],
];
/** messages of the checks here and in the agent → the person's language; unknown text is shown as it is */
export function protectMessage(message: unknown, t: (key: TKey, vars?: Vars) => string): string {
  if (typeof message !== 'string' || !message) return t('prot.err.setting');
  for (const [re, key, vars] of RULES) {
    const m = re.exec(message);
    if (m) return t(key, vars?.(m));
  }
  return message.slice(0, 300);
}

export interface Attack { since: string; until: string | null; auto: boolean; by: string | null }
export interface ProtectView {
  set: ProtectSet;
  attack: Attack | null;
  /** switched off by hand: the automatic waits until then */
  pausedUntil: string | null;
  dropping: { on: boolean; running: boolean; failed: boolean; held: boolean; networks: number | null; busy: number | null };
  updated: string | null; updatedBy: string | null;
}
const iso = (v: unknown) => (typeof v === 'string' && ISO_RE.test(v) && !Number.isNaN(Date.parse(v)) ? v : null);
const text = (v: unknown) => (typeof v === 'string' && v ? v.slice(0, 200) : null);

/** the agent's answer, or protect.json itself → what the dashboard works with; null when it is no such setting. An attack
 *  mode whose time is up counts as off. */
export function cleanProtect(raw: unknown, now: number): ProtectView | null {
  let set: ProtectSet;
  try { set = checkProtect(raw); } catch { return null; }
  const r = raw as Record<string, unknown>;
  const a = isObj(r.attack) ? r.attack : null, since = iso(a?.since), until = iso(a?.until);
  const on = !!a && !!since && (a.until === null || (!!until && now < Date.parse(until)));
  const p = iso(r.pausedUntil);
  const d = isObj(r.dropping) ? r.dropping : {}, f = isObj(d.figures) ? d.figures : {};
  const count = (v: unknown) => (Number.isInteger(v) && (v as number) >= 0 ? (v as number) : null);
  return {
    set, attack: on ? { since: since!, until, auto: a!.auto === true, by: text(a!.by) } : null,
    pausedUntil: p && Date.parse(p) > now ? p : null,
    dropping: { on: d.on === true, running: d.running === true, failed: d.failed === true, held: d.held === true, networks: count(f.networks), busy: count(f.busy) },
    updated: iso(r.updated), updatedBy: text(r.updatedBy),
  };
}
export const protectDefaultView = (): ProtectView => ({
  set: { ...PROTECT_DEFAULT, skipSites: [] }, attack: null, pausedUntil: null, dropping: { on: false, running: false, failed: false, held: false, networks: null, busy: null }, updated: null, updatedBy: null,
});

/** one look every CHECK_MS; the attack mode comes after HOT_CHECKS looks in a row at or above the threshold */
export const CHECK_MS = 10000, HOT_CHECKS = 2;
/** a running automatic attack mode is renewed at most this often */
export const RENEW_MS = 60000;
/**
 * What the automatic does with the requests of the last minute. `hot` = looks in a row at or above the threshold.
 * The attack mode stays while at least half the threshold keeps coming and otherwise ends by itself (AUTO_MIN).
 */
export function decide(v: ProtectView, perMinute: number, hot: number, now: number): { act: 'start' | 'renew' | null; hot: number } {
  if (!v.set.auto) return { act: null, hot: 0 };
  const next = perMinute >= v.set.perMinute ? hot + 1 : 0;
  if (v.attack) {
    const left = v.attack.until === null ? Infinity : Date.parse(v.attack.until) - now;
    return { act: v.attack.auto && perMinute >= v.set.perMinute / 2 && left <= AUTO_MIN * 60000 - RENEW_MS ? 'renew' : null, hot: next };
  }
  return { act: next >= HOT_CHECKS && !v.pausedUntil ? 'start' : null, hot: next };
}
