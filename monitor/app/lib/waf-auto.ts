// The nightly update of the nginx/WAF image (Settings › System, Control › Updates), dashboard side: the agent's report,
// checked, and what the pages show. The agent decides when it is due (control/waf-auto.mjs), deploy.sh does the work. Pure:
// `now` is a parameter, times are formatted on the server.
import type { T, TKey } from './i18n/index.ts';

const MIN = 60000;
/** after a failure that may pass (PASSING in control/waf-auto.mjs) the agent tries again an hour later; only when that did not help
 *  either it is a problem */
export const RETRY_GRACE_MS = 90 * MIN;

/** results of deploy.sh other than ok (WAF_CODES in control/waf-auto.mjs) */
const FAIL_KEY = {
  signature: 'waf.fail.signature', unchecked: 'waf.fail.unchecked', older: 'waf.fail.older', settings: 'waf.fail.settings', changes: 'waf.fail.changes',
  build: 'waf.fail.build', notrial: 'waf.fail.notrial', trial: 'waf.fail.trial', switch: 'waf.fail.switch', down: 'waf.fail.down', other: 'waf.fail.other',
} as const satisfies Record<string, TKey>;
export type WafFailCode = keyof typeof FAIL_KEY;
const PASSING: ReadonlySet<string> = new Set(['unchecked', 'signature', 'build', 'notrial']);
/** results after which nobody can say that the proxy still runs */
const UNSURE: ReadonlySet<string> = new Set(['down', 'other']);
export const wafKeepsKey = (code: unknown): TKey => (typeof code !== 'string' || UNSURE.has(code) || !Object.hasOwn(FAIL_KEY, code) ? 'waf.unsure' : 'waf.keeps');
export const wafFailKey = (code: unknown): TKey => FAIL_KEY[typeof code === 'string' && Object.hasOwn(FAIL_KEY, code) ? code as WafFailCode : 'other'];

export interface WafAuto {
  enabled: boolean; hour: number; log: string;
  result: { at: number; code: 'ok' | WafFailCode; from: string | null; to: string | null } | null;
}

const isObj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v);
const VERSION_RE = /^[A-Za-z0-9._+-]{1,40}$/;
const version = (v: unknown) => (typeof v === 'string' && VERSION_RE.test(v) ? v : null);

/** the `waf` part of the agent's update status; null = an agent without it (before 1.1.3) or nothing usable */
export function parseWafAuto(j: unknown): WafAuto | null {
  if (!isObj(j) || typeof j.enabled !== 'boolean' || !Number.isInteger(j.hour) || (j.hour as number) < 0 || (j.hour as number) > 23) return null;
  const r = isObj(j.result) ? j.result : null;
  const at = typeof r?.at === 'string' ? Date.parse(r.at) : NaN;
  const code = r?.code === 'ok' ? 'ok' as const : typeof r?.code === 'string' && Object.hasOwn(FAIL_KEY, r.code) ? r.code as WafFailCode : 'other';
  return { enabled: j.enabled, hour: j.hour as number, log: typeof j.log === 'string' ? j.log.slice(-20000) : '',
    result: r && Number.isFinite(at) ? { at, code, from: version(r.from), to: version(r.to) } : null };
}

/** "1.30.9+crs4.32.0" → "1.30.9 · CRS 4.32.0"; other versions stay as they are */
export function wafVersion(v: string): string {
  const m = v.match(/^(.+)\+crs(.+)$/);
  return m ? `${m[1]} · CRS ${m[2]}` : v;
}
/** "in use → newer"; the nginx version is named once when only the rules are newer */
export function wafVersionStep(from: string, to: string): string {
  const a = from.match(/^(.+)\+crs(.+)$/), b = to.match(/^(.+)\+crs(.+)$/);
  return a && b && a[1] === b[1] && a[2] !== b[2] ? `${wafVersion(from)} → ${b[2]}` : `${wafVersion(from)} → ${wafVersion(to)}`;
}

/** did the last run fail in a way someone should know about? null = no result, or it is tried again shortly */
export function wafFailed(w: WafAuto | null, now: number): boolean | null {
  const r = w?.result;
  if (!r) return null;
  if (PASSING.has(r.code) && now - r.at < RETRY_GRACE_MS) return null;
  return r.code !== 'ok';
}

export interface WafAutoView { enabled: boolean; hour: number; tone: 'ok' | 'bad' | 'neutral'; state: string; last: string | null; failed: boolean; log: string | null }

export function wafAutoView(w: WafAuto, { t, f }: T): WafAutoView {
  const r = w.result;
  const failed = !!r && r.code !== 'ok';
  const last = !r ? null : r.code === 'ok'
    ? t(r.to ? 'waf.last.ok' : 'waf.last.okPlain', { when: f.when(r.at), version: r.to ? (r.from ? wafVersionStep(r.from, r.to) : wafVersion(r.to)) : '' })
    : t('waf.last.failed', { when: f.when(r.at), reason: t(wafFailKey(r.code)), then: t(wafKeepsKey(r.code)) });
  return { enabled: w.enabled, hour: w.hour, failed, last, tone: failed ? 'bad' : w.enabled ? 'ok' : 'neutral',
    state: w.enabled ? t('waf.state.on', { hour: hourText(w.hour) }) : t('waf.state.off'), log: failed && w.log.trim() ? w.log.trim() : null };
}

/** 4 → "04:00" */
export const hourText = (h: number): string => `${String(h).padStart(2, '0')}:00`;
