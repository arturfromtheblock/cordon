// DNS failover (Settings › System › DNS failover): when the main internet line fails and the router sends everything
// out over the failover line, one A record at deSEC is pointed at the failover line's address; when the main line is
// back and stable, at the main address again. The public names of the sites are CNAMEs to that record (set once at the
// domain's own DNS provider), so this one record moves every site.
//
// Detection: the monitor asks public "what is my address" services which address its own requests leave from. With a
// router in failover mode (main line always, the second line only while the main one is down) that is the line the
// router considers alive. An answer that is neither of the two configured addresses, or answers that disagree, are
// "unclear" and never change anything. Only the two configured addresses are ever written, so a lying source can at
// worst move the record to the other own line.
//
// Pure: every function takes its inputs and `now`; nothing here reads the clock, the database or the network
// (lib/failover-desec.ts talks to deSEC and the address services, lib/failover-run.ts wires the tick). Tested in
// test/failover.test.ts.
import net from 'node:net';
import { isPrivate } from './ip-private.ts';

export type Line = 'main' | 'failover';
export type Observation = Line | 'unclear';
export type FailoverMode = 'auto' | Line;

/** seconds between two checks */
export const CHECK_MS = 30_000;
/** checks in a row that must agree before the record is changed */
export const SWITCH_AFTER = 3;
/** how long the main line must be seen without a break before the record goes back to it */
export const BACK_AFTER_MS = 10 * 60_000;
/** how often the record is read back from deSEC when nothing changes (catches a change made by hand) */
export const RECONCILE_MS = 10 * 60_000;
/** wait after a failed deSEC call: 30 s, 1 min, 2 min, then 5 min */
export const BACKOFF_MS = [30_000, 60_000, 120_000, 300_000] as const;
/** the address services, fixed: never taken from input */
export const IP_SOURCES = ['https://checkipv4.dedyn.io/', 'https://api.ipify.org/'] as const;
export const DESEC_API = 'https://desec.io/api/v1';

export interface FailoverConfig {
  enabled: boolean;
  mode: FailoverMode;
  mainIp: string;
  failoverIp: string;
  /** the zone at deSEC, e.g. acme.example.com */
  domain: string;
  /** the record's name inside the zone, e.g. edge */
  subname: string;
}

/** why the last run did not get its job done; shown in the settings, never a text from outside */
export type FailoverError = 'ip_sources' | 'dns_auth' | 'dns_not_found' | 'dns_rate' | 'dns_rejected' | 'dns_connection' | 'no_token' | 'no_secret';

export interface FailoverState {
  /** the line the record points at, as last read or written; null = unknown or an address that is neither */
  line: Line | null;
  /** the record's address as last read or written (shown to admins only) */
  dnsIp: string | null;
  dnsReadAt: number | null;
  /** the run of agreeing observations */
  streak: { line: Line; count: number; since: number } | null;
  lastCheck: number | null;
  lastObservation: Observation | null;
  lastSwitch: { at: number; to: Line; by: 'auto' | 'manual' } | null;
  error: FailoverError | null;
  errorAt: number | null;
  failures: number;
  /** no deSEC call before this time (backoff, or Retry-After of a 429) */
  retryAt: number | null;
}

export const EMPTY_STATE: FailoverState = {
  line: null, dnsIp: null, dnsReadAt: null, streak: null, lastCheck: null, lastObservation: null,
  lastSwitch: null, error: null, errorAt: null, failures: 0, retryAt: null,
};

export const DEFAULT_CONFIG: FailoverConfig = { enabled: false, mode: 'auto', mainIp: '', failoverIp: '', domain: '', subname: '' };

// ── input rules (the route checks every save with these) ──────

const LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
/** deSEC tokens: the same rule setup.sh uses for DESEC_TOKEN */
export const TOKEN_RE = /^[A-Za-z0-9_-]{20,128}$/;

/** a public IPv4 address in plain dotted form, else null */
export function publicV4(v: unknown): string | null {
  if (typeof v !== 'string') return null;
  const s = v.trim();
  if (!net.isIPv4(s) || s.split('.').some((o) => o.length > 1 && o.startsWith('0'))) return null;
  const first = Number(s.split('.')[0]);
  if (isPrivate(s) || first >= 224 || s === '255.255.255.255') return null;
  return s;
}

/** a zone name: 2–10 labels, lower case, at most 253 characters, else null */
export function zoneName(v: unknown): string | null {
  if (typeof v !== 'string') return null;
  const s = v.trim().toLowerCase().replace(/\.$/, '');
  const parts = s.split('.');
  return s.length <= 253 && parts.length >= 2 && parts.length <= 10 && parts.every((p) => LABEL.test(p)) ? s : null;
}

/** a record name inside the zone: 1–5 labels (no apex: the sites point at it by CNAME), else null */
export function subName(v: unknown): string | null {
  if (typeof v !== 'string') return null;
  const s = v.trim().toLowerCase();
  const parts = s.split('.');
  return s.length >= 1 && s.length <= 120 && parts.length <= 5 && parts.every((p) => LABEL.test(p)) ? s : null;
}

export type ConfigProblem = 'mainIp' | 'failoverIp' | 'sameIp' | 'domain' | 'subname' | 'mode' | 'token';

/**
 * Input from the browser → a clean config, or the first problem. `token`: undefined/'' = keep the stored one,
 * otherwise a new token (checked here). Turning it on needs a token (stored or new).
 */
export function checkConfig(raw: unknown, hasToken: boolean): { config: FailoverConfig; token: string | undefined } | { problem: ConfigProblem } {
  const r = raw && typeof raw === 'object' && !Array.isArray(raw) ? raw as Record<string, unknown> : {};
  const enabled = r.enabled === true;
  const mode = r.mode ?? 'auto';
  if (mode !== 'auto' && mode !== 'main' && mode !== 'failover') return { problem: 'mode' };
  let token: string | undefined;
  if (r.token !== undefined && r.token !== '') {
    if (typeof r.token !== 'string' || !TOKEN_RE.test(r.token)) return { problem: 'token' };
    token = r.token;
  }
  const empty = (v: unknown) => v === undefined || v === null || v === '';
  // switched off: incomplete values may be kept, but what is there must be valid
  const mainIp = empty(r.mainIp) && !enabled ? '' : publicV4(r.mainIp);
  if (mainIp === null) return { problem: 'mainIp' };
  const failoverIp = empty(r.failoverIp) && !enabled ? '' : publicV4(r.failoverIp);
  if (failoverIp === null) return { problem: 'failoverIp' };
  if (mainIp && mainIp === failoverIp) return { problem: 'sameIp' };
  const domain = empty(r.domain) && !enabled ? '' : zoneName(r.domain);
  if (domain === null) return { problem: 'domain' };
  const subname = empty(r.subname) && !enabled ? '' : subName(r.subname);
  if (subname === null) return { problem: 'subname' };
  if (enabled && !hasToken && token === undefined) return { problem: 'token' };
  return { config: { enabled, mode, mainIp, failoverIp, domain, subname }, token };
}

/** stored JSON → config; anything unreadable is the switched-off default (fail closed: nothing is written) */
export function parseConfig(json: string | null): FailoverConfig {
  if (!json) return { ...DEFAULT_CONFIG };
  try {
    const r = checkConfig(JSON.parse(json), true);
    return 'config' in r ? r.config : { ...DEFAULT_CONFIG };
  } catch { return { ...DEFAULT_CONFIG }; }
}

const num = (v: unknown): number | null => (typeof v === 'number' && Number.isFinite(v) ? v : null);
const isLine = (v: unknown): v is Line => v === 'main' || v === 'failover';
const ERRORS: readonly FailoverError[] = ['ip_sources', 'dns_auth', 'dns_not_found', 'dns_rate', 'dns_rejected', 'dns_connection', 'no_token', 'no_secret'];

/** stored JSON → state; unknown parts fall back to empty (an unreadable state only costs one reading of the record) */
export function parseState(json: string | null): FailoverState {
  if (!json) return { ...EMPTY_STATE };
  try {
    const r = JSON.parse(json) as Record<string, unknown>;
    const st = r.streak as Record<string, unknown> | null;
    const sw = r.lastSwitch as Record<string, unknown> | null;
    return {
      line: isLine(r.line) ? r.line : null,
      dnsIp: typeof r.dnsIp === 'string' && net.isIPv4(r.dnsIp) ? r.dnsIp : null,
      dnsReadAt: num(r.dnsReadAt),
      streak: st && isLine(st.line) && num(st.count) !== null && num(st.since) !== null ? { line: st.line, count: num(st.count) as number, since: num(st.since) as number } : null,
      lastCheck: num(r.lastCheck),
      lastObservation: isLine(r.lastObservation) || r.lastObservation === 'unclear' ? r.lastObservation as Observation : null,
      lastSwitch: sw && isLine(sw.to) && num(sw.at) !== null && (sw.by === 'auto' || sw.by === 'manual') ? { at: num(sw.at) as number, to: sw.to, by: sw.by } : null,
      error: ERRORS.includes(r.error as FailoverError) ? r.error as FailoverError : null,
      errorAt: num(r.errorAt),
      failures: Math.max(0, Math.min(1000, Math.trunc(num(r.failures) ?? 0))),
      retryAt: num(r.retryAt),
    };
  } catch { return { ...EMPTY_STATE }; }
}

// ── the decision ───────────────────────────────────────────────

/** answers of the address services (null = no usable answer) → what they show: a line only when every usable answer is
 *  the same address and that address is one of the two configured ones */
export function observe(answers: readonly (string | null)[], c: Pick<FailoverConfig, 'mainIp' | 'failoverIp'>): Observation {
  const got = answers.filter((a): a is string => typeof a === 'string' && net.isIPv4(a));
  if (!got.length || got.some((a) => a !== got[0])) return 'unclear';
  if (got[0] === c.mainIp) return 'main';
  if (got[0] === c.failoverIp) return 'failover';
  return 'unclear';
}

/** an address read from the record → the line it belongs to */
export function lineOf(ip: string | null, c: Pick<FailoverConfig, 'mainIp' | 'failoverIp'>): Line | null {
  return ip === c.mainIp ? 'main' : ip === c.failoverIp ? 'failover' : null;
}

/** the run of agreeing observations after one more; "unclear" ends it */
export function nextStreak(prev: FailoverState['streak'], obs: Observation, now: number): FailoverState['streak'] {
  if (obs === 'unclear') return null;
  if (prev && prev.line === obs) return { ...prev, count: prev.count + 1 };
  return { line: obs, count: 1, since: now };
}

/**
 * The line the record should point at now, or null = leave it as it is.
 *  - mode main/failover (set by hand): that line, always.
 *  - auto: to the failover line after SWITCH_AFTER agreeing checks; back to the main line only after it has been seen
 *    without a break for BACK_AFTER_MS (and at least SWITCH_AFTER checks). With the record on neither line (unknown or
 *    changed by hand) the first line seen SWITCH_AFTER times in a row is written.
 */
export function wanted(mode: FailoverMode, current: Line | null, streak: FailoverState['streak'], now: number): Line | null {
  if (mode !== 'auto') return mode === current ? null : mode;
  if (!streak || streak.count < SWITCH_AFTER || streak.line === current) return null;
  if (streak.line === 'main' && current === 'failover' && now - streak.since < BACK_AFTER_MS) return null;
  return streak.line;
}

/** time of the next deSEC call after the failures-th failure in a row (Retry-After wins when longer, capped at 1 h) */
export function retryAfter(failures: number, now: number, retryAfterS: number | null = null): number {
  const step = BACKOFF_MS[Math.min(Math.max(failures, 1), BACKOFF_MS.length) - 1];
  const asked = retryAfterS !== null && Number.isFinite(retryAfterS) && retryAfterS > 0 ? Math.min(retryAfterS, 3600) * 1000 : 0;
  return now + Math.max(step, asked);
}
