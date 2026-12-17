// One run of the DNS failover (every 30 s, lib/failover-tick.ts): ask the address services, count agreeing answers,
// read the record at deSEC when its state is unknown or older than 10 minutes, write it when the decision of
// failover.ts says so. Pure apart from the injected transport: config, token, state and `now` come in, the new state and
// the switch (if any) go out – the caller stores them. Tested in test/failover-run.test.ts with a fake deSEC.
import {
  RECONCILE_MS, lineOf, nextStreak, observe, retryAfter, wanted,
  type FailoverConfig, type FailoverError, type FailoverState, type Line,
} from './failover.ts';
import { DesecError, askAddresses, readRecord, writeRecord, type Http } from './failover-desec.ts';

export interface StepResult {
  state: FailoverState;
  /** set when the record was written: the line before (null = unknown) and after */
  switched: { from: Line | null; to: Line; by: 'auto' | 'manual' } | null;
}

/**
 * `token`: the deSEC token, or an error when there is none or it cannot be opened. `force`: run the deSEC part even while
 * waiting after an error (the "Check now" button), and read the record back.
 */
export async function step(c: FailoverConfig, token: string | { error: FailoverError }, prev: FailoverState, http: Http, now: number,
  { force = false, sources }: { force?: boolean; sources?: readonly string[] } = {}): Promise<StepResult> {
  if (!c.enabled) return { state: prev, switched: null };
  const s: FailoverState = { ...prev };
  const answers = await askAddresses(http, sources);
  const obs = observe(answers, c);
  s.streak = nextStreak(prev.streak, obs, now);
  s.lastCheck = now;
  s.lastObservation = obs;
  const sourcesDown = answers.every((a) => a === null);
  if (typeof token !== 'string') return { state: { ...s, error: token.error, errorAt: now }, switched: null };
  if (!force && s.retryAt !== null && now < s.retryAt) return { state: s, switched: null };

  try {
    let exists = true;
    if (force || s.line === null || s.dnsReadAt === null || now - s.dnsReadAt >= RECONCILE_MS) {
      const records = await readRecord(http, token, c.domain, c.subname);
      exists = records !== null;
      s.dnsIp = records && records.length === 1 ? records[0] : records?.[0] ?? null;
      s.line = records && records.length === 1 ? lineOf(records[0], c) : null;
      s.dnsReadAt = now;
    }
    const target = wanted(c.mode, s.line, s.streak, now);
    let switched: StepResult['switched'] = null;
    if (target) {
      const ip = target === 'main' ? c.mainIp : c.failoverIp;
      await writeRecord(http, token, c.domain, c.subname, ip, exists);
      switched = { from: s.line, to: target, by: c.mode === 'auto' ? 'auto' : 'manual' };
      s.line = target;
      s.dnsIp = ip;
      s.dnsReadAt = now;
      s.lastSwitch = { at: now, to: target, by: switched.by };
    }
    return { state: { ...s, error: sourcesDown ? 'ip_sources' : null, errorAt: sourcesDown ? now : null, failures: 0, retryAt: null }, switched };
  } catch (e) {
    const category: FailoverError = e instanceof DesecError ? e.category : 'dns_connection';
    const failures = s.failures + 1;
    const ra = e instanceof DesecError ? e.retryAfter : null;
    return { state: { ...s, error: category, errorAt: now, failures, retryAt: retryAfter(failures, now, ra) }, switched: null };
  }
}
