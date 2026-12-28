// When the stored request log is read for "sign-in from a new country" (lib/login-country.ts prefillSignIns), and what happens to
// live sign-ins meanwhile: they wait in memory and are judged once everything known is known – neither a false alarm for a
// country the log would have shown a moment later, nor a new one that goes unnoticed. A reading that fails is repeated.
// Without a site list (sites.json) there is nothing to read yet: live sign-ins count at once and the reading stays due.
// Tested in test/login-country.test.ts.
import type { DatabaseSync } from 'node:sqlite';
import { countryKey, loginCountryOn, needsPrefill, noteSignIn, prefillSignIns, type SignIn, type SiteLogin } from './login-country.ts';

export interface LearnDeps { d: () => DatabaseSync; sites: () => readonly SiteLogin[] | null; own: () => readonly string[]; now: () => number; retryMs?: number; chunk?: number }
export interface Learner {
  /** reads the request log when that is due; never two readings at once */
  learn: () => void;
  /** a successful live sign-in; safe inside the log reader's transaction */
  note: (s: SignIn) => void;
  /** end of the current reading */
  idle: () => Promise<void>;
}

export function makeLearner(o: LearnDeps): Learner {
  let running: Promise<void> | null = null, timer: ReturnType<typeof setTimeout> | null = null;
  // the first sign-in per site and country is enough, so a flood takes no memory
  const waiting = new Map<string, SignIn>();
  const later = (ms: number) => { timer ??= setTimeout(() => { timer = null; learn(); }, ms); timer.unref?.(); };
  function learn(): void {
    if (running) return;
    try {
      const sites = o.sites();
      if (!sites || !needsPrefill(o.d())) return;
      running = prefillSignIns(o.d(), sites, o.own(), o.now(), o.chunk).then(() => {
        const list = [...waiting.values()];
        waiting.clear();
        if (loginCountryOn(o.d())) for (const s of list) noteSignIn(o.d(), s, o.own(), o.now());
      }).catch((e) => {
        console.error('[sign-in] request log not read:', e instanceof Error ? e.name : 'error');
        later(o.retryMs ?? 600_000);
      }).finally(() => { running = null; });
    } catch { later(o.retryMs ?? 600_000); }
  }
  return {
    learn,
    note(s) {
      const own = o.own();
      if (!running && (!needsPrefill(o.d()) || !o.sites())) { noteSignIn(o.d(), s, own, o.now()); return; }
      const key = `${s.site}|${countryKey(s, own) ?? '?'}`;
      if (!waiting.has(key)) waiting.set(key, s);
      if (!running) later(0);   // not from here: the caller may be inside a transaction
    },
    idle: async () => { await running; },
  };
}
