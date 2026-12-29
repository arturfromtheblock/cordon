// The steps of the new-site wizard (components/SiteWizard.tsx) and which step owns which field, so an error the server
// names by field ("domains", "ingest.hostname", …) leads to the right step. Pure, no imports beyond the draft.
import { NEW_DRAFT, newDraft, type Draft } from './site-draft.ts';

export const STEPS = ['basics', 'app', 'login', 'paths', 'cert', 'ingest', 'review'] as const;
export type StepKey = (typeof STEPS)[number];

/** every field of a site the server can name in an error, by step */
const OWNER: Record<string, Exclude<StepKey, 'review'>> = {
  id: 'basics', kind: 'basics', domains: 'basics', upstream: 'basics', lanOnly: 'basics',
  profile: 'app', waf: 'app', wafSets: 'app', wafTextArgs: 'app', wafRawBodyPaths: 'app', wafExceptions: 'app', methods: 'app',
  authPaths: 'login', authFail: 'login', botCheck: 'login', uaRules: 'login', login: 'login',
  maxBodyMB: 'paths', healthPath: 'paths', hiddenPaths: 'paths', special: 'paths',
  cert: 'cert', headers: 'cert', htmlNoCache: 'cert',
  ingest: 'ingest',
};
export const SITE_FIELDS: readonly string[] = Object.keys(OWNER);

/** the step of a field; ingest.* belongs to the ingest step; anything else (enabled, a general error) to the review */
export function fieldStep(field: string): StepKey {
  if (field.startsWith('ingest.')) return 'ingest';
  return OWNER[field] ?? 'review';
}

/** the settings a step keeps folded under "More settings" */
export const ADVANCED: Partial<Record<StepKey, readonly (keyof Draft)[]>> = {
  app: ['wafTextArgs', 'wafRawBodyPaths'],
  login: ['botTtlH', 'botSkip'],
  paths: ['hiddenPaths', 'special'],
};
const ADVANCED_FIELD: Partial<Record<keyof Draft, string>> = { botTtlH: 'botCheck', botSkip: 'botCheck' };

/** the folded part opens by itself when one of its values differs from a new site's or the error is there */
export function advancedOpen(step: StepKey, d: Draft, errField: string | null): boolean {
  for (const k of ADVANCED[step] ?? []) {
    if (JSON.stringify(d[k]) !== JSON.stringify(NEW_DRAFT[k])) return true;
    if (errField && errField === (ADVANCED_FIELD[k] ?? k)) return true;
  }
  return false;
}

/** the step that holds each value of the working copy */
const DRAFT_STEP: Record<keyof Draft, StepKey> = {
  id: 'basics', domains: 'basics', upstream: 'basics', lanOnly: 'basics',
  profile: 'app', waf: 'app', wafSets: 'app', wafTextArgs: 'app', wafRawBodyPaths: 'app', wafExceptions: 'app', methods: 'app',
  authPaths: 'login', authFail: 'login', botMode: 'login', botTtlH: 'login', botSkip: 'login', uaRules: 'login', loginMode: 'login', loginFree: 'login', loginPaths: 'login',
  maxBodyMB: 'paths', healthPath: 'paths', hiddenPaths: 'paths', special: 'paths',
  cert: 'cert', headers: 'cert', htmlNoCache: 'cert', ingest: 'ingest', enabled: 'review',
};

/** what "Next" on a step lets the server check: this and the earlier steps as entered, every later step with the
 *  values of a new site. The server names only the first error and does not check in step order – so a value
 *  entered in a later step (after "Change" on the review) cannot hide an error of this one. */
export function upToStep(d: Draft, step: StepKey): Draft {
  const at = STEPS.indexOf(step);
  const fresh = newDraft(d.id);
  const out = { ...d } as Record<keyof Draft, unknown>;
  for (const k of Object.keys(DRAFT_STEP) as (keyof Draft)[]) if (STEPS.indexOf(DRAFT_STEP[k]) > at) out[k] = fresh[k];
  return out as unknown as Draft;
}
