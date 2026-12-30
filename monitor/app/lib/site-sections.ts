// The sections of the edit view of one site (components/SiteForm.tsx): which section shows which field, so an error the
// server names by field opens the right one, and which sections hold changes that are not saved yet. The new-site wizard
// groups the same fields into fewer steps (lib/site-steps.ts). A new setting needs an entry there (OWNER, DRAFT_STEP);
// here only when its section is not the one of its step. Pure – tested in test/site-sections.test.ts.
import { toSite, type Draft } from './site-draft.ts';
import { fieldStep, type StepKey } from './site-steps.ts';

export const SECTIONS = ['overview', 'basics', 'firewall', 'login', 'bots', 'paths', 'cert', 'ingest', 'software'] as const;
export type SectionKey = (typeof SECTIONS)[number];

const OF_STEP: Record<StepKey, SectionKey | null> = { basics: 'basics', app: 'firewall', login: 'login', paths: 'paths', cert: 'cert', ingest: 'ingest', review: null };
const OWN: Record<string, SectionKey> = { enabled: 'basics', botCheck: 'bots', uaRules: 'bots' };

/** the section that shows a field; null = no field of the form (a general error) */
export const fieldSection = (field: string): SectionKey | null => OWN[field] ?? OF_STEP[fieldStep(field)];

/** the sections with values that differ from the saved ones, in the order of the navigation */
export function changedSections(d: Draft, saved: Draft): SectionKey[] {
  const a = toSite(d) as Record<string, unknown>, b = toSite(saved) as Record<string, unknown>;
  const hit = new Set(Object.keys(a).filter((k) => JSON.stringify(a[k]) !== JSON.stringify(b[k])).map(fieldSection));
  return SECTIONS.filter((s) => hit.has(s));
}
