// The site form's working copy of one site (components/SiteForm.tsx, components/SiteWizard.tsx): every value as the
// inputs hold it (numbers as text), the values of a new site, and the way back to the shape /api/sites expects. Pure and
// without node modules, so the browser can load it; lib/sites.ts is imported for types only (it needs node:net).
import type { Site, SiteIngest, SiteSpecial } from './sites.ts';
import { AUTH_FAIL_DEFAULT } from './auth-fail.ts';
import { HEADERS_DEFAULT, WAF_SETS, type SiteHeaders, type WafException, type WafSet } from './waf-sets.ts';
import { BOT_DEFAULT, type BotMode } from './bot-check.ts';

export interface SpecialDraft { path: string; kind: SiteSpecial['kind']; maxBodyMB: string; timeoutS: string }
export interface IngestDraft { enabled: boolean; hostname: string; paths: string[]; bodyMB: string; rate: string; allow: string[] }
export interface Draft {
  id: string; enabled: boolean; domains: string[]; upstream: string; profile: Site['profile']; waf: Site['waf']; maxBodyMB: string;
  cert: Site['cert']; authPaths: string[]; authFail: number[]; hiddenPaths: string[]; healthPath: string; special: SpecialDraft[];
  wafSets: WafSet[]; wafTextArgs: string[]; wafRawBodyPaths: string[]; wafExceptions: WafException[]; headers: SiteHeaders; ingest: IngestDraft | null;
  uaRules: boolean; botMode: BotMode; botTtlH: string; botSkip: string[]; lanOnly: boolean; htmlNoCache: boolean;
}

export const NEW_INGEST: Readonly<IngestDraft> = { enabled: true, hostname: '', paths: ['/api/ingest'], bodyMB: '4', rate: '5', allow: [''] };

/** a new site (the id is filled in by the form: "main" for the first one) */
export const NEW_DRAFT: Readonly<Draft> = {
  id: '', enabled: true, domains: [''], upstream: '', profile: 'generic', waf: 'on', maxBodyMB: '25', cert: 'shared',
  authPaths: ['/login'], authFail: [...AUTH_FAIL_DEFAULT], hiddenPaths: [], healthPath: '/', special: [],
  wafSets: [], wafTextArgs: [], wafRawBodyPaths: [], wafExceptions: [], headers: { ...HEADERS_DEFAULT }, ingest: null,
  uaRules: true, botMode: BOT_DEFAULT.mode, botTtlH: String(BOT_DEFAULT.ttlH), botSkip: [], lanOnly: false, htmlNoCache: false,
};

/** a fresh copy of the new-site values: no list shared with the constant */
export const newDraft = (id = ''): Draft => ({
  ...NEW_DRAFT, id, domains: [...NEW_DRAFT.domains], authPaths: [...NEW_DRAFT.authPaths], authFail: [...NEW_DRAFT.authFail],
  hiddenPaths: [], special: [], wafSets: [], wafTextArgs: [], wafRawBodyPaths: [], wafExceptions: [], headers: { ...NEW_DRAFT.headers }, botSkip: [],
});

export const ingestDraft = (i: SiteIngest): IngestDraft => ({
  enabled: i.enabled, hostname: i.hostname, paths: [...i.paths], bodyMB: String(i.bodyMB), rate: String(i.rate), allow: [...i.allow],
});

export const toDraft = (s: Site): Draft => ({
  id: s.id, enabled: s.enabled, domains: s.domains.length ? [...s.domains] : [''], upstream: s.upstream, profile: s.profile, waf: s.waf,
  maxBodyMB: String(s.maxBodyMB), cert: s.cert, authPaths: [...s.authPaths], authFail: [...s.authFail], hiddenPaths: [...s.hiddenPaths],
  // a site read from an agent before v0.13.0 has no health path: the default
  healthPath: s.healthPath ?? '/',
  wafSets: [...s.wafSets], wafTextArgs: [...s.wafTextArgs], wafRawBodyPaths: [...s.wafRawBodyPaths],
  // a site read from an agent that does not know these fields yet has none
  wafExceptions: (s.wafExceptions ?? []).map((x) => ({ ...x })), headers: { ...HEADERS_DEFAULT, ...(s.headers ?? {}) },
  special: s.special.map((x) => ({ path: x.path, kind: x.kind, maxBodyMB: x.maxBodyMB ? String(x.maxBodyMB) : '', timeoutS: String(x.timeoutS) })),
  ingest: s.ingest ? ingestDraft(s.ingest) : null,
  // a site read from an agent before v0.14.0 has neither: user-agent rules apply, no bot check
  uaRules: s.uaRules ?? true, botMode: s.botCheck?.mode ?? BOT_DEFAULT.mode, botTtlH: String(s.botCheck?.ttlH ?? BOT_DEFAULT.ttlH),
  botSkip: [...(s.botCheck?.skipPaths ?? [])],
  // a site read from an agent before v0.19.0: reachable from anywhere
  lanOnly: s.lanOnly ?? false,
  // a site read from an agent before v1.0.1: the application decides how pages are cached
  htmlNoCache: s.htmlNoCache ?? false,
});

/** numbers typed as text: digits only → number, anything else is sent as it is (the server answers with the field) */
export const num = (v: string): number | string => (/^\d{1,6}$/.test(v.trim()) ? Number(v.trim()) : v);
export const clean = (l: string[]) => l.map((x) => x.trim()).filter(Boolean);

export function toSite(d: Draft) {
  return {
    id: d.id.trim(), enabled: d.enabled, domains: clean(d.domains).map((x) => x.toLowerCase()), upstream: d.upstream.trim(), profile: d.profile, waf: d.waf,
    maxBodyMB: num(d.maxBodyMB), cert: d.cert, authPaths: clean(d.authPaths), authFail: [...d.authFail].sort((a, b) => a - b), hiddenPaths: clean(d.hiddenPaths),
    healthPath: d.healthPath.trim() || '/',
    // always sent, also empty: a site without these fields would get the exceptions that were global before v0.11.0
    wafSets: WAF_SETS.filter((x) => d.wafSets.includes(x)), wafTextArgs: clean(d.wafTextArgs), wafRawBodyPaths: clean(d.wafRawBodyPaths),
    wafExceptions: d.wafExceptions, headers: d.headers,
    uaRules: d.uaRules, lanOnly: d.lanOnly, htmlNoCache: d.htmlNoCache, botCheck: { mode: d.botMode, ttlH: num(d.botTtlH), skipPaths: clean(d.botSkip) },
    special: d.special.filter((x) => x.path.trim()).map((x) => ({
      path: x.path.trim(), kind: x.kind, ...(x.kind !== 'download' ? { maxBodyMB: num(x.maxBodyMB) } : {}), timeoutS: num(x.timeoutS),
    })),
    ingest: d.ingest ? {
      enabled: d.ingest.enabled, hostname: d.ingest.hostname.trim().toLowerCase(), paths: clean(d.ingest.paths),
      bodyMB: num(d.ingest.bodyMB), rate: num(d.ingest.rate), allow: clean(d.ingest.allow),
    } : null,
  };
}

/** values a row gets when its kind is chosen (each kind has its own ranges: webhooks 1–16 MB and 5–120 s) */
export const KIND_DEFAULTS: Record<SpecialDraft['kind'], Pick<SpecialDraft, 'maxBodyMB' | 'timeoutS'>> = {
  upload: { maxBodyMB: '100', timeoutS: '300' },
  download: { maxBodyMB: '', timeoutS: '300' },
  webhook: { maxBodyMB: '1', timeoutS: '30' },
};

/** something was typed or changed since the form opened (the wizard asks before it throws the input away) */
export const isDirty = (d: Draft, start: Draft): boolean => JSON.stringify(toSite(d)) !== JSON.stringify(toSite(start));
