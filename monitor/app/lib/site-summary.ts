// The values of a site as short text, group by group: the review of the new-site wizard and the overview of the edit view
// (components/site-form/Summary.tsx). Optional lists appear only when they hold something. Pure – tested in
// test/site-sections.test.ts.
import type { T } from './i18n/index.ts';
import type { BotState } from './ua-rules-run.ts';
import { clean, type Draft } from './site-draft.ts';
import { EXTRA_METHODS } from './site-methods.ts';
import { WAF_SETS } from './waf-sets.ts';

/** label, value, and whether the value is set in monospace (paths, names, codes) */
export type SummaryRow = [label: string, value: string, mono?: boolean];
export type SummaryGroup = 'basics' | 'app' | 'login' | 'bots' | 'paths' | 'cert' | 'ingest';

export function siteSummary(d: Draft, { t, f }: Pick<T, 't' | 'f'>): Record<SummaryGroup, SummaryRow[]> {
  const list = (v: string[]) => clean(v).join(', ') || t('wizard.none');
  const onOff = (b: boolean) => t(b ? 'wizard.on' : 'wizard.off');
  const opt = (show: boolean, ...row: SummaryRow): SummaryRow[] => (show ? [row] : []);
  const has = (v: string[]) => clean(v).length > 0;
  const special = d.special.filter((x) => x.path.trim());
  return {
    basics: [
      [t('sites.domains'), list(d.domains), true], [t('sites.upstream'), d.upstream || '–', true], [t('sites.id'), d.id || '–', true],
      [t('sites.lanOnly'), onOff(d.lanOnly)],
    ],
    app: [
      [t('sites.profile'), t(`sites.profile.${d.profile}`)], [t('sites.wafMode'), t(`sites.waf.${d.waf}`)],
      [t('sites.methods'), EXTRA_METHODS.filter((m) => d.methods.includes(m)).join(', ') || t('wizard.none')],
      [t('sites.wafX'), WAF_SETS.filter((x) => d.wafSets.includes(x)).map((x) => t(x === 'nextjs' ? 'sites.wafSet.nextjs' : 'sites.wafSet.betterAuth')).join(', ') || t('wizard.none')],
      ...opt(has(d.wafTextArgs), t('sites.wafTextArgs'), list(d.wafTextArgs), true),
      ...opt(has(d.wafRawBodyPaths), t('sites.wafRawBody'), list(d.wafRawBodyPaths), true),
      ...opt(d.wafExceptions.length > 0, t('sites.wafExc'), f.n(d.wafExceptions.length)),
    ],
    login: [
      [t('sites.login'), t(`sites.login.${d.loginMode}`)],
      ...opt(d.loginMode === 'all' && has(d.loginFree), t('sites.loginFree'), list(d.loginFree), true),
      ...opt(d.loginMode === 'paths', t('sites.loginPaths'), list(d.loginPaths), true),
      [t('sites.authPaths'), list(d.authPaths), true],
      [t('sites.authFail'), has(d.authPaths) && d.authFail.length ? [...d.authFail].sort((a, b) => a - b).join(', ') : t('wizard.none'), true],
    ],
    bots: [
      [t('sites.botMode'), d.botMode === 'off' ? t('wizard.off') : `${t(`sites.botMode.${d.botMode}`)} · ${t('wizard.botTtl', { n: d.botTtlH })}`],
      ...opt(d.botMode !== 'off' && has(d.botSkip), t('sites.botSkip'), list(d.botSkip), true),
      [t('sites.uaRules'), onOff(d.uaRules)],
    ],
    paths: [
      [t('sites.maxBody'), d.maxBodyMB], [t('sites.healthPath'), d.healthPath.trim() || '/', true],
      ...opt(has(d.hiddenPaths), t('sites.hiddenPaths'), list(d.hiddenPaths), true),
      ...opt(special.length > 0, t('sites.special'), `${t('wizard.specialN', { n: f.n(special.length) })}: ${special.map((x) => `${x.path.trim()} (${t(`sites.kind.${x.kind}`)}${x.kind === 'webhook' && x.open ? `, ${t('wizard.hookOpen')}` : ''})`).join(', ')}`, true),
    ],
    cert: [
      [t('sites.cert'), t(`sites.certMode.${d.cert}`)], [t('sites.frame'), t(`sites.frame.${d.headers.frame}`)],
      [t('sites.noindex'), onOff(d.headers.noindex)], [t('sites.permissions'), onOff(d.headers.permissions)], [t('sites.htmlNoCache'), onOff(d.htmlNoCache)],
    ],
    ingest: [[t('ingest.title'), d.ingest ? d.ingest.hostname.trim() || '–' : t('wizard.ingestNone'), !!d.ingest]],
  };
}

export interface SummaryNote { warn: boolean; text: string }
/** what deserves a second look: protection that is off or only logs */
export function protectionNotes(d: Draft, t: T['t'], botState: BotState): SummaryNote[] {
  return [
    ...(d.waf === 'off' ? [{ warn: true, text: t('wizard.warn.wafOff') }] : []),
    ...(d.waf === 'detect' ? [{ warn: false, text: t('wizard.warn.wafDetect') }] : []),
    ...(d.botMode !== 'off' && (botState === 'noModule' || botState === 'noKey') ? [{ warn: true, text: t(`sites.botWarn.${botState}`) }] : []),
  ];
}
