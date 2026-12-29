// What the Sites page and Control › Updates show of the vulnerability check: every text finished on the server (times are
// never formatted in a client render). Pure apart from the clock passed in – test/vulns-ui.test.ts.
import type { T, TKey } from './i18n/index.ts';
import { countFindings, groupByPackage, SEVERITIES, type Counts, type Severity } from './vulns.ts';
import type { AppRow, CheckState } from './vulns-store.ts';

export interface VulnItem { id: string; url: string; name: string; severity: Severity; exploited: boolean; fix: string; summary: string; since: string }
export interface VulnGroup { key: string; package: string; installed: string; fix: string; exploited: boolean;
  /** one badge per severity that occurs, worst first */
  badges: { severity: Severity; text: string }[]; items: VulnItem[] }
export interface SoftwareView {
  state: 'found' | 'none' | 'pending' | 'unknown' | 'off';
  /** headline: number of findings, nothing found, not compared yet, not checkable */
  title: string;
  /** the same for one short line on the card */
  short: string;
  /** what was compared and when; null without a result */
  scope: string | null;
  /** hints below the headline: why not checkable, last check failed, list of exploited ones missing */
  notes: string[];
  counts: Counts; groups: VulnGroup[];
  badge: { text: string; title: string; tone: 'bad' | 'warn' } | null;
}

const DAY = 86400000;
/** a list of exploited vulnerabilities older than this is called out of date (it is loaded once a day) */
const KEV_OLD = 3 * DAY;
/** compared every 6 hours: "nothing found" from two missed rounds ago is no answer any more */
const RESULT_OLD = DAY / 2;
const NOT_FOUND_KEY = { not_found: 'notFound', not_node: 'notNode', unreadable: 'unreadable', timeout: 'timeout', docker: 'docker' } as const;

export function softwareView(a: AppRow | undefined, s: CheckState, kevAt: number | null, { t, f }: T, now: number, on = true): SoftwareView {
  const counts = countFindings(a?.findings ?? []);
  const base = { counts, groups: [] as VulnGroup[], badge: null, scope: null, notes: [] as string[] };
  const at = a?.checkedAt ?? null;
  const notes: string[] = on ? [] : [t('vuln.offHelp')];
  if (!on && (at === null || !a?.findings.length)) return { ...base, state: 'off', title: t('vuln.off'), short: t('vuln.off'), notes };
  // the attempt after the last result failed: the reason, and how old the result is
  const failed = s.error === 'agent' ? 'agentFailed' : s.error === 'source' && (at === null || at < (s.triedAt ?? 0)) ? 'sourceFailed' : null;
  if (a?.status === 'unknown') {
    notes.push(t(`vuln.reason.${NOT_FOUND_KEY[a.reason ?? 'unreadable']}`));
    if (at === null || !a.findings.length) return { ...base, state: 'unknown', title: t('vuln.unknown'), short: t('vuln.unknown'), notes };
    notes.push(t('vuln.kept'));
  } else if (failed) notes.push(at === null ? t(`vuln.${failed}Never` as TKey) : t(`vuln.${failed}` as TKey, { when: f.when(at) }));
  if (!a || at === null) return { ...base, state: 'pending', title: t('vuln.pending'), short: t('vuln.pending'), notes: notes.length ? notes : [t('vuln.pendingHelp')] };
  if (kevAt === null || now - kevAt > KEV_OLD) notes.push(t('vuln.kevOld'));
  const scope = a.status === 'unknown' ? t('vuln.checked', { when: f.ago(at) }) : [
    t(a.node ? 'vuln.scopeNode' : 'vuln.scope', { n: a.packages, node: a.node ?? '' }), a.skipped ? t('vuln.skipped', { n: a.skipped }) : '', a.excluded ? t('vuln.excluded', { n: a.excluded }) : '', t('vuln.checked', { when: f.ago(at) }),
  ].filter(Boolean).join(' · ');
  if (a.partial) notes.unshift(t(a.node ? 'vuln.partialNode' : 'vuln.partial'));
  const old = now - at > RESULT_OLD;
  if (old && !failed && a.status === 'ok') notes.unshift(t('vuln.old', { when: f.when(at) }));
  // nothing found, but the last look did not work, is long ago or saw no package: that is no all-clear
  if (!counts.total && (failed || old || a.partial)) {
    const title = t(failed ? 'vuln.failed' : old ? 'vuln.outdated' : 'vuln.unknown');
    return { ...base, state: 'unknown', title, short: title, scope, notes };
  }
  const groups = groupByPackage(a.findings).map((g): VulnGroup => ({
    key: `${g.package}@${g.version}`, package: g.package, installed: t('vuln.installed', { version: g.version }), exploited: g.counts.exploited > 0,
    fix: g.open === g.items.length ? t('vuln.notFixed') : g.fixed === null ? t('vuln.fixedEach') : g.open ? t('vuln.fixedSome', { open: g.open, version: g.fixed }) : t(g.items.length > 1 ? 'vuln.fixedAll' : 'vuln.fixed', { version: g.fixed }),
    badges: SEVERITIES.flatMap((sev) => {
      const n = g.items.filter((i) => i.severity === sev).length;
      return n ? [{ severity: sev, text: g.items.length === 1 ? t(`vuln.sev.${sev}`) : t('vuln.count', { n, severity: t(`vuln.sev.${sev}`) }) }] : [];
    }),
    items: g.items.map((i) => ({
      id: i.id, url: `https://osv.dev/vulnerability/${encodeURIComponent(i.id)}`, name: i.cve ?? i.id, severity: i.severity, exploited: i.exploited, summary: i.summary,
      fix: i.fixed ? t('vuln.fixed', { version: i.fixed }) : t('vuln.notFixed'),
      since: t('vuln.since', { day: f.day((i as typeof i & { firstSeen?: number }).firstSeen ?? at) }),
    })),
  }));
  return {
    counts, groups, scope, notes, state: counts.total ? 'found' : 'none', title: counts.total ? t('vuln.found', { n: f.n(counts.total) }) : t('vuln.none'),
    short: counts.total ? t('vuln.found', { n: f.n(counts.total) }) : [t('vuln.noneShort'), a.skipped ? t('vuln.skipped', { n: a.skipped }) : ''].filter(Boolean).join(' · '),
    // one that attackers already use says so on the card itself; the numbers are in the title
    badge: counts.notable ? { text: counts.exploited ? t('vuln.exploited') : t('vuln.badge', { n: counts.notable }), title: t('vuln.badgeTitle', { exploited: counts.exploited, critical: counts.critical, high: counts.high }),
      tone: counts.exploited || counts.critical ? 'bad' : 'warn' } : null,
  };
}
