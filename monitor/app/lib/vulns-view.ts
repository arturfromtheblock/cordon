// What the Sites page and Control › Updates show of the vulnerability check: every text finished on the server (times are
// never formatted in a client render). Pure apart from the clock passed in – test/vulns-ui.test.ts.
import type { T, TKey } from './i18n/index.ts';
import { countFindings, groupByPackage, isFixable, isNotable, SELF_APP, SEVERITIES, type Counts, type Severity } from './vulns.ts';
import { supportEnded } from './vulns-distro.ts';
import { UPLOAD_OLD, type Upload } from './vulns-upload.ts';
import type { AppRow, CheckState } from './vulns-store.ts';

/** fix: only when it differs from the one of the whole package */
export interface VulnItem { id: string; url: string; name: string; severity: Severity; exploited: boolean; fix: string | null; summary: string; since: string }
export interface VulnGroup { key: string; package: string;
  /** installed version · the one that fixes this (or why there is none), with what it leaves open */
  installed: string; fix: string; fixed: boolean; fixNote: string | null; exploited: boolean;
  /** "indirect, through x"; null for a direct dependency */
  via: string | null;
  /** indirect or of the system, and neither critical, high nor exploited */
  minor: boolean;
  /** one badge per severity that occurs, worst first */
  badges: { severity: Severity; text: string }[]; items: VulnItem[];
  /** how many entries are not listed (system packages only) */
  more: string | null }
/** the packages of the operating system in the container */
export interface OsView { title: string; clean: boolean; scope: string | null; notes: string[]; groups: VulnGroup[]; minorText: string | null; fix: string | null;
  /** vulnerabilities no update fixes yet: not counted */
  open: { title: string; text: string } | null }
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
  /** how the findings are spread, worst first; empty without any */
  mix: { severity: Severity; n: number; text: string }[];
  /** the packages of the app were compared and nothing is known */
  clean: boolean;
  /** the app itself was looked at (false: only the system of its container) */
  app: boolean;
  badge: { text: string; title: string; tone: 'bad' | 'warn' } | null;
  /** the lockfile uploaded for the site; warn = it should be replaced */
  upload: { text: string; warn: boolean } | null;
  os: OsView | null;
}

const DAY = 86400000;
/** a list of exploited vulnerabilities older than this is called out of date (it is loaded once a day) */
const KEV_OLD = 3 * DAY;
/** compared every 6 hours: "nothing found" from two missed rounds ago is no answer any more */
const RESULT_OLD = DAY / 2;
/** names in a note: more than this are only counted */
const MAX_NAMES = 12;
/** a system nobody updates has hundreds of entries: the worst ones per package, and the names of packages without a fix */
const MAX_OS_ITEMS = 20, MAX_OPEN = 60;

function uploadView(u: Upload | undefined, a: AppRow | undefined, { t, f }: T, now: number): SoftwareView['upload'] {
  if (!u) return null;
  const vars = { file: u.file, day: f.day(u.at) };
  // looked at since the upload? Until then the row still tells about the file before
  const s = a?.upload?.at === u.at ? a.upload : null;
  if (!s || s.state === 'waiting') return { text: t('vuln.up.waiting', vars), warn: false };
  if (s.state === 'stale') return { text: t('vuln.up.stale', vars), warn: true };
  if (s.state === 'unneeded') return { text: t('vuln.up.unneeded', vars), warn: false };
  return !s.checked && now - u.at > UPLOAD_OLD ? { text: t('vuln.up.old', vars), warn: true } : { text: t('vuln.up.used', vars), warn: false };
}

const NOT_FOUND_KEY = { not_found: 'notFound', not_node: 'notNode', unreadable: 'unreadable', timeout: 'timeout', docker: 'docker' } as const;

const badgeOf = (counts: Counts, t: T['t']): SoftwareView['badge'] =>
  // one that attackers already use says so on the card itself; the numbers are in the title
  (counts.notable ? { text: counts.exploited ? t('vuln.exploited') : t('vuln.badge', { n: counts.notable }), title: t('vuln.badgeTitle', { exploited: counts.exploited, critical: counts.critical, high: counts.high }),
    tone: counts.exploited || counts.critical ? 'bad' : 'warn' } : null);

const mixOf = (list: readonly { severity: Severity }[], t: T['t']): SoftwareView['mix'] => SEVERITIES.flatMap((severity) => {
  const n = list.filter((x) => x.severity === severity).length;
  return n ? [{ severity, n, text: t('vuln.count', { n, severity: t(`vuln.sev.${severity}`) }) }] : [];
});

function groupsOf(list: AppRow['findings'], at: number, { t, f }: T, os = false): VulnGroup[] {
  const max = os ? MAX_OS_ITEMS : Infinity;
  return groupByPackage(list).map((g): VulnGroup => ({
    key: `${g.package}@${g.version}`, package: g.package, installed: g.version, exploited: g.counts.exploited > 0,
    via: g.items[0].via === undefined ? null : g.items[0].via ? t('vuln.via', { name: g.items[0].via }) : t('vuln.viaPlain'),
    minor: (os || g.items[0].via !== undefined) && !g.items.some(isNotable),
    fix: g.fixed ?? t(g.open === g.items.length ? 'vuln.noFix' : 'vuln.eachFix'), fixed: g.fixed !== null, fixNote: g.open && g.open < g.items.length ? t('vuln.openSome', { n: g.open }) : null,
    badges: SEVERITIES.flatMap((sev) => {
      const n = g.items.filter((i) => i.severity === sev).length;
      return n ? [{ severity: sev, text: g.items.length === 1 ? t(`vuln.sev.${sev}`) : t('vuln.count', { n, severity: t(`vuln.sev.${sev}`) }) }] : [];
    }),
    more: g.items.length > max ? t('vuln.os.more', { n: g.items.length - max }) : null,
    items: g.items.slice(0, max).map((i) => ({
      id: i.id, url: `https://osv.dev/vulnerability/${encodeURIComponent(i.id)}`, name: i.cve ?? i.id, severity: i.severity, exploited: i.exploited, summary: i.summary,
      fix: g.open === g.items.length || (i.fixed !== null && i.fixed === g.fixed) ? null : i.fixed ? t('vuln.fixed', { version: i.fixed }) : t('vuln.noFix'),
      since: t('vuln.since', { day: f.day((i as typeof i & { firstSeen?: number }).firstSeen ?? at) }),
    })),
  }));
}

/** the system of the container; `state`: what it means for the headline when nothing is found */
function osView(a: AppRow, s: CheckState, T_: T, now: number): { view: OsView; counted: AppRow['findings']; state: 'ok' | 'ended' | 'failed' | 'old' | 'pending' | 'none' } | null {
  const { t, f } = T_;
  const o = a.os;
  if (!o) return null;
  const name = [o.name, o.version].filter(Boolean).join(' ');
  const view: OsView = { title: t('vuln.os.title', { name }), clean: false, scope: null, notes: [], groups: [], minorText: null, fix: null, open: null };
  if (o.state !== 'ok') return { view: { ...view, notes: [t(`vuln.os.${o.state}`, { name })] }, counted: [], state: 'none' };
  const failed = s.error === 'source' && (o.at === null || o.at < (s.triedAt ?? 0));
  if (o.at === null) return { view: { ...view, notes: [t(failed ? 'vuln.sourceFailedNever' : 'vuln.os.pending')] }, counted: [], state: failed ? 'failed' : 'pending' };
  const ended = supportEnded(o.id, o.version, now), old = now - o.at > RESULT_OLD;
  if (ended) view.notes.push(t('vuln.os.ended', { name }));
  if (failed) view.notes.push(t('vuln.sourceFailed', { when: f.when(o.at) }));
  else if (old && a.status === 'ok') view.notes.push(t('vuln.old', { when: f.when(o.at) }));
  view.clean = !a.osFindings.some(isFixable) && !ended && !failed && !old;
  // the time of the check once, when both were compared together
  const ago = f.ago(o.at), same = a.checkedAt !== null && f.ago(a.checkedAt) === ago;
  view.scope = [t('vuln.scope', { n: o.packages }), same ? '' : t('vuln.checked', { when: ago })].filter(Boolean).join(' · ');
  const counted = a.osFindings.filter(isFixable), open = groupByPackage(a.osFindings.filter((x) => !isFixable(x)));
  view.groups = groupsOf(counted, o.at, T_, true);
  const minor = view.groups.filter((g) => g.minor).length;
  if (minor) view.minorText = t('vuln.os.minor', { n: minor });
  if (counted.some((x) => x.fixed !== null)) view.fix = t(a.app === SELF_APP ? 'vuln.selfFix' : 'vuln.os.fix');
  if (open.length) {
    const more = open.length - MAX_OPEN, n = open.reduce((x, g) => x + g.items.length, 0);
    view.open = { title: t('vuln.os.open', { n }), text: open.slice(0, MAX_OPEN).map((g) => `${g.package} (${f.n(g.items.length)})`).join(', ') + (more > 0 ? ` … (+${more})` : '') };
  }
  return { view, counted, state: ended ? 'ended' : failed ? 'failed' : old ? 'old' : 'ok' };
}

/** the packages of the app, and with them those of the system it runs on */
export function softwareView(a: AppRow | undefined, s: CheckState, kevAt: number | null, T_: T, now: number, on = true, uploaded?: Upload): SoftwareView {
  const { t, f } = T_;
  const v = appView(a, s, kevAt, T_, now, on, uploaded);
  const os = a ? osView(a, s, T_, now) : null;
  if (!a || !os || (v.state === 'off' && !os.counted.length)) return v;
  const shown = [...(v.groups.length ? a.findings : []), ...os.counted], counts = countFindings(shown);
  const onlyOs = a.status === 'unknown' && a.reason === 'not_node';
  // why the app itself was not checked is no failure here, only the system counts
  const notes = (onlyOs ? [...(on ? [] : [t('vuln.offHelp')]), t('vuln.os.only')] : [...v.notes]);
  if (onlyOs && a.os?.at != null && (kevAt === null || now - kevAt > KEV_OLD)) notes.push(t('vuln.kevOld'));
  if (onlyOs && s.error === 'agent') notes.push(a.os?.at == null ? t('vuln.agentFailedNever') : t('vuln.agentFailed', { when: f.when(a.os.at) }));
  if (a.status === 'unknown' && !onlyOs && !v.groups.length && a.os?.at != null) notes.push(t('vuln.kept'));
  const view = { ...os.view, notes: os.view.notes.filter((n) => !notes.includes(n)) };
  const merged: SoftwareView = { ...v, counts, notes, mix: mixOf(shown, t), app: !onlyOs, os: view, badge: badgeOf(counts, t) };
  const as = (state: SoftwareView['state'], title: string, short = title): SoftwareView => ({ ...merged, state, title, short });
  if (counts.total) { const title = t('vuln.found', { n: f.n(counts.total) }); return as('found', title); }
  if (!onlyOs && v.state !== 'none') return merged;
  // nothing found: only an all-clear when the system was looked at as well, and a system without updates has none
  if (os.state === 'ended') return as('unknown', t('vuln.os.endedShort'));
  if (os.state === 'failed' || (onlyOs && s.error === 'agent')) return as('unknown', t('vuln.failed'));
  if (os.state === 'old') return as('unknown', t('vuln.outdated'));
  if (!onlyOs) return merged;
  return os.state === 'ok' ? as('none', t('vuln.none'), t('vuln.noneShort')) : os.state === 'pending' ? as('pending', t('vuln.pending')) : as('unknown', t('vuln.unknown'));
}

function appView(a: AppRow | undefined, s: CheckState, kevAt: number | null, T_: T, now: number, on: boolean, uploaded: Upload | undefined): SoftwareView {
  const { t, f } = T_;
  const upload = uploadView(uploaded, a, T_, now);
  const counts = countFindings(a?.findings ?? []);
  const base = { counts, groups: [] as VulnGroup[], badge: null, scope: null, notes: [] as string[], upload, os: null, mix: [], clean: false, app: true };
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
  if (a.status === 'ok') {
    if (a.lock && a.lock.state !== 'ok') notes.push(t(`vuln.lock.${a.lock.state}`, { file: a.lock.file }));
    if (a.missing.length) {
      const more = a.missing.length - MAX_NAMES;
      notes.push(t('vuln.missing', { names: a.missing.slice(0, MAX_NAMES).join(', ') + (more > 0 ? ` … (+${more})` : '') }));
      if (a.app !== SELF_APP && a.lock?.state !== 'ok' && a.upload?.state !== 'used') notes.push(t('vuln.missingHelp'));
    }
  }
  const scope = a.status === 'unknown' ? t('vuln.checked', { when: f.ago(at) }) : [
    t(a.node ? 'vuln.scopeNode' : 'vuln.scope', { n: a.packages, node: a.node ?? '' }), a.indirect ? t('vuln.indirect', { n: a.indirect }) : '', a.skipped ? t('vuln.skipped', { n: a.skipped }) : '', a.excluded ? t('vuln.excluded', { n: a.excluded }) : '', t('vuln.checked', { when: f.ago(at) }),
  ].filter(Boolean).join(' · ');
  if (a.partial) notes.unshift(t(a.node ? 'vuln.partialNode' : 'vuln.partial'));
  const old = now - at > RESULT_OLD;
  if (old && !failed && a.status === 'ok') notes.unshift(t('vuln.old', { when: f.when(at) }));
  // nothing found, but the last look did not work, is long ago or saw no package: that is no all-clear
  if (!counts.total && (failed || old || a.partial)) {
    const title = t(failed ? 'vuln.failed' : old ? 'vuln.outdated' : 'vuln.unknown');
    return { ...base, state: 'unknown', title, short: title, scope, notes };
  }
  const groups = groupsOf(a.findings, at, T_);
  return {
    counts, groups, scope, notes, upload, state: counts.total ? 'found' : 'none', title: counts.total ? t('vuln.found', { n: f.n(counts.total) }) : t('vuln.none'),
    short: counts.total ? t('vuln.found', { n: f.n(counts.total) }) : [t('vuln.noneShort'), a.skipped ? t('vuln.skipped', { n: a.skipped }) : ''].filter(Boolean).join(' · '),
    badge: badgeOf(counts, t), os: null, mix: mixOf(a.findings, t), clean: !counts.total, app: true,
  };
}
