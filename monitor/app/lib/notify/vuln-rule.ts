// app_vulnerability: known vulnerabilities in the apps behind Cordon, from the stored result of the last check
// (lib/vulns-store.ts). Announced are critical, high and actively exploited ones, each once per app (its container, also when
// several sites or ports lead to it); one that becomes
// exploited later is announced a second time (own key, ending in "|exploited"). Texts: message.ts.
import type { DatabaseSync } from 'node:sqlite';
import type { TKey } from '../i18n/en.ts';
import type { T } from '../i18n/index.ts';
import { groupByPackage, isFixable, isNotable, nameOk, NODE_PACKAGE, SELF_APP, versionOk, type Finding as Vuln } from '../vulns.ts';
import { readApps, type AppRow } from '../vulns-store.ts';
import type { Finding } from './config.ts';
import type { SiteRef } from './rules.ts';
import type { Transition } from './state.ts';

const MAX_LINES = 10;
const MAX_SITES = 5;

/** Active findings of every app with an enabled site and of the dashboard itself; inactive ones for what was announced and
 *  is no longer found. An app whose sites are all switched off is not judged: neither announced nor cleared. */
export function vulnFindings(d: DatabaseSync, sites: readonly SiteRef[]): Finding[] {
  const enabled = new Map(sites.filter((s) => s.enabled).map((s) => [s.id, s.domains[0] ?? s.id]));
  const out: Finding[] = [];
  const active = new Set<string>(), idle = new Set<string>();
  // a container name has no ":", a target always has one: they cannot be mixed up
  const byApp = new Map<string, AppRow[]>();
  for (const a of readApps(d)) { const k = a.app === SELF_APP ? SELF_APP : a.container ?? a.app; byApp.set(k, [...(byApp.get(k) ?? []), a]); }
  for (const [app, rows] of byApp) {
    const on = app === SELF_APP ? [SELF_APP] : [...new Set(rows.flatMap((a) => a.sites))].filter((s) => enabled.has(s)).sort();
    if (!on.length) { idle.add(app); continue; }
    const name = enabled.get(on[0]) ?? '', names = [...on.slice(0, MAX_SITES).map((s) => enabled.get(s) ?? ''), ...(on.length > MAX_SITES ? ['…'] : [])].join(', ');
    // of the system only what a newer image fixes, or what is exploited (isFixable)
    const all = rows.flatMap((a) => [...a.findings.map((f) => ({ f, os: '' })), ...a.osFindings.filter(isFixable).map((f) => ({ f, os: [a.os?.name, a.os?.version].filter(Boolean).join(' ') }))]);
    for (const { f, os } of all) {
      if (!isNotable(f)) continue;
      const data = { app, site: on[0], name, names, vuln: JSON.stringify(f), ...(os ? { os } : {}) };
      const key = `${app}|${os ? 'system:' : ''}${f.package}|${f.id}`;
      for (const subject of [key, ...(f.exploited ? [`${key}|exploited`] : [])]) {
        if (active.has(subject)) continue;
        active.add(subject);
        out.push({ event: 'app_vulnerability', subject, active: true, data });
      }
    }
  }
  for (const r of d.prepare("SELECT subject FROM alert_state WHERE event = 'app_vulnerability' AND active = 1").all() as { subject: string }[]) {
    if (!active.has(r.subject) && !idle.has(r.subject.slice(0, r.subject.indexOf('|')))) out.push({ event: 'app_vulnerability', subject: r.subject, active: false, data: {} });
  }
  return out;
}

/** what a message says per package (JSON in the finding's data, checked again when the text is made) */
interface Line { p: string; v: string; f: string | null;
  /** single ones have a fix, but no version fixes all */
  e: number; n: number; c: number; x: number }
/** the packages of the system together: k packages, f = 1 when a newer image fixes at least one */
interface OsLine { os: string; k: number; f: number; n: number; c: number; x: number }

/** the new vulnerabilities of one app → one transition (subject = site id, or the dashboard's key); others unchanged */
export function bundleVulnerabilities(list: readonly Transition[]): Transition[] {
  const out: Transition[] = [];
  const apps = new Map<string, { at: Transition; vulns: Map<string, Vuln>; os: Map<string, Vuln>; osName: string }>();
  for (const tr of list) {
    if (tr.finding.event !== 'app_vulnerability') { out.push(tr); continue; }
    const app = String(tr.finding.data.app);
    let g = apps.get(app);
    if (!g) { apps.set(app, g = { at: tr, vulns: new Map(), os: new Map(), osName: '' }); }
    const v = JSON.parse(String(tr.finding.data.vuln)) as Vuln;
    if (tr.finding.data.os) g.osName = String(tr.finding.data.os);
    (tr.finding.data.os ? g.os : g.vulns).set(`${v.package}|${v.id}`, v);
  }
  for (const { at, vulns, os, osName } of apps.values()) {
    const sys = [...os.values()], all = [...vulns.values(), ...sys];
    const osLine: OsLine[] = sys.length ? [{ os: osName, k: new Set(sys.map((v) => v.package)).size, f: sys.some((v) => v.fixed !== null) ? 1 : 0, n: sys.length, c: sys.filter((v) => v.severity === 'critical').length, x: sys.filter((v) => v.exploited).length }] : [];
    const packages: Line[] = groupByPackage([...vulns.values()]).map((g) => ({ p: g.package, v: g.version, f: g.fixed, e: g.fixed === null && g.open < g.items.length ? 1 : 0, n: g.counts.total, c: g.counts.critical, x: g.counts.exploited }));
    out.push({ kind: at.kind, finding: { event: 'app_vulnerability', subject: String(at.finding.data.site), active: true,
      data: { name: at.finding.data.name, names: at.finding.data.names, count: all.length, exploited: all.some((v) => v.exploited) ? 1 : 0, packages: JSON.stringify([...osLine, ...packages]) } } });
  }
  return out;
}

/** the list in a message, one line per package; anything that is not a package name, a version or a number is left out */
export function packageLines(t: T['t'], raw: unknown): string {
  let list: unknown;
  try { list = JSON.parse(String(raw)); } catch { return ''; }
  if (!Array.isArray(list)) return '';
  const key = (k: string) => k as TKey;
  const int = (v: unknown) => (typeof v === 'number' && Number.isInteger(v) && v > 0 ? v : 0);
  const system = (list as Partial<OsLine>[]).filter((l) => l && typeof l.os === 'string' && /^[A-Za-z0-9][A-Za-z0-9 ./()_-]{0,99}$/.test(l.os)).slice(0, 1).map((l) => [
    t(key('notify.appVulnerability.os'), { name: l.os!, n: int(l.n), k: int(l.k) }),
    int(l.x) ? t(key('notify.appVulnerability.exploited')) : '', int(l.c) ? t(key('notify.appVulnerability.critical'), { n: int(l.c) }) : '',
    t(key(int(l.f) ? 'notify.appVulnerability.osFixed' : 'notify.appVulnerability.notFixed')),
  ].filter(Boolean).join(', '));
  const ok = (list as Partial<Line>[]).filter((l) => l && (l.p === NODE_PACKAGE || nameOk(l.p)) && versionOk(l.v));
  const lines = ok.slice(0, MAX_LINES).map((l) => [
    t(key('notify.appVulnerability.line'), { package: l.p!, version: l.v!, n: int(l.n) }),
    int(l.x) ? t(key('notify.appVulnerability.exploited')) : '', int(l.c) ? t(key('notify.appVulnerability.critical'), { n: int(l.c) }) : '',
    versionOk(l.f) ? t(key('notify.appVulnerability.fixed'), { version: l.f }) : t(key(int(l.e) ? 'notify.appVulnerability.fixedEach' : 'notify.appVulnerability.notFixed')),
  ].filter(Boolean).join(', '));
  if (ok.length > MAX_LINES) lines.push(t(key('notify.appVulnerability.more'), { n: ok.length - MAX_LINES }));
  return [...lines, ...system].join('\n');
}
