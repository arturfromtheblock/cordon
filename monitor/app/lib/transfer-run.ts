// Export, check and import of the settings (Settings › Backup) with injected dependencies – tested in
// test/transfer.test.ts. The check changes nothing. An import works section by section, always from the settings as they are
// at that moment: what the page showed is not trusted. Session, permission and password are checked by the route.
import type { TKey } from './i18n/index.ts';
import { serial } from './sites-client.ts';
import { checkLeft, diff, FILE_FORMAT, FILE_KIND, isObj, line, merge, stillMissing, type Change, type Left, type Obj, type Secret, type SettingsFile, type Skip } from './transfer.ts';
import { reasonOf, SECTIONS, Stop, type Section, type X } from './transfer-sections.ts';

/** the complete export has a name of its own in the action log: lib/notify/rules.ts looks for it */
export const EXPORTED = 'Settings exported', EXPORTED_FULL = 'Settings exported with access data', IMPORTED = 'Settings imported';
/** changes listed by name on the page; the number counts them all */
const SHOWN = 60;

/** a check that stumbles over a value of the wrong type found a damaged file, not an error of its own */
function told(e: unknown, x: X, where: string, input = false): string {
  const r = reasonOf(e, x.t);
  if (r !== null) return r;
  if (input && e instanceof TypeError) return x.t('tr.err.value');
  console.error(`[transfer ${where}] unexpected error:`, e instanceof Error ? `${e.name}: ${e.message}` : 'non-error thrown');
  return x.t('err.api.wrong');
}
const labels = (l: readonly Left[], x: X) => l.map((e) => ({ kind: e.kind, name: e.name, text: x.t(`tr.left.${e.kind}` as TKey, { name: e.name }) }));

export interface Exported { file: SettingsFile; failed: { label: string; error: string }[]; missing: string[] }
/** `complete`: with passwords, tokens and keys – the caller has to encrypt the file. Only while released on
 *  the server (cordon.sh secrets), for one export: null = not released */
export async function exportSettings(x: X, version: string, sections?: readonly Section[], complete?: false): Promise<Exported>;
export async function exportSettings(x: X, version: string, sections: readonly Section[] | undefined, complete: boolean): Promise<Exported | null>;
export async function exportSettings(x: X, version: string, sections: readonly Section[] = SECTIONS, complete = false): Promise<Exported | null> {
  const file: SettingsFile = { kind: FILE_KIND, format: FILE_FORMAT, version, exported: x.now().toISOString(), sections: {}, left: {} };
  const failed: { label: string; error: string }[] = [], missing: string[] = [];
  const vault = complete ? await x.vault() : null;
  if (complete && !vault) { x.audit(x.u.email, EXPORTED_FULL, null, null, false, 'not released on the server'); return null; }
  for (const s of sections) {
    try {
      const data = await s.read(x), all = await s.left?.(x) ?? [];
      const secrets = complete ? await s.secrets?.(x, vault) ?? [] : [], left = stillMissing(all, secrets);
      file.sections[s.id] = data;
      if (left.length) file.left[s.id] = left;
      if (secrets.length) (file.secrets ??= {})[s.id] = secrets;
      if (complete) missing.push(...labels(left, x).map((l) => l.text));
    } catch (e) { failed.push({ label: x.t(s.label), error: told(e, x, `export ${s.id}`) }); }
  }
  const n = Object.keys(file.sections).length;
  x.audit(x.u.email, complete ? EXPORTED_FULL : EXPORTED, null, null, n > 0, `${n} sections${failed.length ? `, ${failed.length} not readable` : ''}${complete ? `, encrypted with ${Object.values(file.secrets ?? {}).flat().length} secrets` : ''}`);
  return { file, failed, missing };
}

interface Plan { fill: Secret[]; cur: Obj; next: Obj; changes: Change[]; skipped: Skip[]; unknown: string[] }
const added = (p: Plan) => p.changes.filter((c) => c.op === 'add').length;
async function plan(s: Section, data: Obj, secrets: readonly Secret[], x: X): Promise<Plan> {
  const lists = s.lists ?? {}, cur = await s.read(x);
  let accept: Awaited<ReturnType<NonNullable<Section['accept']>>> | undefined;
  if (s.accept) accept = await s.accept(x, data, cur);
  const m = merge(cur, data, lists, (list, item, before, sofar) => {
    try { return { item: accept ? accept(list, item, before, sofar) : item }; } catch (e) { return { reason: told(e, x, s.id, true) }; }
  });
  let next = m.next;
  if (s.check && diff(cur, next, lists).length) {
    try { next = await s.check(structuredClone(next), cur, x); } catch (e) { throw reasonOf(e, x.t) === null && e instanceof TypeError ? new Stop(x.t('tr.err.value')) : e; }
  }
  // what is stored here is in use and stays: only what this server does not have is taken
  const fill = secrets.length ? stillMissing(secrets, await s.left?.(x) ?? []) : [];
  return { fill, cur, next, changes: [...diff(cur, next, lists), ...labels(fill, x).map((l): Change => ({ op: 'add', name: l.text }))], skipped: m.skipped, unknown: m.unknown };
}

export interface SectionView {
  id: string; label: string; own: boolean;
  /** what still has to be done on the server after the change */
  then: string | null;
  /** all changes, and how many of them are new entries; `changes` lists the first ones */
  total: number; added: number; changes: Change[]; skipped: Skip[]; unknown: string[];
  left: { kind: string; name: string; text: string }[];
  error: string | null;
}
const view = (s: Section, x: X): SectionView => ({ id: s.id, label: x.t(s.label), own: !!s.own, then: s.then ? x.t(s.then) : null, total: 0, added: 0, changes: [], skipped: [], unknown: [], left: [], error: null });

/** what an import would change; `unknown`: areas of the file this version does not have */
export async function checkImport(x: X, file: SettingsFile, sections: readonly Section[] = SECTIONS): Promise<{ sections: SectionView[]; unknown: string[] }> {
  const out: SectionView[] = [];
  for (const s of sections) {
    if (!Object.hasOwn(file.sections, s.id)) continue;
    const v = view(s, x);
    try {
      const p = await plan(s, file.sections[s.id], file.secrets?.[s.id] ?? [], x);
      Object.assign(v, { total: p.changes.length, added: added(p), changes: p.changes.slice(0, SHOWN), skipped: p.skipped, unknown: p.unknown });
      v.left = labels(stillMissing(file.left[s.id] ?? [], await s.left?.(x) ?? []), x);
    } catch (e) { v.error = told(e, x, `check ${s.id}`); }
    out.push(v);
  }
  return { sections: out, unknown: Object.keys(file.sections).filter((k) => !sections.some((s) => s.id === k)).slice(0, 50).map((k) => line(k, 60)) };
}

export interface Release { until: string; passkeys: [number, string][] }
/** the release on the server: until when, and the admins' passkeys it was given for; null = not released */
export async function readRelease(x: X): Promise<Release | null> {
  const r = await x.agent('GET', '/secrets', undefined, 15000), d = isObj(r.data) ? r.data : {};
  if (!r.ok || typeof d.until !== 'string') return null;
  const list = Array.isArray(d.passkeys) ? d.passkeys : [];
  return { until: d.until, passkeys: list.filter((p): p is [number, string] => Array.isArray(p) && typeof p[0] === 'number' && typeof p[1] === 'string') };
}

export interface ImportResult extends SectionView { problems: string[] }
/** imports one section; null = there is none with this id */
export async function importSection(x: X, id: unknown, data: unknown, left: unknown, secrets: readonly Secret[] = [], sections: readonly Section[] = SECTIONS): Promise<ImportResult | null> {
  const s = sections.find((s) => s.id === id);
  if (!s || !isObj(data)) return null;
  const work = async (): Promise<ImportResult> => {
    const v: ImportResult = { ...view(s, x), problems: [] };
    const log = (ok: boolean, detail: string) => x.audit(x.u.email, IMPORTED, s.id, null, ok, detail);
    let p: Plan;
    try { p = await plan(s, data, secrets, x); } catch (e) {
      v.error = told(e, x, `import ${s.id}`);
      log(false, 'not imported');
      return v;
    }
    Object.assign(v, { total: p.changes.length, added: added(p), changes: p.changes.slice(0, SHOWN), skipped: p.skipped, unknown: p.unknown });
    if (p.fill.some((f) => f.kind === 'desecToken')) v.then = x.t('tr.then.apply');
    if (p.changes.length) {
      if (!x.stillAdmin(x.u.id)) { v.error = x.t('err.api.notAllowed'); log(false, 'not_admin'); return v; }
      try { v.problems = await s.write(p.next, p.cur, x, p.fill); } catch (e) { v.problems = [told(e, x, `import ${s.id}`)]; }
      log(!v.problems.length, [`${added(p)} added, ${p.changes.length - added(p)} changed`, p.skipped.length ? `${p.skipped.length} left out` : '', v.problems.length ? `${v.problems.length} problems` : '',
        s.quiet ? '' : p.changes.map((c) => `${c.op === 'add' ? '+ ' : ''}${c.name}${c.detail ? ` (${c.detail})` : ''}`).join('; ')].filter(Boolean).join('; '));
    }
    try { v.left = labels(stillMissing(checkLeft(left), await s.left?.(x) ?? []), x); } catch { /* shown as nothing missing: the settings themselves are in */ }
    return v;
  };
  return s.queue ? serial(work) : work();
}
